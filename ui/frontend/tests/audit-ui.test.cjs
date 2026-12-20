const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// Exercise the real component callbacks/effects, without IPC or a new runner.
// Native DOM focus/tab order is additionally checked in Windows UI QA.
function fixture(file, deps = {}, globals = {}) {
  const values = [], refs = [], effects = [];
  let stateIndex, refIndex, effectIndex, pending;
  const react = {
    Component: class {},
    createElement: (type, props, ...children) => ({ type, props: props || {}, children: children.flat(Infinity) }),
    useState: initial => {
      const i = stateIndex++;
      if (!(i in values)) values[i] = typeof initial === "function" ? initial() : initial;
      return [values[i], next => { values[i] = typeof next === "function" ? next(values[i]) : next; }];
    },
    useRef: initial => refs[refIndex++] ||= { current: initial },
    useId: () => "dialog-title",
    useMemo: fn => fn(),
    useEffect: (fn, dependencies) => {
      const i = effectIndex++, old = effects[i];
      if (!old || dependencies.some((d, j) => d !== old.dependencies[j])) pending.push(() => {
        old?.cleanup?.();
        effects[i] = { dependencies, cleanup: fn() };
      });
    },
  };
  react.useLayoutEffect = react.useEffect;
  const exports = {};
  const source = readFileSync(path.join(__dirname, "../src", file), "utf8");
  const code = ts.transpileModule(source + (file.includes("Pages") ? "\nexport { CustomIPEditor };" : ""), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React, target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const ui = new Proxy({}, { get: (_, key) => key });
  vm.runInNewContext(code, {
    exports, React: react, navigator: { userAgent: "Windows" }, ...globals,
    require: key => key === "react" ? react : deps[key] || (key === "../ui" ? ui : {}),
  });
  return {
    exports,
    render(name, props, mount = () => {}) {
      stateIndex = refIndex = effectIndex = 0;
      pending = [];
      const view = exports[name](props);
      mount(view);
      pending.forEach(fn => fn());
      return view;
    },
    cleanup: () => effects.forEach(e => e.cleanup?.()),
  };
}

function nodes(view) {
  if (!view || typeof view !== "object") return [];
  return [view, ...(view.children || []).flatMap(nodes)];
}
const find = (view, predicate) => nodes(view).find(predicate);
const byType = (view, type) => find(view, n => n.type === type);
const verdictBadge = view => byType(find(view, n => n.props.className === "card verdicts"), "Badge");
const tick = () => new Promise(resolve => setImmediate(resolve));

for (const [statuses, label, tone] of [
  [["unknown", "unknown"], "Нет проверенных сервисов", "neutral"],
  [["off"], "Нет проверенных сервисов", "neutral"],
  [[], "Нет результатов", "neutral"],
  [["ok", "unknown"], "Проверка неполная", "neutral"],
  [["ok", "off"], "Сбоев нет", "success"],
  [["fail", "unknown"], "Сбоев: 1", "warning"],
]) test(`diagnostics summarizes ${statuses.join("/") || "empty"} without inventing success`, async () => {
  const f = fixture("screens/Pages.tsx", {
    "../api": { api: { getDiagnostics: async () => [], getErrorReports: async () => ({ available: true }),
      runProblemCheck: async () => statuses.map((status, id) => ({ id, name: String(id), status, text: "result" })) } },
    "../logFlow": { connectionLogs: () => [] },
  });
  const props = { state: null };
  let view = f.render("DiagnosticsScreen", props);
  byType(view, "PageHead").props.action.props.onClick();
  await tick();
  view = f.render("DiagnosticsScreen", props);
  const badge = verdictBadge(view);
  assert.equal(badge.props.tone, tone);
  assert.equal(badge.children.join(""), label);
  assert.equal(find(view, n => n.props.icon === "download").props.disabled, !statuses.length);
});

test("a failed repeat clears old diagnostics and disables stale report actions", async () => {
  let reject, attempts = 0, hint;
  const f = fixture("screens/Pages.tsx", {
    "../api": { api: { getDiagnostics: async () => [{ name: "System snapshot", tone: "success", status: "Available", detail: "Admin" }], getErrorReports: async () => ({ available: true }),
      runProblemCheck: () => ++attempts === 1 ? Promise.resolve([{ id: "one", name: "One", status: "ok", text: "old" }])
        : new Promise((_, fail) => { reject = fail; }) } },
    "../logFlow": { connectionLogs: () => [] },
  });
  const props = { state: null, onHint: text => { hint = text; } };
  let view = f.render("DiagnosticsScreen", props);
  byType(view, "PageHead").props.action.props.onClick();
  await tick();
  view = f.render("DiagnosticsScreen", props);
  assert.equal(verdictBadge(view).props.tone, "success");
  byType(view, "PageHead").props.action.props.onClick();
  view = f.render("DiagnosticsScreen", props);
  assert.equal(verdictBadge(view), undefined);
  assert.equal(hint, "Проверяем связь…");
  reject(Error("check failed"));
  await tick();
  view = f.render("DiagnosticsScreen", props);
  assert.equal(verdictBadge(view), undefined);
  assert.equal(hint, "Проверка не завершилась");
  assert.ok(byType(view, "Note").children.join("").includes("check failed"));
  for (const icon of ["download", "copy"]) assert.equal(find(view, n => n.props.icon === icon).props.disabled, true);
  assert.equal(find(view, n => n.props.icon === "up"), undefined);
  assert.ok(find(view, n => n.props.className?.startsWith("diag")), "system diagnostics remain available after rejected connection check");
});

test("failed IP save retains the exact draft and returns focus to its editable field", async () => {
  let focused = 0, saved, closed = false;
  const f = fixture("screens/Pages.tsx", { "../api": { api: {
    setCustomIPs: async text => { saved = text; throw Error("invalid IP"); },
  } } });
  const props = { running: false, initial: { text: "", count: 0 }, onClose: () => { closed = true; } };
  const mount = view => { byType(view, "textarea").props.ref.current = { focus: () => { focused++; } }; };
  let view = f.render("CustomIPEditor", props, mount);
  byType(view, "textarea").props.onChange({ target: { value: "# draft\nnot-an-ip" } });
  view = f.render("CustomIPEditor", props, mount);
  find(view, n => n.type === "Button" && n.props.kind === "solid").props.onClick();
  await tick();
  view = f.render("CustomIPEditor", props, mount);
  assert.equal(saved, "# draft\nnot-an-ip");
  assert.equal(byType(view, "textarea").props.value, saved);
  assert.equal(byType(view, "textarea").props.disabled, false);
  assert.equal(focused, 1);
  assert.equal(closed, false);
});

test("dialog isolates ancestors, recovers escaped/disabled focus and restores the background", () => {
  const editor = fixture("screens/Pages.tsx").render("CustomIPEditor", { running: false, initial: null, onClose() {} });
  const field = byType(editor, "textarea");
  const listeners = new Map(), docListeners = new Map();
  const document = { addEventListener: (name, fn) => docListeners.set(name, fn), removeEventListener: name => docListeners.delete(name) };
  class Element {
    constructor(parentElement, { disabled = false, inert = false, tabIndex = 0 } = {}) {
      Object.assign(this, { parentElement, children: [], disabled, inert, tabIndex });
      parentElement?.children.push(this);
    }
    focus() { document.activeElement = this; docListeners.get("focusin")?.(); }
    contains(el) { return el === this || this.children.some(child => child.contains(el)); }
    querySelectorAll() { return controls; }
    querySelector() { return field.props["data-autofocus"] ? last : null; }
    matches() { return this.disabled; }
    closest() { return this.inert ? this : this.parentElement?.closest(); }
    getClientRects() { return [1]; }
  }
  const body = document.body = new Element(null);
  const app = new Element(body), external = new Element(body, { inert: true });
  const startupStage = new Element(app);
  const page = new Element(app), navigation = new Element(app), scrim = new Element(page), content = new Element(page);
  const panel = new Element(scrim), first = new Element(panel), last = new Element(panel);
  const controls = [first, last];
  document.activeElement = navigation;
  let closed = false;
  const f = fixture("ui.tsx", {}, { document, HTMLElement: Element, window: {
    addEventListener: (name, fn) => listeners.set(name, fn), removeEventListener: name => listeners.delete(name),
  } });
  const releaseStartup = f.exports.holdInert(startupStage);
  f.render("Dialog", { open: true, onClose: () => { closed = true; }, title: "Editor", icon: "plus" }, view => {
    byType(view, "section").props.ref.current = panel;
    // React mounts native autoFocus children before the Dialog's effect.
    // The dialog must own initial focus or it snapshots the detached field.
    if (field.props.autoFocus) last.focus();
  });
  assert.equal(document.activeElement, last);
  assert.equal(navigation.inert, true);
  assert.equal(content.inert, true);
  assert.equal(external.inert, true);
  assert.equal(panel.inert, false);
  releaseStartup(); // startup finishes while the close dialog is open
  assert.equal(startupStage.inert, true, "the open dialog still isolates the stage after startup finishes");
  const key = (key, shiftKey = false) => {
    let prevented = false;
    listeners.get("keydown")({ key, shiftKey, preventDefault: () => { prevented = true; } });
    return prevented;
  };
  assert.equal(key("Tab"), true);
  assert.equal(document.activeElement, first);
  assert.equal(key("Tab", true), true);
  assert.equal(document.activeElement, last);
  last.disabled = true;
  document.activeElement = body; // browsers may blur disabled controls without focusin
  assert.equal(key("Tab"), true);
  assert.equal(document.activeElement, first);
  document.activeElement = navigation;
  docListeners.get("focusin")();
  assert.equal(document.activeElement, first);
  panel.inert = true; // a newer dialog makes this one inactive
  document.activeElement = navigation;
  docListeners.get("focusin")();
  assert.equal(document.activeElement, navigation);
  assert.equal(key("Escape"), false);
  assert.equal(closed, false);
  panel.inert = false;
  first.disabled = true;
  assert.equal(key("Tab"), true);
  assert.equal(document.activeElement, panel);
  key("Escape");
  assert.equal(closed, true);
  f.cleanup();
  assert.equal(navigation.inert, false);
  assert.equal(content.inert, false);
  assert.equal(external.inert, true);
  assert.equal(startupStage.inert, false);
  assert.equal(document.activeElement, navigation);
  assert.equal(docListeners.size + listeners.size, 0);
  const endStartup = f.exports.holdInert(startupStage);
  const endDialog = f.exports.holdInert(startupStage);
  endDialog(); // the confirmation can also close before the splash ends
  assert.equal(startupStage.inert, true);
  endStartup();
  assert.equal(startupStage.inert, false);
});

test("UI audit regressions: Collapse inert, Dialog aria-describedby, consent focus, radiogroup arrows, toggle contrast, visible scrollbar, feed error alert", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const uiSrc = fs.readFileSync(path.join(__dirname, "../src/ui.tsx"), "utf8");
  const appSrc = fs.readFileSync(path.join(__dirname, "../src/App.tsx"), "utf8");
  const pagesSrc = fs.readFileSync(path.join(__dirname, "../src/screens/Pages.tsx"), "utf8");
  const cssSrc = fs.readFileSync(path.join(__dirname, "../src/prism.css"), "utf8");

  assert.match(uiSrc, /ref\.current\.inert\s*=\s*!open/);
  assert.match(uiSrc, /aria-describedby=\{text \? descId : undefined\}/);
  assert.match(uiSrc, /role="alert"[\s\S]*feed-notice__close/);
  assert.match(appSrc, /data-autofocus onClick=\{\(\) => answerReports\(false\)\}>Не отправлять</);
  assert.match(pagesSrc, /role="radiogroup" aria-label="Тема"[\s\S]*ArrowRight[\s\S]*ArrowLeft/);
  assert.doesNotMatch(cssSrc, /background:#a7a5a4/);
  assert.doesNotMatch(cssSrc, /scrollbar-width:none/);
});

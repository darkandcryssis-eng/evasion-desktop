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
  const code = ts.transpileModule(source + (file.includes("Pages") ? "\nexport { CustomIPEditor };" : file === "ui.tsx" ? "\nexport { FeedAction };" : ""), {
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

test("closing content immediately becomes inert, returns focus and preserves other inert owners", () => {
  const child = {}, trigger = {};
  const document = { activeElement: child };
  const panel = { inert: false, contains: node => node === child };
  const returnFocusTo = { current: { focus: () => { document.activeElement = trigger; } } };
  const f = fixture("ui.tsx", {}, { document });
  const mount = view => { view.props.ref.current = panel; };
  f.render("Collapse", { open: true, returnFocusTo }, mount);
  const closing = f.render("Collapse", { open: false, returnFocusTo }, mount);
  assert.equal(closing.props["aria-hidden"], true);
  assert.equal(panel.inert, true, "inert is acquired before an animation timer could run");
  assert.equal(document.activeElement, trigger);
  const releaseOther = f.exports.holdInert(panel);
  f.render("Collapse", { open: true, returnFocusTo }, mount);
  assert.equal(panel.inert, true, "reopening must not release another modal's isolation");
  releaseOther();
  assert.equal(panel.inert, false);
  f.cleanup();
});

test("theme radios have one Tab stop and support wrapping arrows, Home and End", async () => {
  const f = fixture("screens/Pages.tsx", {
    "../hooks": { usePoll: () => ({ value: null }) },
    "../api": { api: { getAutoStart: async () => false, getErrorReports: async () => null, getDiscordPresence: async () => null } },
  });
  let selected = "black", focused, source;
  const buttons = ["light", "black"].map(id => ({ focus: () => { focused = id; } }));
  const parentElement = { querySelectorAll: () => buttons };
  const props = () => ({ motion: true, startup: true, theme: selected, onTheme: (id, element) => { selected = id; source = element; } });
  const radios = () => nodes(f.render("SettingsScreen", props())).filter(n => n.props.role === "radio");
  assert.deepEqual(radios().map(r => r.props.tabIndex), [-1, 0]);
  for (const [key, expected] of [["ArrowLeft", "light"], ["ArrowLeft", "black"], ["ArrowRight", "light"], ["ArrowUp", "black"], ["ArrowDown", "light"], ["End", "black"], ["Home", "light"]]) {
    const current = radios().find(r => r.props["aria-checked"]);
    let prevented = false;
    current.props.onKeyDown({ key, currentTarget: { parentElement }, preventDefault: () => { prevented = true; } });
    assert.equal(prevented, true);
    assert.equal(selected, expected);
    assert.equal(focused, expected);
    assert.equal(source, buttons[expected === "light" ? 0 : 1]);
    assert.equal(radios().filter(r => r.props.tabIndex === 0).length, 1);
  }
  let prevented = false;
  radios()[0].props.onKeyDown({ key: "Tab", preventDefault: () => { prevented = true; } });
  assert.equal(prevented, false, "Tab must leave the radiogroup normally");
  await tick();
  f.cleanup();
});

for (const kind of ["copy", "file"]) test(`journal ${kind} error is announced until retry, not cleared by a success timer`, async () => {
  const timers = new Map();
  let timerId = 0, attempts = 0, finish;
  const window = {
    setTimeout: fn => { timers.set(++timerId, fn); return timerId; },
    clearTimeout: id => timers.delete(id),
  };
  const props = { kind, tip: "Journal action", run: () => ++attempts === 1
    ? Promise.reject(Error("operation denied")) : new Promise(resolve => { finish = resolve; }) };
  const f = fixture("ui.tsx", {}, { window });
  const render = () => f.render("FeedAction", props);
  byType(render(), "button").props.onClick();
  await tick();
  let view = render();
  const error = find(view, n => n.props.role === "alert");
  assert.ok(error.children.join("").includes("operation denied"));
  assert.equal(byType(view, "button").props["aria-describedby"], error.props.id);
  assert.equal(timers.size, 0, "no auto-dismiss is scheduled for errors");
  assert.ok(find(render(), n => n.props.role === "alert"), "ordinary rerenders do not erase the failure");
  byType(view, "button").props.onClick();
  view = render();
  assert.equal(find(view, n => n.props.role === "alert"), undefined);
  assert.equal(byType(view, "button").props["aria-busy"], true);
  byType(view, "button").props.onClick();
  assert.equal(attempts, 2, "busy action cannot start another request");
  finish("Saved");
  await tick();
  assert.match(byType(render(), "button").props.className, /feed-act--done/);
  assert.equal(timers.size, 1);
  for (const fn of timers.values()) fn();
  assert.match(byType(render(), "button").props.className, /feed-act--idle/);
  f.cleanup();
});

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
  const dialog = f.render("Dialog", { open: true, onClose: () => { closed = true; }, title: "Editor", text: "What the action does", icon: "plus" }, view => {
    byType(view, "section").props.ref.current = panel;
    // React mounts native autoFocus children before the Dialog's effect.
    // The dialog must own initial focus or it snapshots the detached field.
    if (field.props.autoFocus) last.focus();
  });
  assert.equal(byType(dialog, "section").props["aria-describedby"], byType(dialog, "p").props.id);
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

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

const source = readFileSync(path.join(__dirname, "../src/screens/Home.tsx"), "utf8");
const { outputText } = ts.transpileModule(source, {
  fileName: "Home.tsx",
  compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React, target: ts.ScriptTarget.ES2020 },
});

// Render just the home component, without mounting children or starting real IPC.
function fixture(phase, { busy = false, elevated = true } = {}) {
  const calls = [], exports = {};
  let options = { servicesOff: [] };
  const react = {
    createElement: (type, props, ...children) => ({ type, props, children }),
    useState: v => [typeof v === "function" ? v() : v, () => {}],
  };
  const deps = {
    react,
    "../preferences": { readPreference: () => "no", useConnectionOptions: () => [options], loadOptions: () => options },
    "../hooks": { usePoll: fetch => ({ value: fetch() }) },
    "../api": { api: { getNetworkTuning: opts => { calls.push(["poll", opts]); } } },
  };
  vm.runInNewContext(outputText, { exports, React: react, require: key => deps[key] || {} });
  const state = phase && { engine: { phase }, elevated, payload: { engine: true, config: true } };
  const view = exports.HomeScreen({
    engine: { state, busy, stop: () => calls.push(["stop"]) },
    onConnect: opts => calls.push(["start", opts]),
  });
  const heading = view.children.find(c => c?.props?.className === "home-heading");
  const button = heading.children.find(c => c?.props?.className === "pr-power").props;
  return { calls, button, setOptions: v => { options = v; } };
}

test("home polls and connects with the latest service choices, including on retry", () => {
  for (const phase of ["stopped", "failed"]) {
    const { button, calls, setOptions } = fixture(phase);
    const changed = { servicesOff: ["youtube"] };
    setOptions(changed);
    assert.equal(button["aria-disabled"], false);
    button.onClick();
    assert.deepEqual(calls, [["poll", { servicesOff: [] }], ["start", changed]]);
  }
});

test("missing permissions disable the button without announcing a pending operation", () => {
  const { button } = fixture("stopped", { elevated: false });
  assert.equal(button["aria-disabled"], true);
  assert.equal(button["aria-busy"], false);
  for (const phase of [null, "starting", "stopping"]) {
    assert.equal(fixture(phase).button["aria-busy"], true);
  }
});

test("home stops a running session and ignores clicks in transitional or unavailable states", () => {
  const running = fixture("running");
  running.button.onClick();
  assert.deepEqual(running.calls.slice(1), [["stop"]]);
  for (const args of [[null], ["starting"], ["stopping"], ["running", { busy: true }], ["stopped", { elevated: false }]]) {
    const { button, calls } = fixture(...args);
    assert.equal(button["aria-disabled"], true);
    button.onClick();
    assert.equal(calls.length, 1);
  }
});

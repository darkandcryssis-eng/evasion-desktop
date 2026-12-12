const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

const source = readFileSync(path.join(__dirname, "../src/windowActivity.ts"), "utf8");
const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
const settled = () => new Promise(setImmediate);

function fixture() {
  const exports = {}, document = new EventTarget(), timers = new Map();
  let id = 0;
  const window = {
    setTimeout(fn, ms) { timers.set(++id, { fn, ms }); return id; },
    clearTimeout(key) { timers.delete(key); },
  };
  vm.runInNewContext(code, { exports, document, window, EventTarget, Event });
  const hideDocument = (hidden) => {
    document.hidden = hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  return { ...exports, hideDocument, timers };
}

test("hiding either window surface stops timers; showing starts work immediately", async () => {
  const { startVisibleLoop, setTrayHidden, hideDocument, timers } = fixture();
  let calls = 0;
  const loop = startVisibleLoop(() => { calls++; }, () => 500);
  await settled();
  assert.equal(calls, 1);
  assert.equal(timers.values().next().value.ms, 500);
  setTrayHidden(true);
  assert.equal(timers.size, 0);
  hideDocument(true);
  hideDocument(false);
  await loop.run();
  assert.equal(calls, 1);
  setTrayHidden(false);
  assert.equal(calls, 2);
  await settled();
  hideDocument(true);
  assert.equal(timers.size, 0);
  hideDocument(false);
  assert.equal(calls, 3);
  loop.stop();
  await settled();
  setTrayHidden(true);
  setTrayHidden(false);
  assert.equal(calls, 3);
  assert.equal(timers.size, 0);
});

test("a show during an in-flight poll refreshes after it without overlap", async () => {
  const { startVisibleLoop, setTrayHidden, timers } = fixture();
  let calls = 0, finish;
  const loop = startVisibleLoop(() => new Promise((resolve) => { calls++; finish = resolve; }), 2000);
  setTrayHidden(true);
  setTrayHidden(false);
  assert.equal(calls, 1);
  finish();
  await settled();
  assert.equal(calls, 2);
  assert.equal(timers.size, 0);
  loop.stop();
  finish();
  await settled();
  assert.equal(timers.size, 0);
});

test("animations pause when the window loses focus to a game and resume on focus or hover", () => {
  const exports = {}, document = new EventTarget(), window = new EventTarget();
  let focused = true;
  document.hasFocus = () => focused;
  document.documentElement = new EventTarget();
  vm.runInNewContext(code, { exports, document, window, EventTarget, Event });
  const seen = [];
  const stop = exports.watchWindowFocus((active) => seen.push(active));
  assert.deepEqual(seen, [true]);
  focused = false; window.dispatchEvent(new Event("blur"));
  assert.deepEqual(seen, [true, false], "switching to a game pauses the animations");
  document.documentElement.dispatchEvent(new Event("pointermove"));
  assert.deepEqual(seen, [true, false, true], "the pointer over the window counts as looking at it");
  document.documentElement.dispatchEvent(new Event("pointerleave"));
  assert.deepEqual(seen, [true, false, true, false]);
  focused = true; window.dispatchEvent(new Event("focus"));
  exports.setTrayHidden(true);
  assert.deepEqual(seen, [true, false, true, false, true, false], "tray still pauses everything");
  stop();
  exports.setTrayHidden(false);
  assert.equal(seen.length, 6);
});

test("blur clears a stale hover; hidden pointer events cannot wake motion", () => {
  const exports = {}, document = new EventTarget(), window = new EventTarget();
  let focus = true;
  document.hasFocus = () => focus;
  document.documentElement = new EventTarget();
  vm.runInNewContext(code, { exports, document, window, EventTarget, Event });
  const seen = [];
  const stop = exports.watchWindowFocus(x => seen.push(x));
  const move = () => document.documentElement.dispatchEvent(new Event("pointermove"));
  move();
  focus = false;
  window.dispatchEvent(new Event("blur"));
  exports.setMinimised(true);
  move();
  exports.setTrayHidden(true);
  exports.setMinimised(false);
  exports.setTrayHidden(false);
  assert.deepEqual(seen, [true, false]);
  move();
  assert.deepEqual(seen, [true, false, true]);
  stop();
});

test("native minimise suspends polls, stale replies after restore are ignored", async () => {
  const exports = {}, document = new EventTarget(), window = new EventTarget();
  const timers = new Map();
  let id = 0, calls = 0;
  window.setTimeout = (fn, ms) => { timers.set(++id, { fn, ms }); return id; };
  window.clearTimeout = key => timers.delete(key);
  vm.runInNewContext(code, { exports, document, window, EventTarget, Event });
  const loop = exports.startVisibleLoop(() => { calls++; }, 2000);
  let finish;
  const watcher = exports.watchMinimise(() => new Promise(resolve => { finish = resolve; }));
  const probe = () => {
    window.dispatchEvent(new Event("blur"));
    const [key, timer] = [...timers.entries()].find(([, t]) => t.ms === 160);
    timers.delete(key);
    timer.fn();
  };
  await settled();
  probe();
  finish(true);
  await settled();
  assert.equal(timers.size, 0);
  window.dispatchEvent(new Event("focus"));
  await settled();
  assert.equal(calls, 2);
  probe();
  window.dispatchEvent(new Event("focus"));
  finish(true);
  await settled();
  assert.equal(exports.visible(), true);
  assert.equal(timers.size, 1);
  watcher.stop();
  loop.stop();
  assert.equal(timers.size, 0);
});

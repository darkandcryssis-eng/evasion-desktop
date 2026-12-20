const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// Run the production connection controller with a stubbed native bridge.
function fixture(overrides = {}, prefs = {}) {
  const calls = [], exports = {}, cleanup = [];
  const store = { ...prefs };
  const react = {
    useCallback: f => f,
    useRef: current => ({current}),
    useState: initial => [initial, () => {}],
    useEffect: f => cleanup.push(f()),
  };
  const api = {
    getState: async () => { calls.push("refresh"); return {engine:{phase:"running"}}; },
    stopEngine: async () => { calls.push("stop"); },
    startEngine: async opts => { calls.push(["start", opts]); },
    stopConnection: async () => { calls.push("stop Telegram as well"); },
    connectWithTelegram: async (_opts, tg) => { calls.push(["connect", tg]); },
    openTelegramProxy: async () => { calls.push("openTelegram"); },
    ...overrides,
  };
  const imports = {
    react, "./api": {api, errorText:String},
    "./preferences": {
      readPreference: k => store[k] ?? "",
      savePreference: (k, v) => { store[k] = v; },
    },
    "./windowActivity": {startVisibleLoop: () => ({ stop() {} })},
  };
  const file = path.join(__dirname, "../src/useEngine.ts");
  const {outputText} = ts.transpileModule(fs.readFileSync(file, "utf8"), {
    fileName: file, compilerOptions: {module:ts.ModuleKind.CommonJS, target:ts.ScriptTarget.ES2020},
  });
  vm.runInNewContext(outputText, {exports, require: name => imports[name]});
  return {engine:exports.useEngine(), calls, store, unmount:()=>cleanup.forEach(f=>f?.())};
}

test("applying service choices restarts only the main engine with the selected options", async () => {
  const {engine, calls, unmount} = fixture();
  const options = {servicesOff:"youtube,voice-warp",quic:"off"};
  await engine.reconnect(options);
  assert.deepEqual(calls, ["stop",["start",options],"refresh"]);
  unmount();
});

test("a failed stop does not start a second engine and still refreshes the UI", async () => {
  const {engine, calls, unmount} = fixture({stopEngine:async()=>{throw new Error("stop failed")}});
  await engine.reconnect({servicesOff:"discord"});
  assert.deepEqual(calls, ["refresh"]);
  unmount();
});

test("rapid double apply is serialized and cannot launch a second session", async () => {
  let resume;
  const stopped = new Promise(resolve=>{resume=resolve;});
  const {engine, calls, unmount} = fixture({stopEngine:()=>stopped});
  const first = engine.reconnect({servicesOff:"instagram"});
  await engine.reconnect({servicesOff:"discord"});
  assert.deepEqual(calls, []);
  resume();
  await first;
  assert.deepEqual(calls, [["start",{servicesOff:"instagram"}],"refresh"]);
  unmount();
});

test("failed first Telegram open does not suppress the next automatic offer", async () => {
  let fail = true;
  const {engine, calls, store, unmount} = fixture({
    openTelegramProxy: async () => {
      calls.push("openTelegram");
      if (fail) throw new Error("telegram not running");
    },
  });
  await engine.connect({servicesOff:""}, true);
  assert.equal(store["evasion-telegram-link-offered"], undefined);
  fail = false;
  await engine.connect({servicesOff:""}, true);
  assert.equal(store["evasion-telegram-link-offered"], "true");
  await engine.connect({servicesOff:""}, true);
  assert.deepEqual(calls.filter(c => c === "openTelegram"), ["openTelegram", "openTelegram"]);
  unmount();
});

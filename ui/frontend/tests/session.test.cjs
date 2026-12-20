const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// Run the production connection controller with a stubbed native bridge.
function fixture(overrides = {}, preferences = new Map()) {
  const calls = [], exports = {}, cleanup = [];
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
    ...overrides,
  };
  const imports = {
    react, "./api": {api, errorText:String}, "./preferences": {
      readPreference: key => preferences.get(key), savePreference: (key, value) => preferences.set(key, value),
    },
    "./windowActivity": {startVisibleLoop: () => ({ stop() {} })},
  };
  const file = path.join(__dirname, "../src/useEngine.ts");
  const {outputText} = ts.transpileModule(fs.readFileSync(file, "utf8"), {
    fileName: file, compilerOptions: {module:ts.ModuleKind.CommonJS, target:ts.ScriptTarget.ES2020},
  });
  vm.runInNewContext(outputText, {exports, require: name => imports[name]});
  return {engine:exports.useEngine(), calls, unmount:()=>cleanup.forEach(f=>f?.())};
}

test("applying service choices restarts only the main engine with the selected options", async () => {
  const {engine, calls, unmount} = fixture();
  const options = {servicesOff:"youtube,voice-warp",quic:"off"};
  await engine.reconnect(options);
  assert.deepEqual(calls, ["stop",["start",options],"refresh"]);
  unmount();
});

test("Telegram link is retried on the next connect when opening it fails", async () => {
  const preferences = new Map();
  const key = "evasion-telegram-link-offered";
  let opens = 0;
  const {engine, unmount} = fixture({
    connectWithTelegram: async () => {},
    openTelegramProxy: async () => {
      if (++opens === 1) throw new Error("Telegram unavailable");
    },
  }, preferences);
  await engine.connect({}, true);
  assert.equal(preferences.has(key), false);
  await engine.connect({}, true);
  assert.equal(preferences.get(key), "true");
  await engine.connect({}, true);
  assert.equal(opens, 2);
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

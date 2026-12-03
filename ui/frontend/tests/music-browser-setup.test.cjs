const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

const exportsObject = {};
const source = readFileSync(path.join(__dirname, "../src/musicBrowserSetup.ts"), "utf8");
const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
vm.runInNewContext(code, { exports: exportsObject });
const { copyAddressAndOpenMusicBrowser } = exportsObject;

test("copies each browser's extension page before launching by browser ID", async () => {
  for (const [browser, address] of Object.entries({
    chrome: "chrome://extensions",
    edge: "edge://extensions",
    yandex: "browser://extensions",
    opera: "opera://extensions",
  })) {
    const calls = [];
    await copyAddressAndOpenMusicBrowser(browser, async (text) => {
      calls.push(["copy", text]);
      return true;
    }, async (id) => { calls.push(["open", id]); });
    assert.deepEqual(calls, [["copy", address], ["open", browser]]);
  }
});

test("leaves the address available when browser launch fails", async () => {
  let clipboard;
  await assert.rejects(copyAddressAndOpenMusicBrowser("chrome", async (text) => {
    clipboard = text;
    return true;
  }, async () => { throw new Error("launch failed"); }), /launch failed/);
  assert.equal(clipboard, "chrome://extensions");
});

test("reports clipboard failure without opening the browser", async () => {
  await assert.rejects(copyAddressAndOpenMusicBrowser("chrome", async () => false,
    async () => assert.fail("browser should not open")), /не удалось скопировать/i);
});

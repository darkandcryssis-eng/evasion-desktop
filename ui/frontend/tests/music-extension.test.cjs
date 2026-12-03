const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = (name) => readFileSync(path.join(__dirname, "../../music_extension", name + ".js"), "utf8");
const host = "https://music.yandex.ru";
const raw = "https://raw.githubusercontent.com/fcensor-data/test/";

test("list respects compatible sources, storage priority and file revisions", () => {
  const context = vm.createContext({ URL, chrome: { runtime: { onMessage: { addListener() {} } } } });
  vm.runInContext(source("worker") + "\nthis.parse = parseList;", context);
  const result = context.parse({ sources: [
    { supportedVersions: ">=1.0", tracksStorages: [{ urlTemplate: raw + "old/%%", trackIds: [1, 2] }] },
    { supportedVersions: [">=2.0", "<3.0"], tracksStorages: [{ urlTemplate: raw + "%%", tracks: { 1: { url: 55, v: "a+b" } }, trackIds: [1] }] },
    { supportedVersions: "^3.0", tracksStorages: [{ urlTemplate: raw + "no/%%", trackIds: [1, 3] }] },
  ] });
  assert.equal(new URL(result.get("1")).searchParams.get("v"), "a+b");
  assert.equal(new URL(result.get("1")).pathname, "/fcensor-data/test/55");
  assert.equal(result.get("2"), raw + "old/2");
  assert.equal(result.has("3"), false);
});

test("page rewrites matched single and batch responses and preserves ordinary playback when off", async () => {
  const input = { trackId: "22", codec: "aac", key: "original", url: host + "/original" };
  let rawResponse = input;
  const blob = "blob:" + host + "/audio";
  let tracks = {22: blob};
  let onMessage;
  const page = {
    addEventListener(_, cb) { onMessage = cb; },
    postMessage(message) {
      onMessage({source: page, origin: host, data: {type: "evasion-music:reply", id: message.id, tracks}});
    },
    fetch: async () => Response.json(rawResponse),
  };
  class XHR {
    get responseText() { return ""; }
    get response() { return null; }
  }
  vm.runInNewContext(source("page"), {
    window: page, URL, Response, Headers, XMLHttpRequest: XHR, setTimeout, clearTimeout,
    location: { href: host, origin: host },
  });
  const endpoint = host + "/api/resources/v2/file-info";
  const matched = await (await page.fetch(endpoint + "?trackId=22")).json();
  assert.equal(matched.url, blob);
  assert.equal(matched.transport, "raw");
  assert.equal(matched.key, undefined);
  rawResponse = { downloadInfos: [input, { ...input, trackId: "23" }] };
  const batch = await (await page.fetch(endpoint + "/batch?trackIds=22,23")).json();
  assert.equal(batch.downloadInfos[0].url, blob);
  assert.equal(batch.downloadInfos[1].url, input.url);
  rawResponse = input;
  const unrelated = host + "/not-music?trackId=22";
  assert.deepEqual(await (await page.fetch(unrelated)).json(), input);
  tracks = null;
  assert.deepEqual(await (await page.fetch(endpoint + "?trackId=22")).json(), input);
});

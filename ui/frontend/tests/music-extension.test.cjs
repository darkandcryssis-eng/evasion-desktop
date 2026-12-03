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

test("worker lookup returns all listed IDs in a batch larger than four", async () => {
  const listeners = [];
  const ids = [11, 12, 13, 14, 15, 16].map(String);
  const context = vm.createContext({
    URL, AbortSignal,
    fetch: async (url) => {
      if (url.endsWith("/local-config.json")) return Response.json({token: "a".repeat(64)});
      if (url.endsWith("/music/status")) return Response.json({enabled: true});
      return Response.json({sources: [{tracksStorages: [{urlTemplate: raw + "%%", trackIds: ids.map(Number)}]}]});
    },
    chrome: {runtime: {
      getURL: (file) => "chrome-extension://test/" + file,
      onMessage: {addListener: (listener) => listeners.push(listener)},
    }},
  });
  vm.runInContext(source("worker"), context);
  const result = await new Promise((resolve) => {
    assert.equal(listeners[0]({type: "lookup", ids: [...ids, "11", "999"]}, {tab: {}, url: host + "/"}, resolve), true);
  });
  assert.deepEqual(Object.entries(result), ids.map((id) => [id, raw + id]));
});

test("metadata uses compatible list entries to restore nested track, album and artist fields", async () => {
  const listeners = [];
  let enabled = true;
  const context = vm.createContext({
    URL, AbortSignal,
    fetch: async (url) => {
      if (url.endsWith("/local-config.json")) return Response.json({token: "a".repeat(64)});
      if (url.endsWith("/music/status")) return Response.json({enabled});
      return Response.json({sources: [
        {tracks: {22: {title: "Restored", coverUri: "raw.githubusercontent.com/cover/%%",
          artists: [{id: 44, name: "Artist", coverUri: "https://example.org/off-site.png"}]}},
          albums: {33: {title: "Album restored", coverUri: "avatars.yandex.net/new/%%"}},
          artists: {44: {name: "Artist restored", coverUri: "https://avatars.yandex.net.example.org/spoof"}}},
        {supportedVersions: "^3.0", tracks: {22: {title: "Incompatible"}}},
      ]});
    },
    chrome: {runtime: {
      getURL: (file) => "chrome-extension://test/" + file,
      onMessage: {addListener: (listener) => listeners.push(listener)},
    }},
  });
  vm.runInContext(source("worker"), context);
  const input = {result: {tracks: [{id: 22, title: "Original", coverUri: "original/%%",
    artists: [{id: 44, name: "Original artist", coverUri: "avatars.yandex.net/artist/%%"}],
    albums: [{id: 33, title: "Original album"}]},
  {id: 99, title: "Unrelated"}]}};
  let onMessage;
  const page = {
    addEventListener(_, cb) { onMessage = cb; },
    postMessage({id, ids, type}) {
      assert.equal(type, "evasion-music:metadata");
      listeners[0]({type: "metadata", ids}, {tab: {}, url: host + "/"}, (meta) =>
        onMessage({source: page, origin: host, data: {type: "evasion-music:metadata-reply", id, meta}}));
    },
    fetch: async () => Response.json(input),
  };
  class XHR {
    get responseText() { return ""; }
    get response() { return null; }
  }
  vm.runInNewContext(source("page"), {
    window: page, URL, Response, Headers, XMLHttpRequest: XHR, setTimeout, clearTimeout,
    location: {href: host, origin: host},
  });
  const output = await (await page.fetch(host + "/api/artists/44/tracks")).json();
  assert.deepEqual(output.result.tracks, [
    {id: 22, title: "Restored", coverUri: "original/%%",
      artists: [{id: 44, name: "Artist restored", coverUri: "avatars.yandex.net/artist/%%"}],
      albums: [{id: 33, title: "Album restored", coverUri: "avatars.yandex.net/new/%%"}]},
    input.result.tracks[1],
  ]);
  enabled = false;
  assert.deepEqual(await (await page.fetch(host + "/api/artists/44/tracks")).json(), input);
});

test("bridge keeps every returned URL live when replacement audio exceeds the batch cache budget", async () => {
  const live = new Map();
  const allocated = [];
  let listener;
  let resolveReply;
  const page = {
    addEventListener(_, cb) { listener = cb; },
    postMessage(message) { if (message.type === "evasion-music:reply") resolveReply(message.tracks); },
  };
  vm.runInNewContext(source("bridge"), {
    window: page, location: {origin: host}, setInterval() {}, atob: (value) => value,
    Uint8Array: {from: (size) => ({length: Number(size) * 1024 * 1024})},
    Blob: class { constructor([bytes]) { this.size = bytes.length; } },
    URL: {
      createObjectURL(blob) {
        const url = "blob:" + host + "/" + allocated.length;
        allocated.push(url);
        live.set(url, blob.size);
        assert.ok([...live.values()].reduce((sum, size) => sum + size, 0) <= 64 * 1024 * 1024);
        return url;
      },
      revokeObjectURL(url) { live.delete(url); },
    },
    chrome: {runtime: {async sendMessage(message) {
      if (message.type === "lookup") return Object.fromEntries(message.ids.map((id) => [id, raw + id]));
      if (message.type === "audio") return message.trackId === "16" ? "4" : "20";
    }}},
  });
  const request = (id, ids) => new Promise((resolve) => {
    resolveReply = resolve;
    listener({source: page, origin: host, data: {type: "evasion-music:request", id, ids}});
  });
  const old = await request(1, ["10"]);
  const batch = await request(2, ["11", "12", "13", "14", "15"]);
  const replacements = Object.values(batch).filter(Boolean);
  assert.equal(replacements.length, 3);
  assert.ok(replacements.every((url) => live.has(url)));
  assert.equal(live.has(old["10"]), false);
  const small = await request(3, ["16"]);
  const full = await request(4, ["11", "12", "13", "17"]);
  assert.equal(full["17"], null);
  assert.ok(live.has(small["16"]), "rejected replacement must not evict the unpinned track");
});

test("page rewrites matched single and batch responses and preserves ordinary playback when off", async () => {
  const input = { trackId: "22", codec: "aac", key: "original", url: host + "/original" };
  let rawResponse = input;
  let status = 200;
  const blob = "blob:" + host + "/audio";
  let tracks = {22: blob};
  let onMessage;
  const page = {
    addEventListener(_, cb) { onMessage = cb; },
    postMessage(message) {
      onMessage({source: page, origin: host, data: {type: "evasion-music:reply", id: message.id, tracks}});
    },
    fetch: async () => Response.json(rawResponse, {status}),
  };
  class XHR {
    readyState = 0;
    responseType = "";
    open() { this.readyState = 1; }
    send() { this.readyState = 4; this.onload(); }
    get status() { return status; }
    get statusText() { return status === 200 ? "OK" : "Not Found"; }
    get responseText() { return JSON.stringify(rawResponse); }
    get response() { return this.responseType === "json" ? rawResponse : JSON.stringify(rawResponse); }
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
  rawResponse = {error: {name: "not-found"}};
  status = 404;
  const endpoint22 = endpoint + "?trackId=22&quality=hq";
  const disabled = await page.fetch(endpoint22);
  assert.equal(disabled.status, 404);
  assert.deepEqual(await disabled.json(), rawResponse);
  tracks = {22: blob};
  const recovered = await page.fetch(endpoint22);
  assert.equal(recovered.status, 200);
  const recoveredBody = await recovered.json();
  assert.equal(recoveredBody.fileInfo.url, blob);
  assert.equal(recoveredBody.fileInfo.quality, "hq");
  assert.equal(recoveredBody.error, undefined);
  const failedBatch = await page.fetch(endpoint + "/batch?trackIds=22,23");
  assert.equal(failedBatch.status, 200);
  const failedBatchBody = await failedBatch.json();
  assert.deepEqual(failedBatchBody.fileInfos.map((item) => item.trackId), ["22"]);
  for (const responseType of ["text", "json"]) {
    const xhr = new XHR();
    xhr.open("GET", endpoint22);
    xhr.responseType = responseType;
    await new Promise((resolve) => { xhr.onload = resolve; xhr.send(); });
    assert.equal(xhr.status, 200);
    assert.equal(xhr.statusText, "OK");
    const result = responseType === "json" ? xhr.response : JSON.parse(xhr.responseText);
    assert.equal(result.fileInfo.url, blob);
  }
});

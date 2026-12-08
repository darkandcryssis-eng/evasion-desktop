const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");
const source = readFileSync(path.join(__dirname, "../src/speedChart.ts"), "utf8");
const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
const exportsObject = {};
vm.runInNewContext(code, { exports: exportsObject });
const chart = exportsObject.speedChart;

test("empty speed history stays empty without synthetic activity", () => {
  const result = chart([]);
  assert.equal(result.count, 0);
  assert.equal(result.up.points, "");
  assert.equal(result.down.points, "");
  assert.equal(result.up.scale, 1024);
  assert.equal(result.down.scale, 1024);
});
test("speed chart rejects malformed values and clips history to two minutes", () => {
  const samples = [
    { at: "2026-11-11T10:00:00Z", up: 100, down: 100 },
    { at: "2026-11-11T10:03:00Z", up: 512, down: 2048 },
    { at: "bad", up: 3, down: 4 },
    { at: "2026-11-11T10:03:01Z", up: -1, down: Infinity },
  ];
  const result = chart(samples);
  assert.equal(result.count, 1);
  assert.equal(result.down.scale, 2048);
  assert.equal(result.up.scale, 1024);
  assert.equal(result.down.points, "600,8");
  assert.equal(result.current.up, 512);
});
test("idle traffic produces a flat zero line", () => {
  const result = chart([0, 1].map((second) => ({ at: `2026-11-11T10:00:0${second}Z`, up: 0, down: 0 })));
  assert.equal(result.down.points, "595,104 600,104");
  assert.equal(result.up.points, result.down.points);
});

test("large downloads do not flatten uploads and both lanes keep the same time axis", () => {
  const result = chart([0, 1].map((second) => ({ at: `2026-11-11T10:00:0${second}Z`, down: 1024 * 1024, up: 64 * 1024 })));
  assert.equal(result.down.scale, 1024 * 1024);
  assert.equal(result.up.scale, 64 * 1024);
  assert.equal(result.up.points, "595,8 600,8");
  assert.equal(result.down.points, result.up.points);
});

test("each direction rounds its scale up and keeps all plotted values inside it", () => {
  const result = chart([{ at: "2026-11-11T10:00:00Z", down: 1536, up: 3 * 1024 * 1024 }]);
  assert.equal(result.down.scale, 2048);
  assert.equal(result.up.scale, 4 * 1024 * 1024);
  assert.equal(result.down.points, "600,32");
  assert.equal(result.up.points, "600,32");
});

const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const source = fs.readFileSync(path.join(__dirname, "../src/serviceDetails.ts"), "utf8");
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.CommonJS },
});
const helpers = {};
new Function("exports", outputText)(helpers);
const { youtubeChecks, youtubeProbeStatus, domainInfo, telegramActivity } = helpers;

test("YouTube distinguishes a recent video reply from a media timeout or server change", () => {
  const now = Date.parse("2026-04-04T10:00:00Z");
  const health = { fresh: true, phase: "checking", mediaObserved: true, failures: 0,
    checkedAt: "2026-04-04T09:59:55Z", checks: [
      { target: "site", ok: true }, { target: "image", ok: true }, { target: "media_transport", ok: true },
    ] };
  assert.deepEqual(youtubeProbeStatus(health, now), { status: "Видеосервер ответил", tone: "ok" });
  for (const patch of [{ checks: [] }, { checkedAt: "" }, { failures: 1 }, { checkedAt: "2026-04-04T09:59:30Z" }])
    assert.deepEqual(youtubeProbeStatus({ ...health, ...patch }, now), { status: "Проверяем видеосервер", tone: "busy" });
  for (const patch of [{ fresh: false }, { mediaObserved: false }, { phase: "recovering" }, { phase: "network_down" }])
    assert.equal(youtubeProbeStatus({ ...health, ...patch }, now), undefined);
  health.phase = "degraded";
  health.checks[2] = { target: "media_transport", ok: false, reason: "timeout" };
  assert.deepEqual(youtubeProbeStatus(health, now), { status: "Видеосервер не ответил", tone: "fail" });
  assert.equal(youtubeProbeStatus(health, now + 31000), undefined);
});

test("YouTube keeps three ordered slots even for partial or reordered probes", () => {
  const health = { fresh: true, phase: "healthy", mediaObserved: true, checks: [
    { target: "site", ms: 209 }, { target: "unknown", ms: 19 }, { target: "media_transport", ms: 13 },
  ] };
  const rows = youtubeChecks(health, true);
  assert.deepEqual(rows.map(row => row.target), ["media_transport", "image", "site"]);
  assert.deepEqual(rows.map(row => row.check?.ms), [13, undefined, 209]);
  assert.equal(youtubeChecks({ ...health, mediaObserved: false }, true)[0].check, undefined);
});

test("old or disabled YouTube results never look like live traffic", () => {
  const previous = { fresh: true, mediaObserved: true, checks: [{ target: "image", ms: 82 }] };
  for (const [health, active] of [[previous, false], [{ ...previous, fresh: false }, true],
    [{ ...previous, phase: "mobile_allowlist" }, true], [undefined, true]]) {
    assert.deepEqual(youtubeChecks(health, active).map(row => row.check), [undefined, undefined, undefined]);
  }
});

test("domain counters use the loaded groups, never an internal group name or a fabricated count", () => {
  assert.equal(domainInfo([]).count, "—");
  const groups = [{ domains: ["one.example", "two.example"], active: "" }, { domains: ["two.example"], active: "" }];
  assert.deepEqual(domainInfo(groups), { count: "2", domains: "one.example, two.example", method: "Автоматически" });
  assert.equal(domainInfo(groups.map(g => ({ ...g, active: "A" }))).method, "A");
});

test("Telegram distinguishes fresh exchange, connected idle and stopped states", () => {
  const now = Date.parse("2026-04-04T10:00:00Z");
  const t = { running: true, phase: "online", lastDataAt: "2026-04-04T09:59:58Z" };
  assert.deepEqual(telegramActivity(t, now), { last: "Только что", exchange: "Идёт" });
  assert.equal(telegramActivity(t, now + 30000).exchange, "Ожидание");
  assert.equal(telegramActivity({ ...t, running: false }, now).exchange, "Остановлен");
  assert.equal(telegramActivity({ ...t, phase: "degraded" }, now).exchange, "Связь нестабильна");
  assert.equal(telegramActivity({ ...t, lastDataAt: "0001-01-01T00:00:00Z" }, now).last, "—");
  assert.deepEqual(telegramActivity(undefined, now), { last: "—", exchange: "—" });
});

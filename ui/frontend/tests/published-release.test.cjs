// Post-publication smoke tests, isolated to the verification branch.
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const tag = "v2.0.104";
const base = "https://github.com/darkandcryssis-eng/evasion-desktop/releases/download/" + tag + "/";
const digest = data => crypto.createHash("sha256").update(data).digest("hex");
async function asset(name) {
  let response;
  for (let n=0; n<=16; n++) {
    response = await fetch(base + name, {signal: AbortSignal.timeout(90000)});
    if (response.status !== 404 || !name.startsWith("Evasion-macOS") || n===16) break;
    await response.body?.cancel();
    await new Promise(resolve=>setTimeout(resolve,15000));
  }
  assert.equal(response.status, 200, name + " HTTP " + response.status);
  return Buffer.from(await response.arrayBuffer());
}

test("v2.0.104 Windows package verifies against the client's Ed25519 key", async () => {
  const [exe,sum,sig] = await Promise.all(["Evasion.exe","Evasion.exe.sha256","Evasion.exe.sig"].map(asset));
  const sha = digest(exe);
  assert.equal(sha, "cadb3de94348e081ee699ca7e24ca6d70a60edc5927030a6321af35c7320f2b2");
  assert.equal(exe.toString("ascii",0,2),"MZ");
  assert.equal(sum.toString().trim(),sha+" *Evasion.exe");
  assert.equal(sig.length,64);
  assert.equal(digest(sig),"0aec5d0621691955899c5679a606420173541472e9183df63ff67e001cd4efe2");
  const source = fs.readFileSync(path.resolve(__dirname,"../../internal/updatesign/key.go"),"utf8");
  const hex = source.match(/ReleasePublicKey = "([a-f0-9]{64})"/)[1];
  const pub = crypto.createPublicKey({type:"spki", format:"der", key:Buffer.from("302a300506032b6570032100"+hex,"hex")});
  const valid = (version,hash) => crypto.verify(null, Buffer.from("evasion-update-v1\n"+version+"\n"+hash),pub,sig);
  assert.ok(valid(tag,sha));
  assert.ok(!valid("v2.0.103",sha));
  assert.ok(!valid(tag,"0".repeat(64)));
  console.log("Published Windows SHA-256 and Ed25519 verified",tag,sha,exe.length);
});

test("v2.0.104 macOS archive has its published SHA-256", async () => {
  const [zip,sum] = await Promise.all(["Evasion-macOS.zip","Evasion-macOS.zip.sha256"].map(asset));
  assert.equal(zip.toString("ascii",0,2),"PK");
  const sha = digest(zip);
  assert.equal(sum.toString().trim(),sha+"  Evasion-macOS.zip");
  console.log("Published macOS SHA-256 verified",tag,sha,zip.length);
});

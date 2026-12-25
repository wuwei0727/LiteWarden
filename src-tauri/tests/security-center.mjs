import test from "node:test";
import assert from "node:assert/strict";
import {
  audit,
  groupReuse,
  localReport,
  compareReports,
  reminderKey,
  checkExposure,
} from "../../src/lib/securityCenter.ts";
import { strength } from "../../src/lib/strength.ts";
const entry = { id: "1", cipherType: 1, password: "password", uris: ["http://example.test"] };
const items = [
  entry,
  { ...entry, id: "2" },
  { ...entry, id: "3", deleted: true },
  { ...entry, id: "4", cipherType: 2 },
  { ...entry, id: "5", password: null, uris: [] },
];

test("five strength bands and simple patterns", () => {
  assert.deepEqual(
    ["password", "q3!R2b%p", "password8274", "password8274!q", "tL!3ob5G72i-Z@H%+c4w"].map((v) =>
      strength(v),
    ),
    [0, 1, 2, 3, 4],
  );
  assert.equal(strength("abcdefghabcdefgh"), 0);
  assert.equal(strength("myaccount2026!", "myaccount@test"), 2);
});
test("local checks exclude trash and non-login items without mutations", () => {
  const before = structuredClone(items);
  const result = audit(items);
  assert.deepEqual(
    result.map((r) => [r.reuse, r.http, r.web]),
    [
      [2, true, true],
      [2, true, true],
      [0, false, false],
    ],
  );
  assert.deepEqual(before, items);
});
test("HIBP query groups prefixes and ignores padding", async (t) => {
  const hash = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
  let count = 0;
  const request = t.mock.method(globalThis, "fetch", async (url, opts) => {
    assert.equal(url, "https://api.pwnedpasswords.com/range/" + hash.slice(0, 5));
    assert.equal(opts.headers["Add-Padding"], "true");
    assert.equal(opts.credentials, "omit");
    return new Response(hash.slice(5) + ":" + (++count === 1 ? "0" : "2"));
  });
  const run = () => checkExposure(items, new AbortController().signal, () => {});
  assert.equal((await run()).size, 0);
  assert.deepEqual([...(await run())], ["1", "2"]);
  assert.equal(request.mock.callCount(), 2);
});
test("failed and cancelled checks never report a clean result", async (t) => {
  const request = t.mock.method(globalThis, "fetch", async () => new Response("invalid"));
  await assert.rejects(checkExposure(items, AbortSignal.abort(), () => {}));
  assert.equal(request.mock.callCount(), 0);
  await assert.rejects(checkExposure(items, new AbortController().signal, () => {}));
});
test("directory boundaries, excluded URIs and saved factors", () => {
  const site = { ...entry, uris: ["https://login.github.com/auth"] };
  const [ok, unknown, never, otp, pk] = audit([
    site,
    { ...site, uris: ["github.com.fake.test"] },
    { ...site, uriEntries: [{ uri: site.uris[0], matchType: 5 }] },
    { ...site, hasTotp: true },
    { ...site, passkeys: [{}] },
  ]);
  assert.equal(ok.totp, "github.com");
  assert.equal(ok.passkey, "github.com");
  for (const row of [unknown, never, pk]) assert.ok(!row.totp && !row.passkey);
  assert.ok(!otp.totp && otp.passkey);
});
test("group reused passwords and compare local risk keys independently of dismissal", () => {
  const rows = audit(
    [...items, ...items.slice(0, 2).map((c) => ({ ...c, id: "new" + c.id, password: "second" }))],
    new Map([["1", 0]]),
  );
  assert.deepEqual(
    groupReuse(rows).map((group) => group.map((r) => r.c.id)),
    [
      ["1", "2"],
      ["new1", "new2"],
    ],
  );
  assert.equal(groupReuse(rows.slice(1))[1][0].reuse, 2);
  const report = localReport(rows);
  assert.equal(report.keys.length, 9);
  assert.doesNotMatch(JSON.stringify(report), /password|example|second/);
  assert.deepEqual(compareReports(report), { added: 0, resolved: 0 });
  assert.deepEqual(compareReports({ time: 0, keys: ["weak:1", "http:3"] }, report), {
    added: 1,
    resolved: 8,
  });
  assert.notEqual(reminderKey("http", entry), reminderKey("reuse", entry));
  assert.notEqual(reminderKey("http", entry), reminderKey("http", { ...entry, revisionDate: "later" }));
});

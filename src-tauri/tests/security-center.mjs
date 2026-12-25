import test from "node:test";
import assert from "node:assert/strict";
import { audit, strength, checkExposure } from "../../src/lib/securityCenter.ts";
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
    ["password", "q3!R2b%p", "r9Wj_Pl7$A2B", "qPz!f1Btu32*4_V", "tL!3ob5G72i-Z@H%+c4w"].map((v) =>
      strength(v),
    ),
    [0, 1, 2, 3, 4],
  );
  assert.equal(strength("abcdefghabcdefgh"), 0);
  assert.equal(strength("myaccount2026!", "myaccount@test"), 1);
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

const assert = require("node:assert/strict");
const { buildSync } = require("node:module").createRequire(
  require.resolve("vite"),
)("esbuild");
const { pinyin } = require("pinyin-pro");
const bundle = buildSync({
  entryPoints: ["src/lib/vaultSearch.ts"],
  platform: "node",
  packages: "external",
  format: "cjs",
  bundle: true,
  write: false,
});
const library = {};
new Function("module", "require", bundle.outputFiles[0].text)(library, require);
const { titleScore, rankRecent } = library.exports;
for (const [name, query] of [
  ["招商银行", "zsyh"],
  ["招商银行", "zhaoshangyinhang"],
  ["支付宝", "zhi fu bao"],
  ["QQ邮箱", "qqyx"],
  ["GitHub", "gh"],
  ["微信支付", "wxzf"],
]) {
  assert.ok(titleScore(query, { name }, pinyin) > 0, query);
}
const renamed = { name: "招商银行" };
assert.ok(titleScore("zsyh", renamed, pinyin) > 0);
renamed.name = "支付宝";
assert.equal(titleScore("zsyh", renamed, pinyin), 0);
assert.ok(
  titleScore("zfb", renamed, pinyin) <
    titleScore("zfb", { name: "zfb" }, pinyin),
);
const rows = ["site", "favorite", "one", "two"].map((cipherId, i) => ({
  cipherId,
  score: i === 0 ? 900 : 0,
}));
assert.deepEqual(
  rankRecent(rows, ["two", "one"]).map((r) => r.cipherId),
  ["site", "two", "one", "favorite"],
);
assert.equal(rows[1].cipherId, "favorite");
console.log("Search and recent ranking checks passed");

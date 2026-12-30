const { build } = require("node:module").createRequire(require.resolve("vite"))(
    "esbuild",
  ),
  http = require("node:http"),
  exec = require("node:util").promisify(require("node:child_process").execFile);
module.exports = async function run({ name, entry, mock, check, expected, interact }) {
  const out = await build({
    bundle: true,
    write: false,
    jsx: "automatic",
    stdin: {
      resolveDir: process.cwd(),
      loader: "tsx",
      contents: entry,
    },
    plugins: [
      {
        name: "mock",
        setup(b) {
          b.onResolve({ filter: /^@tauri-apps/ }, (a) => ({
            path: a.path,
            namespace: "mock",
          }));
          b.onLoad({ filter: /.*/, namespace: "mock" }, () => ({
            contents: mock,
          }));
        },
      },
    ],
  });
  const server = http.createServer((req, res) => {
    res.setHeader(
      "Content-Type",
      req.url === "/ui.js" ? "application/javascript; charset=utf-8" : "text/html; charset=utf-8",
    );
    res.end(
      req.url === "/ui.js"
        ? out.outputFiles[0].contents
        : '<main></main><script src="/ui.js"></script>',
    );
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const sid = name + "-" + Date.now();
  const browser = async (...args) =>
    (
      await exec("pwsh.exe", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "slipwing browser --session " +
          sid +
          " " +
          args.map((a) => "'" + a.replaceAll("'", "''") + "'").join(" ") +
          "; exit $LASTEXITCODE",
      ])
    ).stdout.trim();
  try {
    await browser("open", "http://127.0.0.1:" + server.address().port);
    const result = await browser("eval", check);
    if (result !== expected)
      throw Error(name + " unexpected actions: " + result);
    if (interact) await interact(browser);
    console.log(name + " passed");
  } finally {
    server.close();
    server.closeAllConnections();
    await browser("close");
  }
};

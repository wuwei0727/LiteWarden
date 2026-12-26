const { build } = require("node:module").createRequire(require.resolve("vite"))(
    "esbuild",
  ),
  http = require("node:http"),
  exec = require("node:util").promisify(require("node:child_process").execFile);
(async () => {
  const out = await build({
    bundle: true,
    write: false,
    jsx: "automatic",
    stdin: {
      resolveDir: process.cwd(),
      loader: "tsx",
      contents: `
import {createRoot} from "react-dom/client";
import LoginSave from "./src/components/LoginSave";
window.writes=[];
createRoot(document.querySelector("main")).render(<LoginSave/>)
`,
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
            contents: `
export async function listen(){return ()=>{}}
export async function invoke(_, {request:r}){
 if(r.op==='pending')return 'fixture';
 if(r.op==='load')return {loginReminder:true,users:[],folders:[],originalOrigin:'https://fixture.test',account:'demo',edit:{username:'demo',name:'sample',uri:'https://fixture.test',password:'fixture'}};
 if(r.op==='lookup')return [{id:'existing',name:'sample',folderId:null,revision:'v1'}];
 if(r.op==='save')window.writes.push(r.update);
}
`,
          }));
        },
      },
    ],
  });
  const server = http.createServer((req, res) => {
    res.setHeader(
      "Content-Type",
      req.url === "/ui.js" ? "application/javascript" : "text/html",
    );
    res.end(
      req.url === "/ui.js"
        ? out.outputFiles[0].contents
        : '<main></main><script src="/ui.js"></script>',
    );
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const sid = "save-" + Date.now();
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
    const result = await browser(
      "eval",
      `(async()=>{
 for(let i=0;i<40 && !document.querySelector('select[aria-label="保存方式"]');i++)await new Promise(r=>setTimeout(r,50));
 const s=document.querySelector('select[aria-label="保存方式"]'),btn=document.querySelector('button:not([type])');
 if(!s || s.value!=='' || !btn.disabled)throw Error('unsafe default');
 document.querySelector('form').requestSubmit();
 if(writes.length)throw Error('unexpected write');
 s.value='existing'; s.dispatchEvent(new Event('change',{bubbles:true}));
 await new Promise(r=>setTimeout(r,80));btn.click();
 await new Promise(r=>setTimeout(r,80));return writes.join(',');
})()`,
    );
    console.log(result);
    if (result !== '"existing"') throw Error("expected one confirmed update");
  } finally {
    server.close();
    server.closeAllConnections();
    await browser("close");
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

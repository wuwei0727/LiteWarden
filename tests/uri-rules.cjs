const run = require("./component-fixture.cjs");
async function test(){
const css=process.env.LW_EDITOR_CSS ? await fetch(process.env.LW_EDITOR_CSS).then(r=>r.text()) : "";
await run({
  name: "uri-rules",
  entry: `
import {createRoot} from "react-dom/client";
import {CipherEditor} from "./src/components/CipherEditor";
document.head.appendChild(document.createElement("style")).textContent=${JSON.stringify(css)};
const root=createRoot(document.querySelector("main"));
const entries=[["https://login.example.org/?q="+"x".repeat(300),null],["androidapp://org.demo",0],["https://host.example:8888",1],["litewarden://demo.exe",5]].map(([uri,matchType])=>({uri,matchType}));
window.render=(data,key)=>root.render(<CipherEditor key={key} mode="edit" folders={[]} initialCipher={{id:"demo",name:"Test",cipherType:1,fields:[],passkeys:[],uriEntries:entries,uris:entries.map(e=>e.uri),...data}} onCancel={()=>{}} onSaved={()=>{window.done=true}}/>);
window.render({},1);`,
  mock: `
export async function invoke(cmd,args){if(cmd==="update_cipher"){window.saved=structuredClone(args.input);return {}}}
export async function listen(){return ()=>{}}
export async function emit(){}
export const getCurrentWebviewWindow=()=>({});`,
  check: `(async()=>{
const tick=()=>new Promise(r=>setTimeout(r,60));
const controls=()=>[...document.querySelectorAll("button[aria-expanded]")].filter(b=>b.ariaLabel?.includes("匹配规则"));
const rule=()=>document.querySelector('[role=menu]:popover-open');
const tip=()=>document.querySelector('[role=tooltip]:popover-open');
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const pointer=(el,type)=>el.dispatchEvent(new PointerEvent(type,{bubbles:true,pointerType:"mouse"}));
const choices=()=>[...rule().querySelectorAll('[role=menuitemradio]')];
const check=(v,m)=>{if(!v)throw Error(m)};
const open=async i=>{controls()[i].scrollIntoView({block:"center"});await tick();controls()[i].click();await tick()};
await tick();
check(controls().length===3&&!rule(),"collapsed by default");
check(controls()[2].innerText.includes("含端口"),"existing badge");
const addr=document.querySelector('[aria-label="网站地址"]');
check(addr.value.length>300&&addr.title===addr.value,"full address");
if(${!!css}){
 for(const w of [320,380,585,850]){
  document.querySelector("main").style.cssText="height:620px;width:"+w+"px";
  await tick();
  const row=addr.parentElement,h=row.offsetHeight;
  check(row.scrollWidth<=row.clientWidth+1&&addr.clientWidth>0,"overflow "+w);
  await open(0);
  const r=rule().getBoundingClientRect();
  check(r.left>=0&&r.right<=innerWidth&&r.top>=0&&r.bottom<=innerHeight&&h===row.offsetHeight,"bounds "+w);
  check(r.width<=161&&!tip()&&!rule().innerText.includes("同端口优先"),"compact menu");
  pointer(choices()[0],"pointerover");
  await wait(150);check(!tip(),"delay");
  await wait(220);check(tip()?.innerText.includes("同端口优先"),"hover hint");
  const t=tip().getBoundingClientRect();
  check(t.left>=0&&t.right<=innerWidth&&t.top>=0&&t.bottom<=innerHeight,"tooltip bounds");
  check(w===320?t.left>=r.right:t.left>=r.right||t.right<=r.left,"no overlap");
  pointer(choices()[0],"pointerout");check(!tip(),"leave hides");
  document.activeElement.dispatchEvent(new KeyboardEvent("keydown",{key:"ArrowDown",bubbles:true}));
  check(document.activeElement===choices()[1],"keyboard");
  await wait(360);check(tip()?.innerText.includes("子域名"),"keyboard hint");
  document.activeElement.dispatchEvent(new KeyboardEvent("keydown",{key:"Escape",bubbles:true}));
  await tick();check(!rule()&&!tip()&&document.activeElement===controls()[0],"escape");
 }
}
await open(2);
if(${!!css}){
 rule().style.left=(innerWidth-rule().offsetWidth-10)+"px";
 pointer(choices()[2],"pointerover");await wait(360);
 check(tip()?.innerText.includes("地址含端口")&&tip().getBoundingClientRect().right<=rule().getBoundingClientRect().left,"left hint");
}
window.dispatchEvent(new Event("resize"));await tick();
check(!rule()&&!tip(),"resize dismisses menu");
for(const i of [1,2,3,5,6,0,4]){
 await open(0);
 check(choices().length===7,"seven choices");
 const label=choices()[i].querySelector("span").textContent;
 choices()[i].click();await tick();
 check(!rule()&&controls()[0].textContent.includes(label),"choice "+i);
}
await open(1);
check(choices()[1].ariaChecked==="true"&&choices().length===3,"preserve existing app rule");
controls()[1].click();await tick();
check(!rule(),"collapsed");
document.querySelector("form").requestSubmit();await tick();
check(window.done&&saved.uriEntries.map(e=>e.matchType).join(",")==="3,0,1,5","round trip");
render(saved,2);await tick();
check(controls()[0].innerText.includes("完全匹配")&&!rule(),"reopen");
await open(0);
check(choices()[4].ariaChecked==="true","saved choice");
document.querySelector('[aria-label="移除地址 1"]').click();await tick();
check(!rule()&&controls().length===2,"delete without moving expanded rule");
return "passed";
})()`,
  interact: css ? async browser => {
    await browser("set", "viewport", "360", "640");
    await browser("click", 'button[aria-label^="地址 2 的匹配规则"]');
    await browser("hover", '[role=menu]:popover-open > div:nth-child(6) > button');
    const hint = await browser("eval", 'document.querySelector("[role=tooltip]:popover-open")?.textContent');
    if (!hint.includes("正则表达式")) throw Error("hover: " + hint);
    await browser("click", '[role=menu]:popover-open > div:nth-child(6) > button');
    const selected = await browser("eval", 'document.querySelectorAll(":popover-open").length===0 && document.querySelectorAll("button[aria-haspopup=menu]")[1].textContent.includes("正则表达式")');
    if (selected !== "true") throw Error("selection: " + selected);
  } : undefined,
  expected: '"passed"',
});
}
test().catch(error=>{console.error(error);process.exitCode=1});

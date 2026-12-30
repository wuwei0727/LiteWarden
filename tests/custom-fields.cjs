const run = require("./component-fixture.cjs");
async function test() {
  const css = process.env.LW_EDITOR_CSS
    ? await fetch(process.env.LW_EDITOR_CSS).then(r => r.text()) : "";
  await run({
    name: "custom-fields",
    entry: `
import {createRoot} from "react-dom/client";
import {CipherEditor} from "./src/components/CipherEditor";
document.head.appendChild(document.createElement("style")).textContent=${JSON.stringify(css)};
const root=createRoot(document.querySelector("main"));
window.render=(data,key)=>root.render(<CipherEditor key={key} mode="edit" folders={[]} initialCipher={{id:"demo",name:"Test",cipherType:1,fields:[],passkeys:[],uris:[],...data}} onCancel={()=>{}} onSaved={()=>{window.done=true}}/>);
window.render({},1);`,
    mock: `
export async function invoke(cmd,args){if(cmd==="update_cipher"){window.saved=structuredClone(args.input);return {}}}
export async function listen(){return ()=>{}}
export async function emit(){}
export const getCurrentWebviewWindow=()=>({});`,
    check: `(async()=>{
const tick=()=>new Promise(r=>setTimeout(r,60));
const section=()=>document.querySelector('section[aria-label="自定义字段"]');
const rows=()=>[...section().querySelectorAll('input[placeholder="字段名"]')];
const values=()=>[...section().querySelectorAll('input[placeholder="字段值"]')];
const check=(v,m)=>{if(!v)throw Error(m)};
const click=async text=>{
 const b=[...section().querySelectorAll('button')].find(b=>b.ariaLabel===text||b.textContent.trim()===text);
 check(b,"missing "+text); b.click();await tick();
};
const type=async (input,text)=>{
 Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(input,text);
 input.dispatchEvent(new Event('input',{bubbles:true}));await tick();
};
await tick();
check(rows().length===0,"empty");
await click("添加其他字段");
check(document.activeElement===rows()[0],"autofocus");
await type(rows()[0],"工号");await type(values()[0],"123");
const tab=async (i,opts={})=>{
 const input=values()[i];input.focus();
 const event=new KeyboardEvent("keydown",{key:"Tab",bubbles:true,cancelable:true,...opts});
 input.dispatchEvent(event);await tick();return event.defaultPrevented;
};
check(!await tab(0,{shiftKey:true})&&rows().length===1,"back tab");
check(await tab(0)&&rows().length===2&&document.activeElement===rows()[1],"tab adds and focuses");
check(!await tab(1)&&!await tab(0)&&rows().length===2,"no extra blank rows");
await type(rows()[1],"备用码");await type(values()[1],"sample");
const before=section().offsetHeight;
await click("字段 2 的隐藏模式");
check(section().offsetHeight===before&&!section().querySelector("select,[aria-expanded]"),"no extra panel");
check(values()[1].type==="password"&&values()[0].type==="text","mask");
await click("显示备用码");check(values()[1].type==="text","reveal");
window.dispatchEvent(new Event("blur"));await tick();
check(values()[1].type==="password","remask");
if(${!!css}){
 for(const theme of ["light","dark"]){
  document.documentElement.style.colorScheme=theme;
  for(const w of [320,380,480,585,850]){
   document.querySelector("main").style.cssText="height:900px;width:"+w+"px";
   await tick();
   const area=section(),rect=el=>el.getBoundingClientRect();
   check(area.scrollWidth<=area.clientWidth+1,"overflow "+w);
   const a=rect(rows()[1]),b=rect(values()[1]);
   check(b.top>=a.bottom&&a.left===b.left,"stacking "+w);
   check(parseFloat(getComputedStyle(rows()[1]).fontSize)<parseFloat(getComputedStyle(values()[1]).fontSize),"smaller label");
   check(rect(area.lastElementChild).top>=b.bottom,"add button at bottom");
   const toggles=[...area.querySelectorAll("button[aria-pressed]")];
   check(rect(toggles[0]).left===rect(toggles[1]).left,"alignment");
  }
 }
}
await click("添加其他字段");
document.querySelector("form").requestSubmit();await tick();
check(window.done&&saved.fields.length===2&&saved.fields[1].fieldType===1&&saved.fields[1].value==="sample","save");
render(saved,2);await tick();
await type(rows()[0],"员工编号");
document.querySelector("form").requestSubmit();await tick();
check(saved.fields[0].name==="员工编号"&&saved.fields[0].value==="123","rename preserves value");
check(values()[1].type==="password"&&values()[0].value==="123","reopen");
await click("显示备用码");await click("删除字段 1");
check(rows()[0].value==="备用码"&&values()[0].type==="password","delete preceding");
await click("字段 1 的隐藏模式");
check(values()[0].value==="sample"&&values()[0].type==="text","switch back");
await click("删除字段 1");check(!rows().length,"delete last");
return "passed";
})()`,
    expected: '"passed"',
  });
}
test().catch(error=>{console.error(error);process.exitCode=1});

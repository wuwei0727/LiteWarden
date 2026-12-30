const run = require("./component-fixture.cjs");
async function test() {
  const css = process.env.LW_EDITOR_CSS
    ? await fetch(process.env.LW_EDITOR_CSS).then(r => r.text()) : "";
  await run({
    name: "card-editor",
    entry: `
import {createRoot} from "react-dom/client";
import {CipherEditor} from "./src/components/CipherEditor";
document.head.appendChild(document.createElement("style")).textContent=${JSON.stringify(css)};
const root=createRoot(document.querySelector("main"));
window.render=(data,key)=>root.render(<CipherEditor key={key} mode="edit" folders={[]} initialCipher={{id:"demo",name:"Test",cipherType:3,fields:[],passkeys:[],uris:[],...data}} onCancel={()=>{}} onSaved={()=>{window.done=true}}/>);
window.render({card:{brand:"Legacy",expMonth:"09",expYear:"2019"}},1);`,
    mock: `
export async function invoke(cmd,args){if(cmd==="update_cipher"){window.saved=structuredClone(args.input);return {}}}
export async function listen(){return ()=>{}}
export async function emit(){}
export const getCurrentWebviewWindow=()=>({});`,
    check: `(async()=>{
const tick=()=>new Promise(r=>setTimeout(r,60));
const field=label=>document.querySelector('[aria-label="'+label+'"]');
const check=(v,m)=>{if(!v)throw Error(m)};
const choose=async(label,value)=>{
 const el=field(label);
 if(el.tagName==="SELECT"){
   el.value=value;
   el.dispatchEvent(new Event("change",{bubbles:true}));
 }else{
   Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(el,value);
   el.dispatchEvent(new Event("input",{bubbles:true}));
 }
 await tick();
};
const save=async()=>{
 window.saved=null;
 document.querySelector("form").requestSubmit();
 await tick();
 return window.saved.card;
};
await tick();
check(field("卡片品牌").value==="Legacy"&&field("到期年份").value==="2019","legacy");
check(field("到期月份").value==="09","month format");
const labels=Array.from(field("卡片品牌").options,o=>o.label);
for(const label of ["American Express","Carte Blanche","Diners Club","Discover","JCB","Laser","Maestro","Mastercard","Visa","Visa Electron","银联","RuPay","其他"]) check(labels.includes(label),label);
if(${!!css}){
 for(const w of [320,420,840]){
  document.querySelector("main").style.cssText="height:680px;width:"+w+"px";
  await tick();
  const group=field("到期月份").closest("fieldset");
  check(group.scrollWidth<=group.clientWidth+1,"overflow "+w);
 }
}
await choose("卡片品牌","Amex");
await choose("到期月份","13");
check(!field("到期月份").checkValidity(),"invalid month");
await choose("到期月份","01");
check(document.activeElement===field("到期年份"),"auto advance");
const next=String(new Date().getFullYear()+1);
await choose("到期年份",next);
const card=await save();
check(card.brand==="Amex"&&card.expMonth==="1"&&card.expYear===next,"save");
render({card},2);await tick();
check(field("卡片品牌").selectedOptions[0].label==="American Express"&&field("到期年份").value===next,"reopen");
await choose("到期年份","2099");
check((await save()).expYear==="2099","manual year");
await choose("到期月份","");
await choose("到期年份","");
const cleared=await save();
check(cleared.expMonth===null&&cleared.expYear===null,"clear");
return "passed";
})()`,
    interact: async browser=>{
      await browser("click",'[aria-label="到期月份"]');
      await browser("keyboard","type","092030");
      const result=await browser("eval", 'Array.from(document.querySelectorAll("fieldset input")).map(el=>el.value).join("/")');
      if(result!=='"09/2030"')throw Error("keyboard "+result);
      await browser("press","Control+a");
      await browser("press","Backspace");
      await browser("press","Backspace");
      if(await browser("eval","document.activeElement.ariaLabel")!=='"到期月份"') throw Error("backspace "+await browser("eval","[document.activeElement.outerHTML,document.activeElement.value]"));
    },
    expected: '"passed"',
  });
}
test().catch(error=>{console.error(error.stderr||error.message);process.exitCode=1});

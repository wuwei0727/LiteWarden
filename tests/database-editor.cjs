const run = require("./component-fixture.cjs");
async function test() {
  const css = process.env.LW_EDITOR_CSS
    ? await fetch(process.env.LW_EDITOR_CSS).then(r => r.text()) : "";
  await run({
    name: "database-editor",
    entry: `
import {createRoot} from "react-dom/client";
import {isDatabase,databaseSearch} from "./src/lib/databaseEntry";
Object.assign(window,{isDatabase,databaseSearch});
import {CipherDetail} from "./src/components/CipherDetail";
import {CipherEditor} from "./src/components/CipherEditor";
document.head.appendChild(document.createElement("style")).textContent=${JSON.stringify(css)};
window.addEventListener("error",e=>window.thrown=e.message);const root=createRoot(document.querySelector("main"));
window.render=(data,key)=>root.render(<CipherEditor key={key} mode="edit" folders={[]} initialCipher={{id:"demo",name:"Test",fields:[],passkeys:[],desktopRules:[],uris:[],...data}} onCancel={()=>{}} onSaved={()=>{window.done=true}}/>);
window.detail=(data)=>root.render(<CipherDetail cipher={{...data,id:"demo",passkeys:[],desktopRules:[],uris:[]}} onCopy={async(value,label,secret)=>{window.copyResult={value,label,secret};return true}}/>);
root.render(<CipherEditor mode="create" folders={[]} initialName="Demo" initialPassword="previous-login" onCancel={()=>{}} onSaved={()=>{}}/>);`,
    mock: `
export async function invoke(cmd,args){if(cmd==="update_cipher"||cmd==="create_cipher"){window.saved=structuredClone(args.input);return {}}}
export async function listen(){return ()=>{}}
export async function emit(){}
export async function getVersion(){return "test"}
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
 return window.saved;
};
await tick();
const click=async text=>{
 const el=[...document.querySelectorAll("button")].find(b=>b.textContent.trim()===text||b.ariaLabel===text);
 check(el,"missing "+text);el.click();await tick();
};
await click("数据库");
check(field("类型").options.length===9,"engines");
await choose("类型","PostgreSQL");
await choose("服务器","local.example");
await choose("密码"," demo-secret ");
await choose("连接选项","private-option");
check(field("密码").type==="password"&&field("连接选项").type==="password","masked");
await click("显示密码");check(field("密码").type==="text","visible");
window.dispatchEvent(new Event("blur"));await tick();
check(field("密码").type==="password","masked again");
await choose("端口","65536");check(!(await save()),"invalid port");
await choose("端口","5432");
await click("添加其他字段");
check(document.activeElement===field("字段名 1"),"focus");
await choose("字段名 1","区域");await choose("区域","Test");
const snap=await save();
check(snap.cipherType===2&&isDatabase(snap)&&!snap.password&&!snap.username&&!snap.uris.length,"secure note");
check(!isDatabase({...snap,fields:[]}),"separate ordinary notes");
check(databaseSearch(snap).includes("local.example")&&!databaseSearch(snap).includes("secret"),"search");
check(snap.fields.filter(f=>f.fieldType===1).length===2,"hidden flags");
render(snap,2);await tick();
check(field("类型").value==="PostgreSQL"&&field("密码").value===" demo-secret "&&field("区域").value==="Test","reopen");
await choose("数据库名","example");
const updated=await save();
check(updated.fields.length===snap.fields.length+1,"edit");
detail(updated);await tick();
const text=document.body.innerText;
check(text.includes("PostgreSQL")&&text.includes("example")&&!text.includes("demo-secret")&&!text.includes("private-option")&&!text.includes("LW-DB1"),"detail");
const passwordLabel=[...document.querySelectorAll("section div")].find(el=>el.textContent==="密码");
passwordLabel.parentElement.parentElement.querySelector("button").click();await tick();
check(window.copyResult.secret&&window.copyResult.value===" demo-secret ","sensitive copy");
check(!window.thrown,window.thrown);
return "passed";
})()`,
    expected: '"passed"',
  });
}
test().catch(error=>{console.error(error.stderr||error.message);process.exitCode=1});

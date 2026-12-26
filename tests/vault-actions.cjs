const run = require("./component-fixture.cjs");
run({
  name: "vault-actions",
  entry: `
import {createRoot} from "react-dom/client";
import {useVaultActions} from "./src/components/VaultActions";
window.writes=[];
const rows=Array.from({length:6},(_,i)=>({id:String(i),name:"Demo",username:"test",password:"fake",uris:["https://example.test"],revisionDate:"2025-01-01",cipherType:1,passkeys:[],desktopRules:[],fields:[],...([{}, {}, {organizationId:"org"},{deleted:true},{hasTotp:true},{password:"different"}][i])}));
function Test(){
 const a=useVaultActions({rows,snapshot:{folders:[{id:"f",name:"Work"}]},toast:s=>window.statusText=s,updated:()=>{},copy:async(v,l,secret)=>writes.push(secret?"password":"username")});
 return <>{a.toolbar}<button id="item" onContextMenu={e=>a.context(e,rows[0])} onKeyDown={e=>a.shortcut(e,rows[0])}>Item</button></>
}
createRoot(document.querySelector("main")).render(<Test/>)
`,
  mock: `export async function invoke(cmd,{cipherId,action,revision}){
 if(cmd!=="change_vault_metadata"||!revision)throw Error();
 if(action.kind==="favorite"&&cipherId==="1")throw Error("stale");
 writes.push([cipherId,action.kind,action.value].join("-"));
 return {};
}`,
  check: `(async()=>{
 const wait=()=>new Promise(r=>setTimeout(r,70));
 await wait();
 const click=async text=>{const b=[...document.querySelectorAll('button')].find(b=>b.textContent.includes(text));if(!b||b.disabled)throw Error(text);b.click();await wait()};
 const boxes=()=>document.querySelectorAll('dialog input');
 const select=async v=>{const s=document.querySelector('dialog select');s.value=v;s.dispatchEvent(new Event('change',{bubbles:true}));await wait()};
 await click("查找重复");
 if(boxes().length!==2 || [...boxes()].some(c=>c.checked))throw Error("duplicate filter");
 boxes()[0].click();await wait();boxes()[1].click();await wait();
 if(![...document.querySelectorAll("button")].some(b=>b.disabled&&b.textContent.includes("保留")))throw Error("retain");
 boxes()[1].click();await wait();await click("将勾选");if(writes.length)throw Error("early write");
 await click("确认移入");
 await click("批量管理");await click("全选");await select("f");await click("移动");await click("确认移至");
 await click("批量管理");await click("全选");await click("收藏");await click("确认收藏");
 if(!window.statusText.includes("1/4"))throw Error("partial count");
 await click("快捷键");await select("X");await click("关闭");
 const item=document.querySelector("#item");item.focus();
 for(const [key,repeat] of [["u",false],["x",true],["x",false]])item.dispatchEvent(new KeyboardEvent("keydown",{key,repeat,bubbles:true,ctrlKey:true,altKey:true}));
 item.dispatchEvent(new MouseEvent("contextmenu",{bubbles:true}));await wait();await click("复制密码");
 return writes.join(",");
})()`,
  expected:
    '"0-trash-,0-folder-f,1-folder-f,4-folder-f,5-folder-f,0-favorite-true,username,password"',
});

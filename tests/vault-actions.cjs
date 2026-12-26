const run = require("./component-fixture.cjs");
run({
  name: "vault-actions",
  entry: `
import {createRoot} from "react-dom/client";
import {useState} from "react";
import SecurityCenter from "./src/components/SecurityCenter";
import {useVaultActions} from "./src/components/VaultActions";
window.writes=[];window.retries=0;
const rows=Array.from({length:6},(_,i)=>({id:String(i),name:"Demo",username:"test",password:"fake",uris:["https://example.test"],revisionDate:"2025-01-01",cipherType:1,passkeys:[],desktopRules:[],fields:[],...([{}, {}, {organizationId:"org"},{deleted:true},{hasTotp:true},{password:"different"}][i])}));
window.fixture={ciphers:rows,profile:{id:"demo",serverUrl:"demo"}};
function Test(){
 const [filtered,filter]=useState(false);
 const visible=filtered?rows.slice(1):rows;
 const a=useVaultActions({rows:visible,inVault:true,snapshot:{...window.fixture,folders:[{id:"f",name:"Work"}]},toast:s=>window.statusText=s,updated:()=>{},copy:async(v,l,secret)=>writes.push(secret?"password":"username")});
 return <>{a.toolbar}{a.selection}{a.footer}{a.overlays}
 <SecurityCenter snapshot={{ciphers:rows,folders:[],profile:{id:"demo",serverUrl:"demo"}}} onDuplicates={a.reviewDuplicates} onView={()=>{}}/>
 <button onClick={()=>filter(!filtered)}>筛选</button>
 {a.managing && visible.map(c=><button key={c.id} disabled={!a.writable(c)} onClick={()=>a.toggle(c)}>条目{c.id}</button>)}
 <button id="item" onContextMenu={e=>a.context(e,rows[0])} onKeyDown={e=>a.shortcut(e,rows[0])}>Item</button></>
}
createRoot(document.querySelector("main")).render(<Test/>)
`,
  mock: `export async function invoke(cmd,{targets,action}={}){
 if(cmd==="sync_vault"){
   window.retries++;
   return {...window.fixture,ciphers:window.fixture.ciphers.map(c=>({...c,revisionDate:"v2"}))};
 }
 if(action.kind==="folder"&&targets[0].revision!=="v2")throw "条目版本已变化或无法核对，未写入。";

 if(cmd!=="change_vault_metadata"||!targets.length||targets.some(t=>!t.revision))throw Error();
 if(action.kind!=="trash" && targets.length!==4)throw Error("expected one batch");
 const completed=[];
 for(const {id} of targets){
   if(action.kind==="favorite"&&id==="1")break;
   writes.push([id,action.kind,action.value].join("-"));
   completed.push(id);
 }
 return {snapshot:{ciphers:completed.map(id=>({id,folderId:"f",favorite:true}))},completed,error:completed.length!==targets.length?"云端更新失败":null};
}`,
  check: `(async()=>{
 const wait=()=>new Promise(r=>setTimeout(r,70));
 await wait();
 const click=async text=>{const b=[...document.querySelectorAll('button')].find(b=>b.getAttribute("aria-label")===text||b.textContent.includes(text));if(!b||b.disabled)throw Error(text);b.click();await wait()};
 const boxes=()=>document.querySelectorAll('dialog input');
 const duplicates=()=>document.querySelectorAll('section input[type=checkbox]');
 const select=async v=>{const s=document.querySelector('dialog[open] select,fieldset select');s.value=v;s.dispatchEvent(new Event('change',{bubbles:true}));await wait()};
 await click("筛选");await click("重复条目 · 1 组");
 if(document.querySelector('dialog[open]')||!document.querySelector('h2')?.textContent.includes("重复条目"))throw Error("duplicate page");
 if(duplicates().length!==2 || [...duplicates()].some(c=>c.checked))throw Error("duplicate filter");
 duplicates()[0].click();await wait();duplicates()[1].click();await wait();
 if(![...document.querySelectorAll("button")].some(b=>b.disabled&&b.textContent.includes("保留")))throw Error("retain");
 duplicates()[1].click();await wait();await click("将勾选");if(writes.length)throw Error("early write");
 if(boxes().length || !document.querySelector("dialog[open]"))throw Error("review only");
 await click("确认移入");await click("返回安全中心");
 await click("筛选");await click("批量管理");
 if(document.querySelector("dialog[open]"))throw Error("unexpected dialog");
 await click("条目0");await click("筛选");await click("全选当前");
 if(!document.body.textContent.includes("已选 4 条"))throw Error("selection across filters");
 await select("f");await click("移动");
 if(document.querySelectorAll("dialog[open] .lw-scroll [title=Demo]").length!==4||writes.length!==1)throw Error("review selection");
 await click("返回");await click("移动");await click("确认移至");
 if(window.retries!==1)throw Error("version refresh");
 await click("筛选");await click("批量管理");await click("全选");await click("清空");
 if(!document.querySelector("fieldset").disabled)throw Error("clear");
 window.dispatchEvent(new KeyboardEvent("keydown",{key:"Escape"}));await wait();
 if(document.querySelector("fieldset"))throw Error("escape");
 await click("批量管理");await click("全选");await click("收藏");await click("确认收藏");
 if(!document.querySelector('[role=alert]')?.textContent.includes("成功 1/4")||!document.body.textContent.includes("已选 3 条"))throw Error("partial count");
 await click("完成");
 await click("快捷键");
 const inputs=document.querySelectorAll("dialog[open] input");
 if(inputs.length!==3 || document.querySelector("dialog[open] select"))throw Error("shortcut inputs");
 const field=inputs[0];field.focus();
 const press=async key=>{field.dispatchEvent(new KeyboardEvent("keydown",{key,bubbles:true,cancelable:true}));await wait()};
 await press("p");if(field.value!=="U"||!document.querySelector("dialog [role=alert]"))throw Error("duplicate key");
 await press("8");if(field.value!=="U")throw Error("invalid key");
 await press("a");await press("x");
 if(field.value!=="X"||JSON.parse(localStorage.getItem("vault.list.shortcuts.v1"))[0]!=="X")throw Error("save shortcut");
 await click("关闭");
 const item=document.querySelector("#item");item.focus();
 for(const [key,repeat] of [["u",false],["x",true],["x",false]])item.dispatchEvent(new KeyboardEvent("keydown",{key,repeat,bubbles:true,ctrlKey:true,altKey:true}));
 item.dispatchEvent(new MouseEvent("contextmenu",{bubbles:true}));await wait();await click("复制密码");
 return writes.join(",");
})()`,
  expected:
    '"0-trash-,0-folder-f,1-folder-f,4-folder-f,5-folder-f,0-favorite-true,username,password"',
});

const run = require("./component-fixture.cjs");
run({
  name: "totp-choice",
  entry: `
import {createRoot} from "react-dom/client";
import Popup from "./src/components/AutofillPopup";
window.actions=[];
createRoot(document.querySelector("main")).render(<Popup/>);`,
  mock: `
export async function listen(name,cb){window.show=payload=>cb({payload});return ()=>{}}
export async function invoke(cmd,arg){if(arg.action!=="ready")window.actions.push([arg.action,arg.index,arg.other].filter(v=>v!==undefined))}
export async function emit(){}
export const getCurrentWebviewWindow=()=>({});`,
  check: `(async()=>{
 const data={id:1,site:"example.org",mode:"totp",selected:null,
   rows:["Alpha","Beta"].map(name=>({name,username:"same",hosts:[]})),codes:[["123456",1],["654321",20]]};
 const render=async expanded=>{
   window.show({...data,expanded});
   await new Promise(resolve=>setTimeout(resolve,100));
   if(document.querySelector('[type=checkbox]')||/绑定|填入并记住|仅填这次/.test(document.body.innerText))throw Error("extra control");
 };
 const click=name=>[...document.querySelectorAll("button")].find(b=>b.innerText.includes(name)).click();
 await render(false);
 if(document.body.innerText.includes("换码后"))throw Error("Unexpected wait");
 click("Beta");
 click("Alpha");
 await render(true);
 click("Beta");
 const login={...data,id:2,site:"chatgpt.com",mode:"username",
   rows:[{...data.rows[0],hasPassword:true,follow_password:true,code_site:"openai.com"},data.rows[1]]};
 for(const expanded of [false,true]){
   window.show({...login,expanded});
   await new Promise(resolve=>setTimeout(resolve,100));
   const button=[...document.querySelectorAll("button")].find(b=>b.innerText.includes("Alpha"));
   if(!button?.innerText.includes("*.openai.com"))throw Error("Destination missing");
   if(document.body.innerText.includes("仅填账号") || (expanded&&!document.body.innerText.includes("下一步自动填密码")))throw Error("Split login hint");
   button.click();
   if(expanded)click("Beta");
 }
 const unrelated={...login.rows[0],manual:true,related:false,hosts:["other.example"],hasTotp:true,code_site:undefined};
 window.show({...login,id:3,expanded:true,rows:[unrelated,login.rows[1]]});
 await new Promise(r=>setTimeout(r,100));
 if(document.querySelectorAll('[role="option"]').length!==1 || document.body.innerText.includes("other.example"))throw Error("Unrelated login suggested");
 click("Beta");
 const input=document.querySelector("input");
 Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(input,"other.example");
 input.dispatchEvent(new Event("input",{bubbles:true}));
 await new Promise(r=>setTimeout(r,100));
 if(!document.body.innerText.includes("2FA"))throw Error("Missing code badge");
 click("other.example");
 return window.actions.map(a=>a.join(":")).join(",");
})()`,
  expected: '"choose:1,choose:0,pick-code:1,choose:0:openai.com,choose:0:openai.com,choose:1,choose:1,choose:0"',
}).catch(error=>{console.error(error);process.exitCode=1});

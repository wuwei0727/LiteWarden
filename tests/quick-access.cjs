const run = require("./component-fixture.cjs");
run({
  name: "quick",
  entry: `
import {createRoot} from "react-dom/client";
import {QuickAccessWindow} from "./src/components/QuickAccessWindow";
window.writes=[];
createRoot(document.querySelector("main")).render(<QuickAccessWindow/>)
`,
  mock: `
export async function emit(){}; export async function getVersion(){return 'test'}; export const getCurrentWebviewWindow=()=>({isVisible:async()=>true});
export async function listen(name,cb){window[name]=cb;return ()=>{}}
export async function invoke(cmd,arg){
 const ciphers=Array.from({length:10},(_,i)=>({id:String(i),cipherType:1,name:i===7?'招商银行':i===8?'login.example.org':i===9?'e-x-a-m-p-l-e':'Item '+i,username:'user'+i,password:'fake',fields:[],uris:[],passkeys:[],desktopRules:[]}));
 if(cmd==='get_quick_access_context')return {status:'unlocked',ciphers,ranked:ciphers.map(c=>({cipherId:c.id,score:0})),email:'demo',serverUrl:'fixture',target:{exeName:'demo'},targetGeneration:1};
 if(cmd==='execute_quick_fill'){writes.push('fill'+arg.cipherId);return {completed:true}}
 if(cmd==='copy_secret')writes.push(arg.text)
}
`,
  check: `(async()=>{
 const wait=ms=>new Promise(r=>setTimeout(r,ms));
 await wait(350);
 const key=(key,opt={})=>window.dispatchEvent(new KeyboardEvent('keydown',{key,...opt}));
 key('k',{ctrlKey:true});
 const input=document.activeElement;
 if(input.tagName!=='INPUT')return 'no input '+document.body.innerText.slice(0,100);
 key('PageDown');await wait(80);key('c',{ctrlKey:true});await wait(80);
 Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,'zsyh');
 input.dispatchEvent(new Event('input',{bubbles:true}));await wait(400);
 key('Enter',{isComposing:true});key('Enter',{repeat:true});await wait(80);
 key('Enter');await wait(140);
 Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,'example');
 input.dispatchEvent(new Event('input',{bubbles:true}));await wait(200);
 const rows=[...document.querySelectorAll('[role=button]')].map(el=>el.textContent);
 if(!rows.some(text=>text.includes('login.example.org'))||rows.some(text=>text.includes('e-x-a-m-p-l-e')))throw Error('Unrelated fuzzy hit');
 return writes.join(',');
})()`,
  expected: '"user6,fill7"',
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

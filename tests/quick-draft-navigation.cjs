const run = require("./component-fixture.cjs");
run({
  name: "quick-draft-navigation",
  entry: `
import {createRoot} from "react-dom/client";
import {QuickAccessWindow} from "./src/components/QuickAccessWindow";
document.head.insertAdjacentHTML('beforeend','<style>.hidden{display:none}</style>');
window.removed=[];
window.fills=0;
createRoot(document.querySelector("main")).render(<QuickAccessWindow/>);
`,
  mock: `
export async function emit(){};
export async function getVersion(){return 'test'};
export const getCurrentWebviewWindow=()=>({isVisible:async()=>true});
export async function listen(name,cb){window[name]=cb;return ()=>{}}
export async function invoke(cmd,arg){
 if(cmd==='get_quick_access_context')return {
   status:'unlocked',email:'demo',serverUrl:'fixture',
   target:{exeName:'demo'},targetGeneration:1,codeSites:{cipher:'partner.test'},
   registrations:Array.from({length:6},(_,i)=>[String(i),'demo'+i+'.test']).filter(([id])=>!removed.includes(id)),
   ciphers:[{id:'cipher',cipherType:1,name:'Example',username:'demo',password:'fake',fields:[],uris:[],passkeys:[],desktopRules:[]}],
   ranked:[{cipherId:'cipher',score:0}]
 };
 if(cmd==='registration_draft'){
   if(arg.remove){removed.push(arg.id);return null}
   return {name:'Original draft',username:'test-user',password:'fixture-only',uri:'https://demo0.test',folders:[],email:'demo',serverUrl:'fixture'};
 }
 if(cmd==='execute_quick_fill'){window.lastFill=arg;window.fills++;return {completed:true}}
}
`,
  check: `(async()=>{
 const wait=async test=>{for(let i=0;i<60;i++){if(test())return;await new Promise(r=>setTimeout(r,25))}throw Error('Assertion failed: '+test)};
 const button=text=>[...document.querySelectorAll('button')].find(b=>b.textContent.trim()===text&&b.getClientRects().length);
 const setValue=(input,value)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,value);input.dispatchEvent(new Event('input',{bubbles:true}))};
 const trigger=()=>document.querySelector('[aria-controls="quick-access-drafts"]');
 await wait(()=>trigger());
 if(!document.body.innerText.includes('*.partner.test'))throw Error("Missing code destination");
 document.querySelector('[data-fill-actions] button').click();
 await wait(()=>window.lastFill);
 if(lastFill.shownSite!=='partner.test'||lastFill.cipherId!=='cipher')throw Error('Wrong quick route');
 window.fills=0;
 if(document.querySelector('#quick-access-drafts'))throw Error('Draft list must start closed');
 trigger().click();
 await wait(()=>document.querySelector('#quick-access-drafts'));
 window.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter'}));
 if(fills)throw Error('Popover Enter must not fill a password');
 document.querySelector('[aria-label="查看 demo0.test 草稿详情"]').click();
 await wait(()=>button('返回'));
 const name=[...document.querySelectorAll('input')].find(i=>i.value==='Original draft');
 setValue(name,'Changed draft');
 await wait(()=>name.value==='Changed draft');
 button('返回').click();
 await wait(()=>button('继续编辑'));
 if(document.querySelector('dialog[open]')||removed.length)throw Error('Back must not discard or ask to discard');
 button('继续编辑').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
 if(fills)throw Error('Resume Enter must not fill a password');
 button('继续编辑').click();
 await wait(()=>button('返回'));
 if(!name.isConnected||name.value!=='Changed draft')throw Error('Back lost form state');
 window.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}));
 await wait(()=>button('继续编辑'));
 if(removed.length)throw Error('Escape discarded the draft');
 trigger().click();
 await wait(()=>document.querySelector('#quick-access-drafts'));
 document.querySelector('[aria-label="查看 demo0.test 草稿详情"]').click();
 await wait(()=>button('返回'));
 if(name.value!=='Changed draft')throw Error('Reopening registration lost edits');
 button('放弃草稿').click();
 await wait(()=>document.querySelector('dialog[open]'));
 if(removed.length)throw Error('Discard must wait for confirmation');
 [...document.querySelectorAll('dialog button')].find(b=>b.textContent==='放弃草稿').click();
 await wait(()=>removed.length===1&&button('新增'));
 if(removed[0]!=='0')throw Error('Wrong draft removed');
 button('新增').click();
 await wait(()=>button('返回'));
 const newName=[...document.querySelectorAll('input')].find(i=>i.value==='demo');
 setValue(newName,'New unfinished draft');
 await wait(()=>newName.value==='New unfinished draft');
 button('返回').click();
 await wait(()=>button('继续编辑'));
 button('继续编辑').click();
 await wait(()=>button('返回'));
 if(!newName.isConnected||newName.value!=='New unfinished draft')throw Error('New draft lost edits');
 return 'passed';
})()`,
  expected: '"passed"',
}).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

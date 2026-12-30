const run = require("./component-fixture.cjs");
run({
  name: "quick-actions",
  entry: `
import {createRoot} from "react-dom/client";
import {QuickAccessWindow} from "./src/components/QuickAccessWindow";
window.actions=[];
window.bound=null;
window.web=false;
createRoot(document.querySelector("main")).render(<QuickAccessWindow/>);
`,
  mock: `
export async function emit(){}
export async function getVersion(){return 'test'}
export const getCurrentWebviewWindow=()=>({isVisible:async()=>true});
export async function listen(name,cb){window[name]=cb;return ()=>{}}
export async function invoke(cmd,arg){
 if(cmd==='get_quick_access_context'){
   const ciphers=['First','Second'].map(id=>({id,name:id,username:id,cipherType:1,hasTotp:id==='Second',fields:[],uris:[],passkeys:[],desktopRules:[]}));
   const ranked=ciphers.map(c=>({cipherId:c.id,score:0,reason:web?(c.id==='Second'?'domainMatch':'recentUsed'):c.id===bound?'remembered':null}));
   return {status:'unlocked',email:'demo',serverUrl:'fixture',target:{exeName:'demo',isBrowser:web,browserUrl:web?'https://site.example':null},targetGeneration:1,ciphers,ranked:bound?ranked.reverse():ranked};
 }
 if(cmd==='bind_target_to_cipher'){window.bound=arg.cipherId;return 'OK'}
 if(cmd==='execute_quick_fill'){actions.push(arg);return {completed:true}}
 if(cmd==='copy_secret')actions.push('unexpected copy');
}
`,
  check: `(async()=>{
 const wait=async test=>{for(let i=0;i<80;i++){if(test())return;await new Promise(r=>setTimeout(r,25))}throw Error('Failed: '+test+' '+JSON.stringify(actions))};
 const bar=()=>document.querySelector('[data-fill-actions]');
 const button=text=>[...bar().querySelectorAll('button')].find(b=>b.textContent.trim()===text);
 const key=key=>window.dispatchEvent(new KeyboardEvent('keydown',{key}));
 await wait(()=>bar()&&button('记住此账号'));
 if(button('仅填动态码')||document.querySelector('[title="填充偏好设置"]'))throw Error('unexpected control');
 key('ArrowDown');
 await wait(()=>button('仅填动态码'));
 button('记住此账号').click();
 await wait(()=>bar().innerText.includes('已记住')&&button('仅填动态码'));
 const checkFill=async (trigger,mode)=>{
   const n=actions.length;
   trigger();
   await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
   await wait(()=>actions.length===n+1&&!button('填充').disabled);
   const a=actions[n];
   if(a.mode!==mode||a.cipherId!=='Second'||a.copyTotpAfter||a.clearBeforeType===false)throw Error(JSON.stringify(a));
 };
 for(const [text,mode] of [['仅填密码','password'],['填充并提交','submit'],['仅填动态码','totp']]){
   await checkFill(()=>button(text).click(),mode);
   await checkFill(()=>document.querySelector('[role="button"] button[title="填充"]').click(),'smart');
   await checkFill(()=>key('Enter'),'smart');
 }
 await checkFill(()=>button('填充').click(),'smart');
 window.web=true;
 window['quick-access-target-changed']({});
 await wait(()=>!bar().innerText.includes('已记住')&&!button('记住此账号'));
 await wait(()=>document.querySelectorAll('[role="button"] button[title="填充"]').length===1&&button('仅填动态码'));
 if(document.body.innerText.includes('First'))throw Error('unrelated recent login shown');
 const input=document.querySelector('input');
 Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,'First');
 input.dispatchEvent(new Event('input',{bubbles:true}));
 await wait(()=>document.body.innerText.includes('First'));
 return 'passed';
})()`,
  expected: '"passed"',
}).catch(error=>{console.error(error);process.exitCode=1});

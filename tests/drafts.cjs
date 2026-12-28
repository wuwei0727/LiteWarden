const run = require("./component-fixture.cjs");
run({
  name: "drafts",
  entry: `
import {createRoot} from "react-dom/client";
import DraftsView from "./src/components/DraftsView";
createRoot(document.querySelector("main")).render(<DraftsView/>);
`,
  mock: `
let rows = Array.from({length: 12}, (_, i) => ({
  id: String(i), source: 'registration', site: 'demo'+i+'.test',
  username: 'user'+i, partial: false, hasPassword: !!i
}));
let edit = {name:'demo',username:'user0',uri:'https://demo0.test',password:'',folderId:null};
export async function listen(){return ()=>{}}
export async function invoke(_, {request:r}){
  if (r.op === 'load') return {edit,users:[],folders:[],source:'registration',account:'fixture'};
  if (r.op === 'lookup') return [];
  if (r.op === 'stash') { edit = r.edit; rows = rows.map(row => row.id === r.id ? {...row,hasPassword:!!edit.password} : row); }
  if (r.op === 'save') throw Error('stash must not save');
  if (r.op === 'list') return {rows, warning: null};
  if (r.op === 'discard') rows = rows.filter(row => row.id !== r.id);
  if (r.op === 'clear' && r.ids.join() === rows.map(row => row.id).join()) rows = [];
}
`,
  check: `(async()=>{
    const wait = async test => {
      for(let i=0; i<40; i++) {
        if (test()) return;
        await new Promise(r=>setTimeout(r,30));
      }
      throw Error('Draft UI assertion failed: '+test);
    };
    const button = name => [...document.querySelectorAll('button')].find(b=>b.innerText===name);
    const count = () => document.querySelectorAll('li').length;
    await wait(()=>count()===12);
    const help = document.querySelector('[aria-label="草稿说明"]');
    const tooltip = document.querySelector('[role="tooltip"]');
    if (!tooltip.hidden || !tooltip.textContent.includes('不同步云端')) throw Error('Missing local storage hint');
    help.dispatchEvent(new MouseEvent('mouseover',{bubbles:true}));
    await wait(()=>!tooltip.hidden);
    help.dispatchEvent(new MouseEvent('mouseout',{bubbles:true}));
    await wait(()=>tooltip.hidden);
    help.focus();
    await wait(()=>!tooltip.hidden);
    help.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
    await wait(()=>tooltip.hidden);
    button('核对').click();
    const password = () => document.querySelector('#save-pass');
    await wait(()=>password());
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(password(),'fixture-only');
    password().dispatchEvent(new Event('input',{bubbles:true}));
    await new Promise(r=>setTimeout(r,50));
    button('暂存并返回').click();
    await wait(()=>count()===12 && !password());
    button('核对').click();
    await wait(()=>password()?.value==='fixture-only' && password().type==='password');
    button('暂存并返回').click();
    await wait(()=>count()===12);
    const input = document.querySelector('input[type=search]');
    function search(text) {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,text);
      input.dispatchEvent(new Event('input',{bubbles:true}));
    }
    search('demo11.test');
    await wait(()=>count()===1 && !button('清空草稿'));
    document.querySelector('button[aria-label="丢弃 demo11.test 草稿"]').click();
    await wait(()=>button('确认丢弃'));
    button('确认丢弃').click();
    await wait(()=>document.body.innerText.includes('没有匹配'));
    search('');
    await wait(()=>count()===11);
    button('清空草稿').click();
    await wait(()=>button('取消'));
    button('取消').click();
    await wait(()=>count()===11 && !button('确认清空'));
    button('清空草稿').click();
    await wait(()=>button('确认清空'));
    button('确认清空').click();
    await wait(()=>document.body.innerText.includes('暂无待核对'));
    return count();
  })()`,
  expected: "0",
}).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

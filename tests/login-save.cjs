const run = require("./component-fixture.cjs");
run({
  name: "save",
  entry: `
import {createRoot} from "react-dom/client";
import LoginSave from "./src/components/LoginSave";
window.writes=[];
createRoot(document.querySelector("main")).render(<LoginSave/>)
`,
  mock: `
export async function listen(){return ()=>{}}
export async function invoke(_, {request:r}){
 if(r.op==='pending')return 'fixture';
 if(r.op==='load')return {loginReminder:true,users:[],folders:[],originalOrigin:'https://fixture.test',account:'demo',edit:{username:'demo',name:'sample',uri:'https://fixture.test',password:'fixture'}};
 if(r.op==='lookup')return [
   {id:'existing',name:'sample',folderId:null,revision:'v1'},
   {id:'another',name:'second match',folderId:null,revision:'v2'}
 ];
 if(r.op==='save')window.writes.push(r.update);
}
`,
  check: `(async()=>{
 for(let i=0;i<40 && !document.querySelector('select[aria-label="保存方式"]');i++)await new Promise(r=>setTimeout(r,50));
 const s=document.querySelector('select[aria-label="保存方式"]'),btn=document.querySelector('button:not([type])');
 if(!s || s.value!=='' || !btn.disabled)throw Error('unsafe default');
 document.querySelector('form').requestSubmit();
 if(writes.length)throw Error('unexpected write');
 s.value='existing'; s.dispatchEvent(new Event('change',{bubbles:true}));
 await new Promise(r=>setTimeout(r,80));btn.click();
 await new Promise(r=>setTimeout(r,80));return writes.join(',');
})()`,
  expected: '"existing"',
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

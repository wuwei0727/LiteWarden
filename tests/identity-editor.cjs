const run = require("./component-fixture.cjs");
async function test() {
  const css = process.env.LW_EDITOR_CSS
    ? await fetch(process.env.LW_EDITOR_CSS).then(r => r.text()) : "";
  await run({
    name: "identity-editor",
    entry: `
import {createRoot} from "react-dom/client";
import {CipherDetail} from "./src/components/CipherDetail";
import {CipherEditor} from "./src/components/CipherEditor";
document.head.appendChild(document.createElement("style")).textContent=${JSON.stringify(css)};
window.addEventListener("error",e=>window.thrown=e.message);const root=createRoot(document.querySelector("main"));
window.render=(data,key)=>root.render(<CipherEditor key={key} mode="edit" folders={[]} initialCipher={{id:"demo",name:"Test",cipherType:4,fields:[],passkeys:[],desktopRules:[],uris:[],...data}} onCancel={()=>{}} onSaved={()=>{window.done=true}}/>);
window.detail=(data)=>root.render(<CipherDetail cipher={{...data,id:"demo",passkeys:[],desktopRules:[],uris:[]}} onCopy={async(value,label,secret)=>{window.copyResult={value,label,secret};return true}}/>);
window.render({identity:{lastName:"测试",firstName:"甲",ssn:"legacy-demo",address1:"示例路",address2:"一单元"},fields:[{name:"保留",value:"unchanged",fieldType:1}]},1);`,
    mock: `
export async function invoke(cmd,args){if(cmd==="update_cipher"){window.saved=structuredClone(args.input);return {}}}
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
check(field("姓").value==="测试"&&field("身份证号码").type==="password","legacy");
for(const invalid of ["222222222","19000229","29990101","2000-02","0000-01-01"]){
 await choose("出生日期",invalid);
 check(!field("出生日期").validity.valid && !(await save()),"invalid birthday "+invalid);
}
await choose("出生日期","");
check(field("出生日期").validity.valid,"optional birthday");
await choose("出生日期","20000229");
check(field("出生日期").value==="2000-02-29"&&field("出生日期").validity.valid,"leap birthday");
await choose("出生日期","1990-01-02");
await choose("英文姓名 / 拼音","Long Example Name For Layout");
await choose("性别","女");
await click("添加电话");await choose("电话2","+1 999");
await click("添加邮箱");await choose("邮箱2","b@example.org");
await choose("添加证件","居住证");
check(field("居住证号码").closest("details").open,"expand");
await choose("居住证号码","sample-secret");
await click("显示居住证号码");check(field("居住证号码").type==="text","reveal");
window.dispatchEvent(new Event("blur"));await tick();
check(field("居住证号码").type==="password","mask again");
field("居住证号码").closest("details").querySelector('input[type=checkbox]').click();await tick();
await click("添加地址");
const address=[...document.querySelectorAll("details")].find(d=>d.innerText.includes("地址2"));
check(address?.open,"address expanded");
const change=async(label,value)=>{
 const el=address.querySelector('[aria-label="'+label+'"]');
 if(el.tagName==="SELECT"){el.value=value;el.dispatchEvent(new Event("change",{bubbles:true}))}
 else {Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(el,value);
 el.dispatchEvent(new Event("input",{bubbles:true}))}
 await tick();
};
await change("地址类型","公司地址");await change("城市","乙城");await change("区 / 县","测试区");
check(field("民族").offsetWidth>0&&!field("称谓")&&!field("中间名"),"compact personal fields");
if(${!!css}) for (const w of [320,420,540,600,680,840,1100]){

 document.querySelector("main").style.cssText="width:"+w+"px;height:800px";await tick();
 const rect=k=>field(k).getBoundingClientRect();
 const title=field("姓").parentElement.querySelector("span");
 check(title.textContent==="姓"&&!title.isContentEditable&&title.getBoundingClientRect().bottom<=rect("姓").top+1,"fixed title above input");
 check(rect("性别").width>=80&&rect("出生日期").width>=120,"short field clipping "+[w,rect("性别").width,rect("出生日期").width]);
 if(w>=600){
  check(rect("姓").top===rect("出生日期").top,"one row "+w);
  check(rect("姓").width<=128&&rect("性别").width<=96,"bounded short inputs "+w);
  check(field("性别").parentElement.getBoundingClientRect().left===field("民族").parentElement.getBoundingClientRect().left&&rect("姓").right===rect("国籍").right,"column alignment "+w);
  check(rect("英文姓名 / 拼音").width<=180&&rect("国籍").width<rect("英文姓名 / 拼音").width,"long name space "+w);
  check(rect("民族").top===rect("英文姓名 / 拼音").top,"nationality row "+w);
 }else if(w<=420) check(rect("性别").top>rect("姓").top,"wrap "+w);
 for(const el of document.querySelectorAll("section"))check(el.scrollWidth<=el.clientWidth+1,"overflow "+w+el.innerText.slice(0,10));
}
await save();
const snap=window.saved;
check(snap.identity.ssn==="legacy-demo"&&snap.identity.address2==="一单元","legacy preserved");
check(snap.fields.some(f=>f.name==="LW-ID1/居住证/证件号码"&&f.fieldType===1),"hidden type");
check(snap.fields.some(f=>f.name==="保留"&&f.value==="unchanged"),"other");
check(snap.fields.some(f=>f.name==="LW-ID1/邮箱2"),"additional email");
render(snap,2);await tick();
check(field("出生日期").value==="1990-01-02"&&field("英文姓名 / 拼音").value==="Long Example Name For Layout","birthday and full name round trip");
check(field("居住证号码").value==="sample-secret"&&field("邮箱2").value==="b@example.org","reopen");
check(field("居住证号码").closest("details").innerText.includes("长期"),"permanent");
detail(snap);await tick();check(!window.thrown,window.thrown);
check(!document.body.innerText.includes("sample-secret")&&!document.body.innerText.includes("LW-ID1/")&&document.body.innerText.includes("乙城 测试区"),"detail "+document.body.innerText.slice(0,450));
const doc=[...document.querySelectorAll("section")].find(s=>s.innerText.includes("居住证"));
doc.querySelector("button").click();await tick();check(doc.innerText.includes("sample-secret"),"reveal in detail");
doc.querySelectorAll("button")[1].click();await tick();check(copyResult.secret&&copyResult.value==="sample-secret","secure copy");
render(snap,3);await tick();
await click("移除居住证");await click("移除地址2");await save();
check(!saved.fields.some(f=>f.name.includes("居住证")||f.name.includes("地址2/")),"removed");
render(snap,4);await tick();
await click("移除地址1");await save();
check(saved.identity.city==="乙城"&&saved.fields.some(f=>f.name==="LW-ID1/地址1/区 / 县"),"promote address");
render({...snap,identity:{...snap.identity,middleName:"Alex",title:"Dr."}},5);await tick();
check(field("中间名").value==="Alex"&&field("称谓").value==="Dr.","existing names visible");
await choose("中间名","");
await choose("中间名","Sam");await save();
check(saved.identity.middleName==="Sam"&&saved.identity.title==="Dr.","existing names editable");
return "passed";
})()`,
    interact: css ? async browser=>{
      await browser("set","viewport","390","780");
      await browser("click",'details:has(input[aria-label="居住证号码"]) > summary');
      await browser("click",'[aria-label="显示居住证号码"]');
      const visible=await browser("eval",'document.querySelector("[aria-label=居住证号码]").type');
      if(visible!=='"text"')throw Error("toggle masked input");
    } : undefined,
    expected: '"passed"',
  });
}
test().catch(error=>{console.error(error.stderr||error.message);process.exitCode=1});

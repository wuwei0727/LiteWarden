import { useState } from "react";
import { ChevronDown, IdCard, Mail, MapPin, Plus, Trash2, User } from "lucide-react";
import { Button } from "./ui/button";
import { Input, SecretInput } from "./ui/input";
import { addressKeys, addressText, documents, groups, hasGroup, type Profile } from "@/lib/identity";

const section = "@container/identity space-y-3 rounded-xl border border-border bg-surface p-3 text-xs @min-[400px]/editor:p-4";
const heading = "flex items-center gap-2 font-medium text-fg [&>svg]:size-4 [&>svg]:text-primary";
const grid = "grid grid-cols-1 gap-2 @min-[22rem]/identity:grid-cols-2";
const personalGrid = "grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-2 @min-[30rem]/identity:max-w-[35.5rem] @min-[30rem]/identity:grid-cols-[minmax(0,8fr)_minmax(0,11fr)_6rem_9rem]";
const cell = "block min-w-0 rounded-lg border border-border bg-surface px-1.5 py-1.5 @min-[22rem]/identity:px-2.5 text-[11px] font-medium leading-4 text-fg-muted transition-colors focus-within:border-primary focus-within:ring-1 focus-within:ring-primary";
const valueStyle = "h-6 min-w-0 rounded-none border-0 bg-transparent px-0 py-0 text-sm font-normal text-fg focus-visible:ring-0";
const select = "block -mx-1 h-6 w-[calc(100%+0.5rem)] cursor-pointer bg-surface text-sm font-normal text-fg outline-none";
const add = "h-7 gap-1 px-2 text-xs text-primary";
const toggle = "flex cursor-pointer list-none items-center gap-2 font-medium";

function formatBirthday(value: string) {
  const digits = value.replace(/[^0-9]/g, "").slice(0, 8);
  return [digits.slice(0, 4), digits.slice(4, 6), digits.slice(6)].filter(Boolean).join("-");
}

function birthdayError(value: string) {
  if (!value) return "";
  if (value.length !== 10 || formatBirthday(value) !== value) return "请按 YYYY-MM-DD 输入出生日期";
  const date = new Date(value + "T00:00:00Z");
  if (value.startsWith("0000") || !Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value)
    return "出生日期不存在";
  const now = new Date();
  return date.getTime() > Date.UTC(now.getFullYear(), now.getMonth(), now.getDate()) ? "出生日期不能晚于今天" : "";
}

export function IdentityEditor({ data, onChange }: { data: Profile; onChange: (data: Profile) => void }) {
  const [extraNames] = useState(() => ["中间名", "称谓"].filter(k => data[k]?.trim()));
  const [expanded, setExpanded] = useState<string[]>([]);
  const set = (key: string, value: string) => onChange({ ...data, [key]: value });
  const next = (kind: string) => kind + (1 + Math.max(kind === "地址" ? 0 : 1,
    ...groups(data, kind).map(g => Number(g.slice(kind.length)))));
  const field = (key: string, label = key, placeholder = "", type = "text") => (
    <label key={key} className={cell}>
      <span>{label}</span>
      <Input aria-label={label} type={type} autoComplete="off" placeholder={placeholder || "文本"}
        className={valueStyle} value={data[key] ?? ""} onChange={e => set(key, e.target.value)} />
    </label>
  );
  const choice = (key: string, label: string, options: string[]) => (
    <label className={cell}>
      <span>{label}</span>
      <select aria-label={label} className={select} value={data[key] ?? ""} onChange={e => set(key, e.target.value)}>
        <option value="">未选择</option>
        {data[key] && !options.includes(data[key]) && <option>{data[key]}</option>}
        {options.map(v => <option key={v}>{v}</option>)}
      </select>
    </label>
  );
  const remove = (group: string) => (
    <Button variant="ghost" size="sm" className="ml-auto text-fg-subtle hover:text-danger"
      aria-label={"移除" + group} onClick={() => {
        const keep = Object.entries(data).filter(([k]) => k !== group && !k.startsWith(group + "/"));
        onChange(Object.fromEntries(keep));
        setExpanded(prev => prev.filter(k => k !== group));
      }}><Trash2 className="size-3.5" />移除</Button>
  );
  const panel = (group: string, title: string, summary: string, content: React.ReactNode) => (
    <details key={group} className="group rounded-lg border border-border" open={expanded.includes(group)}
      onToggle={e => {
        const open = e.currentTarget.open;
        setExpanded(prev => open === prev.includes(group) ? prev : open ? [...prev, group] : prev.filter(k => k !== group));
      }}>
      <summary className={toggle + " p-3"}>
        <ChevronDown className="size-4 shrink-0 text-fg-muted group-open:rotate-180" />
        <span className="shrink-0">{title}</span>
        <span className="ml-auto truncate font-normal text-fg-muted">{summary}</span>
      </summary>
      <div className="space-y-3 border-t border-border p-3">{content}<div className="flex">{remove(group)}</div></div>
    </details>
  );
  const birthday = data["出生日期"] ?? "";
  const error = birthdayError(birthday);
  const available = documents.filter(doc => !hasGroup(data, doc));
  return <>
    <section className={section}>
      <div className={heading}><User />个人资料</div>
      <div className={personalGrid}>
        {field("姓")}{field("名")}
        {choice("性别", "性别", ["男", "女", "其他"])}
        <label className={cell}>
          <span>出生日期</span>
          <Input aria-label="出生日期" inputMode="numeric" autoComplete="off" maxLength={10}
            placeholder="YYYY-MM-DD" className={valueStyle} value={birthday}
            ref={el => { el?.setCustomValidity(error); }}
            onChange={e => set("出生日期", formatBirthday(e.target.value))} />
        </label>
      </div>
      {error && birthday.length >= 10 && <p role="alert" className="text-danger">{error}</p>}
      <div className={personalGrid}>
        {field("国籍")}{field("英文姓名 / 拼音")}{field("民族")}
        {extraNames.map(k => field(k))}
      </div>
    </section>
    <section className={section}>
      <div className={heading}><Mail />联系方式</div>
      <div className={grid}>
        {["电话", "邮箱"].map(kind => <div key={kind} className="space-y-2">
          {[kind, ...groups(data, kind)].map(k => <div key={k} className="flex items-end gap-1">
            <div className="min-w-0 flex-1">{field(k, k, kind === "电话" ? "可含国家区号，如 +86" : "name@example.com", kind === "电话" ? "tel" : "email")}</div>
            {k !== kind && remove(k)}
          </div>)}
          <Button variant="ghost" className={add} onClick={() => set(next(kind), "")}><Plus className="size-3" />添加{kind}</Button>
        </div>)}
      </div>
      <div className="grid gap-2 @min-[26rem]/identity:grid-cols-[1fr_1.5fr_1fr]">
        {field("用户名", "常用用户名")}{field("单位", "公司 / 单位")}{field("职位")}
      </div>
    </section>
    <section className={section}>
      <div className="flex items-center justify-between gap-2">
        <div className={heading}><IdCard />证件信息</div>
        {available.length > 0 && <select aria-label="添加证件" value="" className="h-7 cursor-pointer rounded-md bg-surface px-1 text-primary" onChange={e => {
          const doc = e.target.value;
          if (doc) {
            onChange({ ...data, [doc + "/证件号码"]: "", ...(doc === "身份证" ? { "身份证/类型": doc } : {}) });
            setExpanded(prev => [...prev, doc]);
          }
        }}>
          <option value="" disabled>＋ 添加证件</option>
          {available.map(doc => <option key={doc}>{doc}</option>)}
        </select>}
      </div>
      {documents.filter(doc => hasGroup(data, doc)).map(doc => {
        const key = (part: string) => doc + "/" + part;
        const number = data[key("证件号码")] ?? "";
        const end = key("有效期至");
        return panel(doc, doc === "身份证" && !data["身份证/类型"] ? "身份证 / 社保号" : doc,
          [number && "••••" + (number.length > 6 ? number.slice(-4) : ""), data[end]].filter(Boolean).join(" · "),
          <>
            <div className={grid}>
              <div className={cell}>证件号码
                <SecretInput masked className={valueStyle + " pr-9"} placeholder="证件号码" label={doc + "号码"} value={number} onChange={e => set(key("证件号码"), e.target.value)} />
              </div>
              {field(key("签发机关"), "签发机关")}
            </div>
            <div className={grid}>
              {field(key("签发日期"), "签发日期", "YYYY-MM-DD")}
              <div className={cell}>
                <div className="flex justify-between text-fg-muted">有效期至
                  <label className="flex items-center gap-1"><input type="checkbox" checked={data[end] === "长期"}
                    onChange={e => set(end, e.target.checked ? "长期" : "")} />长期</label>
                </div>
                <Input className={valueStyle} aria-label="有效期至" placeholder="YYYY-MM-DD" disabled={data[end] === "长期"}
                  value={data[end] ?? ""} onChange={e => set(end, e.target.value)} />
              </div>
            </div>
          </>);
      })}
    </section>
    <section className={section}>
      <div className="flex items-center justify-between">
        <div className={heading}><MapPin />联系地址</div>
        <Button variant="ghost" className={add} onClick={() => {
          const group = next("地址");
          set(group + "/类型", "");
          setExpanded(prev => [...prev, group]);
        }}><Plus className="size-3.5" />添加地址</Button>
      </div>
      {groups(data, "地址").map(group => panel(group, data[group + "/类型"] || group, addressText(data, group),
        <>
          <div className={grid + " @min-[28rem]/identity:grid-cols-3"}>
            {choice(group + "/类型", "地址类型", ["家庭地址", "公司地址", "收货地址", "其他地址"])}
            {addressKeys.slice(1, 6).map(k => field(group + "/" + k, k))}
          </div>
          {field(group + "/详细地址", "详细地址")}
          <div className={grid}>{addressKeys.slice(7).map(k => field(group + "/" + k, k))}</div>
        </>))}
    </section>
  </>;
}

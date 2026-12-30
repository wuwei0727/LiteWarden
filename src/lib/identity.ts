import type { VaultField, VaultIdentity } from "./tauri";

// 两端共享的存储键，修改界面文案时不要改动这些键。
const prefix = "LW-ID1/";
export const documents = ["身份证", "护照", "驾驶证", "港澳通行证", "台湾通行证", "居住证", "社保卡", "海外 SSN", "其他证件"];
export const addressKeys = ["类型", "国家 / 地区", "省 / 州", "城市", "区 / 县", "邮政编码", "详细地址", "楼栋 / 单元", "地址补充"];
export const documentKeys = ["证件号码", "签发机关", "签发日期", "有效期至"];
export const extras = ["性别", "出生日期", "国籍", "民族", "英文姓名 / 拼音", "职位"];
export type Profile = Record<string, string>;
const standard = {
  姓: "lastName", 名: "firstName", 称谓: "title", 中间名: "middleName",
  邮箱: "email", 电话: "phone", 单位: "company", 用户名: "username",
  "身份证/证件号码": "ssn", "护照/证件号码": "passportNumber", "驾驶证/证件号码": "licenseNumber",
  "地址1/国家 / 地区": "country", "地址1/省 / 州": "state", "地址1/城市": "city",
  "地址1/邮政编码": "postalCode", "地址1/详细地址": "address1", "地址1/楼栋 / 单元": "address2",
  "地址1/地址补充": "address3",
} satisfies Record<string, keyof VaultIdentity>;

export function groups(data: Profile, kind: string) {
  return [...new Set(Object.keys(data).map(k => k.split("/")[0]).filter(k => k.startsWith(kind) && /^\d+$/.test(k.slice(kind.length))))];
}

export function hasGroup(data: Profile, group: string) {
  return Object.keys(data).some(k => k.startsWith(group + "/"));
}

function known(key: string) {
  if (key === "身份证/类型" || extras.includes(key) || /^(电话|邮箱)\d+$/.test(key)) return true;
  const group = key.split("/")[0];
  const parts = documents.includes(group) ? documentKeys : /^地址\d+$/.test(group) ? addressKeys : [];
  return parts.some(k => key === group + "/" + k);
}

export function readProfile(identity: VaultIdentity | null | undefined, fields: VaultField[]) {
  const data: Profile = {};
  for (const [key, prop] of Object.entries(standard)) {
    const value = identity?.[prop];
    if (value) data[key] = value;
  }
  const custom = fields.filter(f => {
    const key = f.name.slice(prefix.length);
    if (!f.name.startsWith(prefix) || !known(key) || key in standard || key in data ||
        f.fieldType !== (key.endsWith("/证件号码") ? 1 : 0)) return true;
    data[key] = f.value;
    return false;
  });
  return { data, custom };
}

// 删除首地址后，把剩余地址顺次补位，确保首地址仍能被标准客户端读取。
export function writeProfile(source: Profile) {
  const data: Profile = {};
  const addresses = groups(source, "地址").filter(g => addressKeys.some(k => source[g + "/" + k]?.trim()));
  for (const [key, value] of Object.entries(source)) {
    const group = key.split("/")[0];
    const index = addresses.indexOf(group);
    if (/^地址\d+$/.test(group) && index < 0) continue;
    data[index < 0 ? key : "地址" + (index + 1) + key.slice(group.length)] = value;
  }
  if (!documentKeys.some(k => data["身份证/" + k]?.trim())) delete data["身份证/类型"];
  const identity: VaultIdentity = {};
  for (const [key, prop] of Object.entries(standard)) identity[prop] = data[key]?.trim() || null;
  const fields = Object.entries(data).filter(([key, v]) => !(key in standard) && known(key) && v.trim())
    .map(([key, value]) => ({ name: prefix + key, value: value.trim(), fieldType: key.endsWith("/证件号码") ? 1 : 0 }));
  return { identity, fields };
}

export function addressText(data: Profile, group: string) {
  return addressKeys.slice(1).filter(k => k !== "邮政编码").concat("邮政编码")
    .map(k => data[group + "/" + k]).filter(Boolean).join(" ");
}

export function profileSections(data: Profile, fullName: string | null) {
  const rows = (keys: string[], group = "") => keys.flatMap(label => {
    const key = group ? group + "/" + label : label;
    return data[key] ? [{ key, label, value: data[key], secret: label === "证件号码" }] : [];
  });
  return [
    { title: "个人资料", rows: [...(fullName ? [{ key: "姓名", label: "姓名", value: fullName, secret: false }] : []),
      ...rows(extras.slice(0, -1))] },
    { title: "联系方式", rows: rows(["电话", ...groups(data, "电话"), "邮箱", ...groups(data, "邮箱"), "用户名", "单位", "职位"]) },
    ...documents.map(doc => ({ title: doc === "身份证" && !data["身份证/类型"] ? "身份证 / 社保号" : doc, rows: rows(documentKeys, doc) })),
    ...groups(data, "地址").map(group => ({ title: data[group + "/类型"] || "联系地址",
      rows: [{ key: group, label: "地址", value: addressText(data, group), secret: false }].filter(row => row.value) })),
  ].filter(section => section.rows.length);
}

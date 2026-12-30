import type { VaultCipher, VaultField } from "./tauri";

// UI only. On the wire this is a secure note with encrypted, namespaced fields.
export const databaseType = -1;
const prefix = "LW-DB1/";
export const engines = ["DB2", "FileMaker", "Microsoft Access", "MS SQL Server", "MySQL", "Oracle", "PostgreSQL", "SQLite", "其他"];
export const databaseKeys = ["类型", "服务器", "端口", "数据库名", "用户名", "密码", "连接选项"];
export const isSecret = (key: string) => key === "密码" || key === "连接选项";
export const isDatabase = (c: VaultCipher) => c.cipherType === 2 && c.fields.some(f => f.name === prefix + "类型");

export function readDatabase(fields: VaultField[]) {
  const data: Record<string, string> = {};
  const custom = fields.filter(f => {
    const key = f.name.slice(prefix.length);
    if (!f.name.startsWith(prefix) || !databaseKeys.includes(key) || key in data) return true;
    data[key] = f.value;
    return false;
  });
  return { data, custom };
}

export function databaseFields(data: Record<string, string>, display = false): VaultField[] {
  return databaseKeys.filter(key => key === "类型" || data[key]).map(key => ({
    name: display ? key : prefix + key,
    value: data[key] || (key === "类型" ? "其他" : ""),
    fieldType: isSecret(key) ? 1 : 0,
  }));
}

export function databaseSearch(c: VaultCipher) {
  if (!isDatabase(c)) return "";
  const { data } = readDatabase(c.fields);
  return databaseKeys.filter(k => !isSecret(k)).map(k => data[k]).join(" ");
}

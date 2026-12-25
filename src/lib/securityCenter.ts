import type { VaultCipher } from "./tauri";

export const levels = ["很弱", "较弱", "一般", "较强", "很强"];
// 仅做本机风险初筛。长而重复、常见口令附加数字等模式不能靠长度获得高分。
export function strength(value: string, username?: string | null) {
  const chars = Array.from(value);
  const n = chars.length;
  const base = username?.split("@")[0]?.toLowerCase();
  const lower = value.toLowerCase();
  if (
    n < 8 ||
    new Set(chars).size < 4 ||
    /^(password|qwerty|letmein|admin|welcome|123456|abcdef|iloveyou)[\d\W_]*$/i.test(value) ||
    /^(.{1,32})\1+$/u.test(value) ||
    lower === username?.toLowerCase()
  )
    return 0;
  if (
    n < 12 ||
    /^\d+$/.test(value) ||
    new Set(chars).size < 6 ||
    (base && base.length >= 4 && lower.includes(base)) ||
    /123456|abcdef|qwerty|password|654321/.test(lower)
  )
    return 1;
  const types = [/[a-z]/, /[A-Z]/, /\d/, /[^a-zA-Z0-9]/].filter((r) => r.test(value)).length;
  if (n >= 20 && new Set(chars).size >= 12 && types >= 2) return 4;
  if (n >= 16 || (n >= 14 && types >= 3)) return 3;
  return 2;
}

export function audit(items: VaultCipher[]) {
  const logins = items.filter((c) => !c.deleted && c.cipherType === 1);
  const counts = new Map<string, number>();
  for (const c of logins) if (c.password) counts.set(c.password, (counts.get(c.password) ?? 0) + 1);
  return logins.map((c) => {
    const sites = c.uris.filter((uri) => /^https?:\/\//i.test(uri.trim()));
    const http = sites.some((uri) => /^http:\/\//i.test(uri.trim()));
    const level = c.password ? strength(c.password, c.username) : null;
    const reuse = c.password ? counts.get(c.password)! : 0;
    return { c, level, reuse, http, web: sites.length > 0 };
  });
}

async function digest(value: string) {
  const bytes = new TextEncoder().encode(value);
  try {
    const hash = await crypto.subtle.digest("SHA-1", bytes);
    return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();
  } finally {
    bytes.fill(0);
  }
}

// 按前缀合并请求。返回值只包含命中的条目 ID。
export async function checkExposure(
  items: VaultCipher[],
  signal: AbortSignal,
  progress: (n: number, total: number) => void,
) {
  const buckets = new Map<string, Map<string, string[]>>();
  for (const c of items) {
    signal.throwIfAborted();
    if (!c.password || c.deleted || c.cipherType !== 1) continue;
    const hash = await digest(c.password);
    const prefix = hash.slice(0, 5),
      suffix = hash.slice(5);
    if (!buckets.has(prefix)) buckets.set(prefix, new Map());
    const group = buckets.get(prefix)!;
    group.set(suffix, [...(group.get(suffix) ?? []), c.id]);
  }
  const found = new Set<string>();
  let done = 0;
  for (const [prefix, group] of buckets) {
    signal.throwIfAborted();
    progress(done, buckets.size);
    const res = await fetch("https://api.pwnedpasswords.com/range/" + prefix, {
      signal: AbortSignal.any([signal, AbortSignal.timeout(12000)]),
      headers: { "Add-Padding": "true" },
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      cache: "no-store",
    });
    if (!res.ok) throw Error("range");
    const lines = (await res.text()).trim().split(/\r?\n/);
    for (const line of lines) {
      const match = /^([a-f0-9]{35}):(\d+)$/i.exec(line);
      if (!match) throw Error("format");
      if (Number(match[2]) > 0) for (const id of group.get(match[1].toUpperCase()) ?? []) found.add(id);
    }
    done++;
  }
  return found;
}

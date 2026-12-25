import type { VaultCipher } from "./tauri";

export const levels = ["很弱", "较弱", "一般", "较强", "很强"];
import { totpDomains, passkeyDomains } from "./securityDomains.ts";

export function supportedSite(uris: string[], directory: Set<string>) {
  for (const raw of uris) {
    try {
      const url = new URL(raw.includes("://") ? raw : "https://" + raw);
      if (!/^https?:$/.test(url.protocol) || url.username || url.password) continue;
      let host = url.hostname.replace(/\.$/, "");
      while (host.includes(".")) {
        if (directory.has(host)) return host;
        host = host.slice(host.indexOf(".") + 1);
      }
    } catch {
      continue;
    }
  }
  return "";
}
export function audit(items: VaultCipher[], scores = new Map<string, number>()) {
  const counts = new Map<string, { size: number; group: number }>();
  const logins = items.filter((c) => !c.deleted && c.cipherType === 1);
  for (const c of logins)
    if (c.password) {
      if (!counts.has(c.password)) counts.set(c.password, { size: 0, group: counts.size });
      counts.get(c.password)!.size++;
    }
  return logins.map((c) => {
    const sites = c.uris.filter((uri) => /^https?:\/\//i.test(uri.trim()));
    const http = sites.some((uri) => /^http:\/\//i.test(uri.trim()));
    const level = c.password ? (scores.get(c.id) ?? null) : null;
    const info = c.password ? counts.get(c.password) : undefined;
    const uris = c.uriEntries?.length
      ? c.uriEntries.filter((e) => e.matchType !== 4 && e.matchType !== 5).map((e) => e.uri)
      : c.uris;
    const totp = c.password && !c.hasTotp && !c.passkeys?.length ? supportedSite(uris, totpDomains) : "";
    const passkey = c.password && !c.passkeys?.length ? supportedSite(uris, passkeyDomains) : "";
    return {
      c,
      level,
      reuse: info?.size ?? 0,
      group: info?.group ?? -1,
      http,
      web: sites.length > 0,
      totp,
      passkey,
    };
  });
}

export function groupReuse(rows: ReturnType<typeof audit>) {
  const groups = new Map<number, typeof rows>();
  for (const r of rows)
    if (r.reuse > 1) {
      if (!groups.has(r.group)) groups.set(r.group, []);
      groups.get(r.group)!.push(r);
    }
  return [...groups.values()].sort((a, b) => b.length - a.length);
}

export type Report = { time: number; keys: string[] };
export function localReport(rows: ReturnType<typeof audit>): Report {
  const keys: string[] = [];
  for (const { c, level, reuse, http } of rows) {
    if (level !== null && level < 2) keys.push("weak:" + c.id);
    if (reuse > 1) keys.push("reuse:" + c.id);
    if (http) keys.push("http:" + c.id);
  }
  return { time: Date.now(), keys };
}
export function compareReports(current: Report, previous?: Report) {
  const now = new Set(current.keys),
    before = new Set(previous?.keys);
  return {
    added: previous ? current.keys.filter((k) => !before.has(k)).length : 0,
    resolved: previous?.keys.filter((k) => !now.has(k)).length ?? 0,
  };
}
export function reminderKey(category: string, c: VaultCipher) {
  return JSON.stringify([category, c.id, c.revisionDate ?? ""]);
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

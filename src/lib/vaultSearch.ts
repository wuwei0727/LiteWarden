import { useEffect, useState } from "react";
import { fuzzyMatchScore } from "./loginSearch";

type Pronounce = typeof import("pinyin-pro").pinyin;
let loaded: Pronounce | undefined;
const readings = new WeakMap<{ name: string }, { name: string; full: string; short: string }>();

// Only fetch the local dictionary when a romanized search is possible.
export function usePronunciation(query: string) {
  const needed = /[a-z]/i.test(query);
  const [pronounce, setPronounce] = useState(() => loaded);
  useEffect(() => {
    if (!needed || pronounce) return;
    let live = true;
    void import("pinyin-pro").then(({ pinyin }) => {
      loaded = pinyin;
      if (live) setPronounce(() => pinyin);
    }).catch(() => { /* Literal and fuzzy matching remain available. */ });
    return () => { live = false; };
  }, [needed, pronounce]);
  return pronounce;
}

export function titleScore(query: string, item: { name: string }, pronounce?: Pronounce) {
  const literal = fuzzyMatchScore(query, item.name);
  if (literal >= 600 || !pronounce || !/[a-z]/i.test(query) || !/\p{Script=Han}/u.test(item.name)) return literal;
  let forms = readings.get(item);
  if (!forms || forms.name !== item.name) {
    const parts = pronounce(item.name, { toneType: "none", type: "array" });
    forms = {
      name: item.name,
      full: parts.join("").replace(/\s/g, ""),
      short: parts.map(p => /^[a-z]+$/i.test(p) ? p[0] : p).join("").replace(/\s/g, ""),
    };
    readings.set(item, forms);
  }
  const compact = query.replace(/\s/g, "");
  return Math.max(literal, fuzzyMatchScore(compact, forms.full) * .85, fuzzyMatchScore(compact, forms.short) * .8);
}

// Keep the server/window ranking intact. Only move recent items within the unmatched group.
export function rankRecent<T extends { cipherId: string; score: number }>(rows: T[], recent: string[]) {
  if (!recent.length) return rows;
  const order = new Map(recent.map((id, index) => [id, index]));
  const unmatched = rows.filter(row => row.score === 0).sort((a, b) =>
    (order.get(a.cipherId) ?? recent.length) - (order.get(b.cipherId) ?? recent.length));
  let index = 0;
  return rows.map(row => row.score === 0 ? unmatched[index++] : row);
}

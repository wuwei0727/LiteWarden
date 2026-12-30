/** 轻量模糊子序列打分：支持连续命中、词首加权与缩写子序列（如 gh -> GitHub，qqm -> qq邮箱 · mail.qq.com） */
export function fuzzyMatchScore(query: string, target: string): number {
  if (!query || !target) return 0;
  const q = query.toLowerCase();
  const t = target.toLowerCase();
  const directIdx = t.indexOf(q);
  if (directIdx === 0) return 1000;
  if (directIdx > 0) return 800 - Math.min(directIdx * 4, 200);

  let qi = 0;
  let score = 0;
  let consecutive = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      consecutive += 1;
      const boundary = ti === 0 || /[\s._\-/@:]/.test(t[ti - 1]);
      score += 18 + consecutive * 6 + (boundary ? 20 : 0);
      qi += 1;
    } else {
      consecutive = 0;
    }
  }
  return qi === q.length ? score : 0;
}

// 使用 WebView 内置拼音排序提取常用汉字的首字母，不把搜索词或账号发往网络。
const collator = new Intl.Collator("zh-CN-u-co-pinyin");
const boundaries = Array.from("阿八嚓哒妸发旮哈击喀垃妈拿哦趴七然撒他挖夕丫匝");
const letters = "abcdefghjklmnopqrstwxyz";
const cache = new Map<string, string>();

export function initials(value: string) {
  return Array.from(value.toLowerCase(), (ch) => {
    if (!/\p{Script=Han}/u.test(ch)) return ch;
    let initial = cache.get(ch);
    if (initial) return initial;
    let i = boundaries.length - 1;
    while (i > 0 && collator.compare(ch, boundaries[i]) < 0) i--;
    initial = letters[i];
    cache.set(ch, initial);
    return initial;
  }).join("");
}

// 较长的站点名有连续命中时，隐藏仅靠分散字母凑出的弱匹配。短缩写和无命中时仍支持模糊搜索。
export function preferLiteral<T>(items: T[], query: string, fields: (item: T) => string[]): T[] {
  const term = query.trim().toLowerCase();
  if (!/^[a-z0-9.-]{4,}$/.test(term)) return items;
  const direct = items.filter(item => fields(item).some(value => value.toLowerCase().includes(term)));
  return direct.length ? direct : items;
}

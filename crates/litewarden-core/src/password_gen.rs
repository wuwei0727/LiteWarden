use rand::Rng;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    #[serde(default)]
    pub exclude_strict_symbols: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 18,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: true,
            exclude_strict_symbols: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassphraseOptions {
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            word_count: 4,
            separator: "-".into(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinOptions {
    pub length: usize,
    #[serde(default = "default_true")]
    pub avoid_repeating: bool,
}

fn default_true() -> bool {
    true
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            length: 6,
            avoid_repeating: true,
        }
    }
}

pub fn generate_password(opts: &PasswordOptions) -> String {
    let length = opts.length.clamp(5, 128);
    let mut pools: Vec<&str> = Vec::new();

    if opts.uppercase {
        pools.push(if opts.avoid_ambiguous {
            "ABCDEFGHJKLMNPQRSTUVWXYZ"
        } else {
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        });
    }
    if opts.lowercase {
        pools.push(if opts.avoid_ambiguous {
            "abcdefghijkmnopqrstuvwxyz"
        } else {
            "abcdefghijklmnopqrstuvwxyz"
        });
    }
    if opts.digits {
        pools.push(if opts.avoid_ambiguous {
            "23456789"
        } else {
            "0123456789"
        });
    }
    if opts.symbols {
        pools.push(if opts.exclude_strict_symbols {
            "!@#$%^&*-_=+"
        } else {
            "!@#$%^&*()-_=+[]{}"
        });
    }

    if pools.is_empty() {
        pools.push("abcdefghijkmnopqrstuvwxyz23456789");
    }

    let mut rng = rand::thread_rng();
    let mut chars: Vec<char> = Vec::with_capacity(length);

    // 确保每种已启用的字符集至少出现 1 次
    for pool in &pools {
        if chars.len() < length {
            let bytes = pool.as_bytes();
            let idx = rng.gen_range(0..bytes.len());
            chars.push(bytes[idx] as char);
        }
    }

    let all: Vec<char> = pools.iter().flat_map(|p| p.chars()).collect();
    while chars.len() < length {
        let idx = rng.gen_range(0..all.len());
        chars.push(all[idx]);
    }

    // Fisher-Yates 洗牌
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }

    chars.into_iter().collect()
}

/// 生成易记英文口令（Passphrase），内置 512 个清晰易拼写英文常用词（每词 9 bit 熵）
pub fn generate_passphrase(opts: &PassphraseOptions) -> String {
    let count = opts.word_count.clamp(3, 12);
    let mut rng = rand::thread_rng();
    let num_pos = if opts.include_number {
        Some(rng.gen_range(0..count))
    } else {
        None
    };

    let mut words = Vec::with_capacity(count);
    for idx in 0..count {
        let raw = PASSPHRASE_WORDS[rng.gen_range(0..PASSPHRASE_WORDS.len())];
        let mut word = if opts.capitalize {
            let mut c = raw.chars();
            match c.next() {
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        } else {
            raw.to_string()
        };
        if num_pos == Some(idx) {
            let digit = rng.gen_range(0..10);
            word.push(char::from_digit(digit, 10).unwrap_or('7'));
        }
        words.push(word);
    }

    words.join(&opts.separator)
}

/// 生成纯数字 PIN 码（支持 4–12 位）
pub fn generate_pin(opts: &PinOptions) -> String {
    let length = opts.length.clamp(4, 12);
    let mut rng = rand::thread_rng();
    let mut digits = Vec::with_capacity(length);
    for _ in 0..length {
        let mut d = rng.gen_range(0..10u8);
        if opts.avoid_repeating {
            if let Some(&prev) = digits.last() {
                let mut attempts = 0;
                while (d == prev || d == (prev + 1) % 10 || (d + 1) % 10 == prev) && attempts < 12
                {
                    d = rng.gen_range(0..10u8);
                    attempts += 1;
                }
            }
        }
        digits.push(d);
    }
    digits
        .into_iter()
        .map(|d| char::from_digit(d as u32, 10).unwrap_or('0'))
        .collect()
}

const PASSPHRASE_WORDS: &[&str] = &[
    "acorn", "actor", "adapt", "adobe", "adopt", "adult", "after", "again", "agent", "agree",
    "ahead", "alarm", "album", "alert", "algae", "alias", "alibi", "alien", "align", "alike",
    "alive", "alloy", "almond", "aloft", "alone", "along", "alpha", "alpine", "alter", "amber",
    "amend", "amino", "among", "ample", "amuse", "angel", "anger", "angle", "angry", "anime",
    "ankle", "annex", "anvil", "aorta", "apart", "apple", "apply", "apron", "arena", "argue",
    "arise", "armor", "aroma", "arrow", "arson", "artsy", "ashen", "aside", "asset", "atlas",
    "attic", "audio", "audit", "auger", "avail", "avert", "avoid", "await", "awake", "award",
    "aware", "awful", "azure", "bacon", "badge", "badly", "bagel", "baker", "banjo", "barge",
    "baron", "basic", "basil", "basin", "basis", "batch", "baton", "beach", "beard", "beast",
    "beech", "begin", "being", "belly", "below", "bench", "berry", "bevel", "biome", "birch",
    "birth", "bison", "black", "blade", "blame", "bland", "blank", "blast", "blaze", "bleak",
    "blend", "bless", "blimp", "blind", "blink", "bliss", "blitz", "block", "blond", "bloom",
    "blown", "blues", "bluff", "blunt", "blurb", "blurt", "blush", "board", "boast", "bonus",
    "boost", "booth", "botch", "bound", "boxer", "brace", "braid", "brain", "brake", "brand",
    "brass", "brave", "bravo", "bread", "break", "breed", "bribe", "brick", "bride", "brief",
    "brine", "bring", "brink", "brisk", "broad", "broil", "broke", "brook", "broom", "broth",
    "brown", "brush", "brute", "buddy", "budge", "buggy", "bugle", "build", "built", "bulge",
    "bulky", "bunch", "bunny", "burly", "burnt", "burst", "cabin", "cable", "cache", "caddy",
    "cadet", "camel", "cameo", "canal", "candy", "canoe", "canon", "caper", "cargo", "carol",
    "carry", "carve", "catch", "cater", "cause", "cedar", "chain", "chair", "chalk", "champ",
    "chant", "chaos", "charm", "chart", "chase", "cheap", "cheat", "check", "cheek", "cheer",
    "chess", "chest", "chief", "child", "chili", "chill", "chime", "china", "chirp", "choir",
    "choke", "chord", "chore", "chose", "chuck", "chunk", "churn", "cider", "cigar", "cinch",
    "circa", "civic", "civil", "claim", "clamp", "clang", "clank", "clash", "clasp", "class",
    "clean", "clear", "cleat", "cleft", "clerk", "click", "cliff", "climb", "cling", "cloak",
    "clock", "clone", "close", "cloth", "cloud", "clout", "clove", "clown", "cluck", "clump",
    "clung", "coach", "coast", "cobra", "cocoa", "comet", "comic", "comma", "conch", "coral",
    "couch", "cough", "could", "count", "court", "cover", "covet", "craft", "cramp", "crane",
    "crank", "crash", "crass", "crate", "crave", "crawl", "craze", "crazy", "creak", "cream",
    "credo", "creed", "creek", "creep", "creme", "crepe", "crest", "crick", "crime", "crisp",
    "croak", "crock", "croft", "crone", "crook", "cross", "crowd", "crown", "crude", "cruel",
    "crumb", "crush", "crust", "crypt", "cubic", "curry", "curse", "curve", "cycle", "cynic",
    "daily", "dairy", "daisy", "dance", "dandy", "datum", "daunt", "dealt", "debit", "debug",
    "debut", "decaf", "decal", "decay", "decor", "decoy", "decry", "defer", "deity", "delay",
    "delta", "delve", "demon", "demur", "denim", "dense", "depot", "depth", "derby", "deter",
    "detox", "deuce", "devil", "diary", "digit", "diner", "dingo", "dingy", "diode", "dirge",
    "dirty", "disco", "ditch", "ditto", "diver", "dizzy", "dodge", "dogma", "doing", "donor",
    "donut", "doubt", "dough", "dowdy", "dowel", "dozen", "draft", "drain", "drake", "drama",
    "drank", "drape", "drawl", "drawn", "dread", "dream", "dress", "dried", "drier", "drift",
    "drill", "drink", "drive", "droit", "droll", "drone", "drool", "droop", "dross", "drove",
    "drown", "druid", "drunk", "dryer", "dryly", "ducal", "duchy", "ducky", "duvet", "dwarf",
    "dwell", "dwelt", "eager", "eagle", "early", "earth", "easel", "eaten", "ebony", "edict",
    "edify", "eerie", "eight", "eject", "eking", "elate", "elbow", "elder", "elect", "elegy",
    "elfin", "elide", "elite", "elope", "elude", "email", "embed", "ember", "emcee", "empty",
    "enact", "endow", "enema", "enemy", "enjoy", "ennui", "ensue", "enter", "entry", "envoy",
    "epoch", "epoxy", "equal", "equip", "erase", "erect", "erode", "error", "erupt", "essay",
    "ether", "ethic", "ethos", "evade", "event", "every", "evict", "evoke", "exact", "exalt",
    "excel", "exert", "exile", "exist", "expel", "extol", "extra", "exult", "fable", "facet",
    "faint", "fairy", "faith", "fancy", "farce", "fatal", "fatty", "fault", "fauna", "favor",
    "feast", "feign", "fella", "felon", "femur", "fence", "feral", "ferry", "fetal", "fetch",
    "fetid", "fetus", "fever", "fiber", "fibre", "field", "fiend", "fiery", "fifth", "fifty",
    "fight", "filch", "filet", "filly", "filmy", "filth", "final", "finch", "finer", "first",
    "fishy", "fixer", "fizzy", "fjord", "flack", "flail", "flair", "flake", "flaky", "flame",
    "flank", "flare", "flash", "flask", "fleck", "fleet", "flesh", "flick", "flier", "fling",
    "flint", "flirt", "float", "flock", "flood", "floor", "flora", "floss", "flour", "flout",
    "flown", "fluff", "fluid", "fluke", "flume", "flung", "flunk", "flush", "flute", "foamy",
    "focal", "focus", "foggy", "foist", "folio", "folly", "foray", "force", "forge", "forgo",
    "forte", "forth", "forty", "forum", "found", "foyer", "frail", "frame", "frank", "fraud",
];

fn ddg_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent("LiteWarden/0.1.0")
        .build()
        .map_err(|e| format!("初始化网络客户端失败: {e}"))
}

/// 清洗并校验 DuckDuckGo Bearer Token（剥离大小写前缀、首尾空白，拦截换行或非法字符）
pub fn normalize_ddg_token(raw: &str) -> Result<String, String> {
    let mut s = raw.trim();
    loop {
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("bearer ") {
            s = s[7..].trim();
        } else if lower.starts_with("bearer:") {
            s = s[7..].trim();
        } else {
            break;
        }
    }
    if s.is_empty() {
        return Err("请先配置 DuckDuckGo API Token 或完成邮箱验证登录".into());
    }
    if !s.chars().all(|c| c.is_ascii_graphic()) {
        return Err("DuckDuckGo Token 包含空格、换行或非法字符，请重新复制纯 Token".into());
    }
    Ok(s.to_string())
}

fn format_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error;
    let mut parts = vec![err.to_string()];
    let mut source = err.source();
    while let Some(s) = source {
        let text = s.to_string();
        if !parts.iter().any(|p| p == &text) {
            parts.push(text);
        }
        source = s.source();
    }
    parts.join(" -> ")
}

/// 调用 DuckDuckGo Email Protection API 生成一条随机私有 @duck.com 转发别名
pub async fn duckduckgo_generate_alias(token: &str) -> Result<String, String> {
    let clean_token = normalize_ddg_token(token)?;

    let client = ddg_http_client()?;
    let resp = client
        .post("https://quack.duckduckgo.com/api/email/addresses")
        .bearer_auth(&clean_token)
        .send()
        .await
        .map_err(|e| format!("生成 DuckDuckGo 转发邮箱失败（请检查网络/代理）: {}", format_reqwest_error(&e)))?;

    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err("DuckDuckGo Token 已失效或无权限，请重新验证或更换 Token".into());
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 DuckDuckGo 响应失败（HTTP {status}）: {e}"))?;

    if !status.is_success() {
        let msg = json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("请求被拒绝");
        return Err(format!("生成失败（HTTP {status}）：{msg}"));
    }

    let address = json
        .get("address")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "DuckDuckGo 响应中缺少 address 字段".to_string())?;

    if address.contains('@') {
        Ok(address.to_string())
    } else {
        Ok(format!("{address}@duck.com"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_requested_length_and_strict_symbols() {
        let pwd = generate_password(&PasswordOptions {
            length: 5,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: true,
            exclude_strict_symbols: true,
        });
        assert_eq!(pwd.chars().count(), 5);
        assert!(!pwd.chars().any(|c| "()[]{}".contains(c)));
    }

    #[test]
    fn generates_passphrase_with_words_and_separator() {
        let phrase = generate_passphrase(&PassphraseOptions {
            word_count: 5,
            separator: ".".into(),
            capitalize: true,
            include_number: true,
        });
        assert_eq!(phrase.split('.').count(), 5);
        assert!(phrase.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn generates_pin_with_digits() {
        let pin = generate_pin(&PinOptions {
            length: 6,
            avoid_repeating: true,
        });
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn normalizes_ddg_token_and_rejects_invalid_chars() {
        assert_eq!(normalize_ddg_token("  bearer abc123  ").unwrap(), "abc123");
        assert_eq!(normalize_ddg_token("Bearer: xyz_99").unwrap(), "xyz_99");
        assert!(normalize_ddg_token("   ").is_err());
        assert!(normalize_ddg_token("abc\ndef").is_err());
        assert!(normalize_ddg_token("abc def").is_err());
    }
}

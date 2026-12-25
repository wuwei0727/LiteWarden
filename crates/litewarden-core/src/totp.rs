use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

use crate::error::{CoreError, CoreResult};

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
static TOTP_CLOCK_OFFSET_SECS: AtomicI64 = AtomicI64::new(0);

/// 更新 TOTP 生成器使用的网络时钟偏移（单位：秒，正数表示服务端时间快于本机）
pub fn set_totp_clock_offset_secs(offset_secs: i64) {
    TOTP_CLOCK_OFFSET_SECS.store(offset_secs, Ordering::Relaxed);
}

pub fn get_totp_clock_offset_secs() -> i64 {
    TOTP_CLOCK_OFFSET_SECS.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub next_code: String,
    pub period: u64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone)]
struct ParsedTotp {
    secret: Vec<u8>,
    digits: u32,
    period: u64,
    algorithm: TotpAlgorithm,
    is_steam: bool,
}

fn decode_base32_secret(raw: &str) -> CoreResult<Vec<u8>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CoreError::InvalidTotp("TOTP 密钥为空".into()));
    }
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| CoreError::InvalidTotp(format!("Base32 解码失败: {e}")))
}

fn parse_totp_spec(raw: &str) -> CoreResult<ParsedTotp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidTotp("TOTP 字符串为空".into()));
    }

    if let Some(rest) = trimmed.strip_prefix("steam://") {
        let secret = decode_base32_secret(rest)?;
        return Ok(ParsedTotp {
            secret,
            digits: 5,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
            is_steam: true,
        });
    }

    if trimmed.starts_with("otpauth://") {
        let parsed = Url::parse(trimmed)
            .map_err(|e| CoreError::InvalidTotp(format!("otpauth URI 解析失败: {e}")))?;
        let mut secret_str = None;
        let mut digits = 6u32;
        let mut period = 30u64;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut is_steam = false;

        for (k, v) in parsed.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret_str = Some(v.into_owned()),
                "digits" => {
                    if let Ok(d) = v.parse::<u32>() {
                        if (4..=10).contains(&d) {
                            digits = d;
                        }
                    }
                }
                "period" => {
                    if let Ok(p) = v.parse::<u64>() {
                        if p > 0 {
                            period = p;
                        }
                    }
                }
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        _ => TotpAlgorithm::Sha1,
                    };
                }
                "encoder" => {
                    if v.eq_ignore_ascii_case("steam") {
                        is_steam = true;
                    }
                }
                _ => {}
            }
        }

        let secret = decode_base32_secret(
            secret_str
                .as_deref()
                .ok_or_else(|| CoreError::InvalidTotp("otpauth URI 缺少 secret 参数".into()))?,
        )?;
        return Ok(ParsedTotp {
            secret,
            digits: if is_steam { 5 } else { digits },
            period,
            algorithm,
            is_steam,
        });
    }

    let secret = decode_base32_secret(trimmed)?;
    Ok(ParsedTotp {
        secret,
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
        is_steam: false,
    })
}

fn compute_hmac(algo: TotpAlgorithm, secret: &[u8], counter: u64) -> CoreResult<Vec<u8>> {
    let msg = counter.to_be_bytes();
    match algo {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret)
                .map_err(|e| CoreError::InvalidTotp(e.to_string()))?;
            mac.update(&msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
                .map_err(|e| CoreError::InvalidTotp(e.to_string()))?;
            mac.update(&msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(secret)
                .map_err(|e| CoreError::InvalidTotp(e.to_string()))?;
            mac.update(&msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

fn compute_code_for_counter(spec: &ParsedTotp, counter: u64) -> CoreResult<String> {
    let digest = compute_hmac(spec.algorithm, &spec.secret, counter)?;

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let mut binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);

    let code = if spec.is_steam {
        let mut chars = String::with_capacity(5);
        for _ in 0..5 {
            let idx = (binary as usize) % STEAM_ALPHABET.len();
            chars.push(STEAM_ALPHABET[idx] as char);
            binary /= STEAM_ALPHABET.len() as u32;
        }
        chars
    } else {
        let modulus = 10u32.pow(spec.digits);
        format!("{:0width$}", binary % modulus, width = spec.digits as usize)
    };
    Ok(code)
}

/// 按指定 Unix 时间戳生成 TOTP / Steam Guard 验证码（含下一周期预览码）
pub fn generate_totp_at(raw_spec: &str, unix_secs: u64) -> CoreResult<TotpCode> {
    let spec = parse_totp_spec(raw_spec)?;
    let counter = unix_secs / spec.period;
    let remaining_secs = spec.period - (unix_secs % spec.period);
    let code = compute_code_for_counter(&spec, counter)?;
    let next_code = compute_code_for_counter(&spec, counter.saturating_add(1))?;

    Ok(TotpCode {
        code,
        next_code,
        period: spec.period,
        remaining_secs,
    })
}

/// 按当前系统时间（自动叠加服务端 HTTP Date 校准偏移）生成 TOTP / Steam Guard 验证码
pub fn generate_totp_now(raw_spec: &str) -> CoreResult<TotpCode> {
    generate_totp_at(raw_spec, totp_now_secs())
}

/// 返回与动态码生成使用同一校准偏移的时间，供调用方判断换码边界。
pub fn totp_now_secs() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let offset = TOTP_CLOCK_OFFSET_SECS.load(Ordering::Relaxed);
    (now as i64).saturating_add(offset).max(0) as u64
}

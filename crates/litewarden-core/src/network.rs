use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{LazyLock, Mutex},
};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    pub exposure: bool,
    pub aliases: bool,
    pub updates: bool,
    pub history: bool,
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            exposure: true,
            aliases: true,
            updates: true,
            history: true,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Login,
    Sync,
    Vault,
    Exposure,
    Aliases,
    Updates,
    Download,
}

#[derive(Clone, Serialize)]
pub struct Event {
    time: i64,
    host: String,
    purpose: Purpose,
    allowed: bool,
}

#[derive(Default, Serialize, Clone)]
pub struct Network {
    permissions: Permissions,
    events: VecDeque<Event>,
}

static STATE: LazyLock<Mutex<Option<Network>>> = LazyLock::new(|| Mutex::new(None));
pub const KEY: &str = "desktop_network_permissions_v1";

pub fn init(raw: Result<Option<String>, String>) {
    let permissions = match raw {
        Ok(None) => Some(Permissions::default()),
        Ok(Some(s)) => serde_json::from_str(&s).ok(),
        Err(_) => None,
    }
    .unwrap_or(Permissions {
        exposure: false,
        aliases: false,
        updates: false,
        history: false,
    });
    *STATE.lock().unwrap() = Some(Network {
        permissions,
        events: VecDeque::new(),
    });
}

pub fn configure(
    change: Option<Permissions>,
    clear: bool,
    save: impl FnOnce(&str) -> Result<(), String>,
) -> Result<Network, String> {
    let mut state = STATE.lock().unwrap();
    let net = state.as_mut().ok_or("联网设置尚未初始化")?;
    if let Some(p) = change {
        save(&serde_json::to_string(&p).map_err(|e| e.to_string())?)?;
        net.permissions = p;
    }
    if clear || !net.permissions.history {
        net.events.clear();
    }
    Ok(net.clone())
}

impl Network {
    fn check(&mut self, url: &reqwest::Url, purpose: Purpose) -> bool {
        let allowed = match purpose {
            Purpose::Exposure => self.permissions.exposure,
            Purpose::Aliases => self.permissions.aliases,
            Purpose::Updates | Purpose::Download => self.permissions.updates,
            _ => true,
        };
        if self.permissions.history {
            self.events.truncate(99);
            self.events.push_front(Event {
                time: chrono::Utc::now().timestamp_millis(),
                host: url.host_str().unwrap_or_default().to_owned(),
                purpose,
                allowed,
            });
        }
        allowed
    }
}

pub(crate) fn permit(url: &str, purpose: Purpose) -> Result<(), String> {
    let url = reqwest::Url::parse(url).map_err(|_| "无效的请求地址")?;
    if let Some(net) = STATE.lock().unwrap().as_mut() {
        if !net.check(&url, purpose) {
            return Err("已在「关于与更新 → 联网权限」中禁止此请求".into());
        }
    }
    Ok(())
}

pub(crate) trait VaultRequest {
    async fn send_vault(self) -> reqwest::Result<reqwest::Response>;
}

impl VaultRequest for reqwest::RequestBuilder {
    async fn send_vault(self) -> reqwest::Result<reqwest::Response> {
        let (client, req) = self.build_split();
        let req = req?;
        let path = req.url().path();
        let purpose = if path.ends_with("/connect/token") || path.ends_with("/accounts/prelogin") {
            Purpose::Login
        } else if path.ends_with("/sync") {
            Purpose::Sync
        } else {
            Purpose::Vault
        };
        if let Some(net) = STATE.lock().unwrap().as_mut() {
            net.check(req.url(), purpose);
        }
        client.execute(req).await
    }
}

pub async fn exposure(prefix: &str) -> Result<String, String> {
    if prefix.len() != 5 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("无效的查询前缀".into());
    }
    let endpoint = "https://api.pwnedpasswords.com/range/";
    permit(endpoint, Purpose::Exposure)?;
    let failed = "泄露检查请求失败";
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| failed)?;
    let res = client
        .get(format!("{endpoint}{prefix}"))
        .header("Add-Padding", "true")
        .header("Cache-Control", "no-store")
        .send()
        .await
        .map_err(|_| failed)?;
    if !res.status().is_success() {
        return Err(failed.into());
    }
    res.text().await.map_err(|_| failed.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redaction_bounds_and_permissions() {
        let mut net = Network::default();
        let url =
            reqwest::Url::parse("https://fake:secret@example.test:443/secret?otp=secret#secret")
                .unwrap();
        net.permissions.exposure = false;
        net.permissions.aliases = false;
        net.permissions.updates = false;
        for purpose in [
            Purpose::Exposure,
            Purpose::Aliases,
            Purpose::Updates,
            Purpose::Download,
        ] {
            assert!(!net.check(&url, purpose));
        }
        for _ in 0..110 {
            assert!(net.check(&url, Purpose::Sync));
        }
        assert_eq!(net.events.len(), 100);
        assert_eq!(net.events[0].host, "example.test");
        assert!(!serde_json::to_string(&net).unwrap().contains("secret"));
    }
    #[tokio::test]
    async fn reject_full_hash_before_network() {
        assert!(exposure("0123456789").await.is_err());
        assert!(exposure("0/123").await.is_err());
    }
}

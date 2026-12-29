use crate::network::{permit, Purpose, VaultRequest};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{CoreError, CoreResult};
use crate::models::{
    LoginOutcome, PreloginResponse, RawCipher, RawFolder, RawSyncResponse, TokenSuccessResponse,
    TwoFactorChallenge,
};

/// Bitwarden / Vaultwarden 服务器端点配置
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerEndpoints {
    pub base_url: String,
    pub identity_url: String,
    pub api_url: String,
}

impl ServerEndpoints {
    /// 从用户输入规范化服务器地址（支持官方美区、官方欧区及任意自建 Vaultwarden）
    pub fn from_input(input: &str) -> CoreResult<Self> {
        let trimmed = input.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(CoreError::InvalidServerUrl("服务器地址不能为空".into()));
        }

        let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else {
            format!("https://{trimmed}")
        };

        let parsed = Url::parse(&with_scheme)
            .map_err(|e| CoreError::InvalidServerUrl(e.to_string()))?;
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();

        if host == "vault.bitwarden.com" || host == "bitwarden.com" {
            return Ok(Self {
                base_url: "https://vault.bitwarden.com".into(),
                identity_url: "https://identity.bitwarden.com".into(),
                api_url: "https://api.bitwarden.com".into(),
            });
        }

        if host == "vault.bitwarden.eu" || host == "bitwarden.eu" {
            return Ok(Self {
                base_url: "https://vault.bitwarden.eu".into(),
                identity_url: "https://identity.bitwarden.eu".into(),
                api_url: "https://api.bitwarden.eu".into(),
            });
        }

        let normalized = parsed.as_str().trim_end_matches('/').to_string();
        Ok(Self {
            identity_url: format!("{normalized}/identity"),
            api_url: format!("{normalized}/api"),
            base_url: normalized,
        })
    }
}

#[derive(Clone)]
pub struct BitwardenClient {
    http: Client,
    endpoints: ServerEndpoints,
}

#[derive(Debug, Deserialize)]
struct IdentityErrorBody {
    #[serde(rename = "error_description")]
    error_description: Option<String>,
    #[serde(rename = "TwoFactorProviders")]
    two_factor_providers: Option<Vec<String>>,
    #[serde(rename = "TwoFactorProviders2")]
    two_factor_providers2: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "ErrorModel")]
    error_model: Option<ErrorModel>,
}

#[derive(Debug, Deserialize)]
struct ErrorModel {
    #[serde(rename = "Message")]
    message: Option<String>,
}

impl BitwardenClient {
    fn update_clock_offset_from_headers(headers: &reqwest::header::HeaderMap) {
        let Some(date_val) = headers.get(reqwest::header::DATE) else {
            return;
        };
        let Ok(date_str) = date_val.to_str() else {
            return;
        };
        let Ok(server_dt) = chrono::DateTime::parse_from_rfc2822(date_str) else {
            return;
        };
        let server_secs = server_dt.timestamp();
        let local_secs = chrono::Utc::now().timestamp();
        let diff = server_secs.saturating_sub(local_secs);
        // 仅在合理误差范围（±24 小时）内校准；小于 2 秒忽略网络往返抖动
        if diff.abs() <= 86_400 {
            crate::totp::set_totp_clock_offset_secs(if diff.abs() >= 2 { diff } else { 0 });
        }
    }

    pub fn new(endpoints: ServerEndpoints, accept_invalid_certs: bool) -> CoreResult<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "Bitwarden-Client-Name",
            reqwest::header::HeaderValue::from_static("desktop"),
        );
        headers.insert(
            "Bitwarden-Client-Version",
            reqwest::header::HeaderValue::from_static("2025.12.0"),
        );
        headers.insert(
            "Device-Type",
            reqwest::header::HeaderValue::from_static("8"),
        );

        let builder = Client::builder();
        #[cfg(target_os = "android")]
        let builder = builder
            .connect_timeout(std::time::Duration::from_secs(6))
            .read_timeout(std::time::Duration::from_secs(45));
        let http = builder
            .user_agent("LiteWarden/0.1.0")
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::custom(|a| {
                if a.previous().len() >= 10 || a.previous().first().is_some_and(|u| u.origin() != a.url().origin()) {
                    return a.error("拒绝密码库跨来源或过多重定向");
                }
                let _ = permit(a.url().as_str(), Purpose::Vault);
                a.follow()
            }))
            .danger_accept_invalid_certs(accept_invalid_certs)
            .timeout(std::time::Duration::from_secs(20))
            .build()?;
        Ok(Self { http, endpoints })
    }

    pub fn endpoints(&self) -> &ServerEndpoints {
        &self.endpoints
    }

    fn is_retryable_status(status: u16) -> bool {
        matches!(status, 429 | 502 | 503 | 504)
    }

    fn parse_retry_after_ms(headers: &reqwest::header::HeaderMap) -> Option<u64> {
        let val = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
        let secs = val.parse::<u64>().ok()?;
        Some((secs * 1000).clamp(500, 5000))
    }

    /// 对幂等请求执行短退避重试（应对代理抖动、服务冷启动或 HTTP 429/5xx 限流）
    async fn send_with_retry<F>(&self, mut build_req: F) -> CoreResult<reqwest::Response>
    where
        F: FnMut() -> reqwest::RequestBuilder,
    {
        const BACKOFFS_MS: [u64; 2] = [400, 1200];
        let mut attempt = 0usize;
        loop {
            match build_req().send_vault().await {
                Ok(resp) => {
                    let status = resp.status();
                    Self::update_clock_offset_from_headers(resp.headers());
                    if Self::is_retryable_status(status.as_u16()) && attempt < BACKOFFS_MS.len() {
                        let wait_ms = if status.as_u16() == 429 {
                            Self::parse_retry_after_ms(resp.headers())
                                .unwrap_or(BACKOFFS_MS[attempt])
                        } else {
                            BACKOFFS_MS[attempt]
                        };
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
                        continue;
                    }
                    if status.as_u16() == 429 {
                        return Err(CoreError::ApiError {
                            status: 429,
                            message: "请求过于频繁（HTTP 429），请稍后再试".into(),
                        });
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    let retryable = err.is_timeout() || err.is_connect();
                    if retryable && attempt < BACKOFFS_MS.len() {
                        let wait_ms = BACKOFFS_MS[attempt];
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
                        continue;
                    }
                    return Err(err.into());
                }
            }
        }
    }

    /// 1. Prelogin：获取账号的 KDF 算法与参数
    pub async fn prelogin(&self, email: &str) -> CoreResult<PreloginResponse> {
        let url = format!("{}/accounts/prelogin", self.endpoints.identity_url);
        let body = serde_json::json!({ "email": email.trim().to_lowercase() });
        let resp = self
            .send_with_retry(|| {
                self.http
                    .post(&url)
                    .header("Accept-Encoding", "identity")
                    .json(&body)
            })
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: text,
            });
        }

        Ok(serde_json::from_slice(&resp.bytes().await?)?)
    }

    /// 2. OAuth2 密码模式登录（自动识别 2FA 挑战）
    pub async fn login(
        &self,
        email: &str,
        master_password_hash: &str,
        device_id: &str,
        two_factor_provider: Option<u8>,
        two_factor_token: Option<&str>,
    ) -> CoreResult<LoginOutcome> {
        let url = format!("{}/connect/token", self.endpoints.identity_url);
        let email_lower = email.trim().to_lowercase();
        let auth_email_header = URL_SAFE_NO_PAD.encode(email_lower.as_bytes());

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".into()),
            ("username", email_lower),
            ("password", master_password_hash.to_string()),
            ("scope", "api offline_access".into()),
            ("client_id", "desktop".into()),
            ("deviceType", "8".into()), // 8 = WindowsDesktop
            ("deviceIdentifier", device_id.to_string()),
            ("deviceName", "LiteWarden".into()),
        ];

        if let (Some(provider), Some(token)) = (two_factor_provider, two_factor_token) {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                form.push(("twoFactorProvider", provider.to_string()));
                form.push(("twoFactorToken", trimmed.to_string()));
                form.push(("twoFactorRemember", "0".into()));
            }
        }

        let resp = self
            .http
            .post(&url)
            .header("Auth-Email", auth_email_header)
            .header("Accept-Encoding", "identity")
            .form(&form)
            .send_vault()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await?;

        if status.is_success() {
            let token: TokenSuccessResponse = serde_json::from_str(&body_text)?;
            return Ok(LoginOutcome::Authenticated(token));
        }

        if status == StatusCode::BAD_REQUEST {
            if let Ok(err_body) = serde_json::from_str::<IdentityErrorBody>(&body_text) {
                if let Some(raw_providers) = err_body.two_factor_providers {
                    let providers: Vec<u8> = raw_providers
                        .iter()
                        .filter_map(|p| p.parse::<u8>().ok())
                        .collect();
                    if !providers.is_empty() {
                        let email_hint = err_body
                            .two_factor_providers2
                            .as_ref()
                            .and_then(|m| m.get("1"))
                            .and_then(|v| v.get("Email"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        return Ok(LoginOutcome::TwoFactorRequired(TwoFactorChallenge {
                            providers,
                            email_hint,
                            message: err_body.error_description,
                        }));
                    }
                }
                if let Some(msg) = err_body
                    .error_model
                    .and_then(|m| m.message)
                    .or(err_body.error_description)
                {
                    if msg.to_ascii_lowercase().contains("username or password is incorrect") {
                        return Err(CoreError::InvalidCredentials);
                    }
                    return Err(CoreError::ApiError {
                        status: status.as_u16(),
                        message: msg,
                    });
                }
            }
        }

        Err(CoreError::ApiError {
            status: status.as_u16(),
            message: body_text,
        })
    }

    /// 2b. OAuth2 API Key（client_credentials）模式登录（官方云免新设备邮件验证与验证码）
    pub async fn login_with_api_key(
        &self,
        client_id: &str,
        client_secret: &str,
        device_id: &str,
    ) -> CoreResult<TokenSuccessResponse> {
        let url = format!("{}/connect/token", self.endpoints.identity_url);
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id.trim()),
            ("client_secret", client_secret.trim()),
            ("deviceType", "8"),
            ("deviceIdentifier", device_id),
            ("deviceName", "LiteWarden"),
        ];

        let resp = self
            .send_with_retry(|| self.http.post(&url).form(&form))
            .await?;
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();

        if status.is_success() {
            return Ok(serde_json::from_str(&body_text)?);
        }

        if status == StatusCode::BAD_REQUEST {
            if let Ok(err_body) = serde_json::from_str::<IdentityErrorBody>(&body_text) {
                if let Some(msg) = err_body
                    .error_model
                    .and_then(|m| m.message)
                    .or(err_body.error_description)
                {
                    return Err(CoreError::ApiError {
                        status: status.as_u16(),
                        message: msg,
                    });
                }
            }
        }

        Err(CoreError::ApiError {
            status: status.as_u16(),
            message: body_text,
        })
    }

    /// 3. 使用 Refresh Token 刷新 Access Token
    pub async fn refresh_token(&self, refresh_token: &str) -> CoreResult<TokenSuccessResponse> {
        let url = format!("{}/connect/token", self.endpoints.identity_url);
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", refresh_token),
        ];

        let resp = self
            .send_with_retry(|| self.http.post(&url).form(&form))
            .await?;
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// 4. 全量同步密文库（只读）
    pub async fn sync(&self, access_token: &str) -> CoreResult<RawSyncResponse> {
        Ok(self.sync_with_json(access_token).await?.0)
    }

    /// 移动端直接缓存已解析验证的密文响应，避免对全库重新序列化。
    pub async fn sync_with_json(
        &self,
        access_token: &str,
    ) -> CoreResult<(RawSyncResponse, String)> {
        self.sync_with_progress(access_token, |_| {}).await
    }

    pub async fn sync_with_progress(
        &self,
        access_token: &str,
        progress: impl Fn(usize),
    ) -> CoreResult<(RawSyncResponse, String)> {
        let url = format!("{}/sync", self.endpoints.api_url);
        // Android 的弱网全量同步按每次读取限时，另留总时长上限防止无限等待。
        let limit = if cfg!(target_os = "android") {
            1800
        } else {
            90
        };
        let mut retry = false;
        let mut uncompressed = false;
        'download: loop {
            progress(0);
            let mut resp = self
                .send_with_retry(|| {
                    let req = self
                        .http
                        .get(&url)
                        .bearer_auth(access_token)
                        .timeout(std::time::Duration::from_secs(limit));
                    if uncompressed {
                        req.header("Accept-Encoding", "identity")
                    } else {
                        req
                    }
                })
                .await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(CoreError::ApiError {
                    status: status.as_u16(),
                    message: resp.text().await.unwrap_or_default(),
                });
            }
            let mut bytes = Vec::new();
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        bytes.extend_from_slice(&chunk);
                        progress(bytes.len());
                    }
                    Ok(None) => break,
                    Err(e) if !retry && (e.is_decode() || e.is_body() || e.is_timeout()) => {
                        // 仅重试只读同步。超时保留压缩，解压失败改用原始响应。
                        uncompressed = !e.is_timeout();
                        retry = true;
                        continue 'download;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let body = String::from_utf8(bytes)
                .map_err(|_| CoreError::Validation("同步响应不是有效的 UTF-8".into()))?;
            match serde_json::from_str(&body) {
                Ok(sync) => return Ok((sync, body)),
                Err(e) if !retry && e.is_eof() => {
                    retry = true;
                    uncompressed = true;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// 5. 新建个人条目（POST /api/ciphers）
    pub async fn create_cipher(
        &self,
        access_token: &str,
        payload: &serde_json::Value,
    ) -> CoreResult<RawCipher> {
        let url = format!("{}/ciphers", self.endpoints.api_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(payload)
            .send_vault()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// 5b. 拉取单条最新密文条目（GET /api/ciphers/{id}，用于写回前获取最新 revisionDate 与扩展字段）
    pub async fn get_cipher(&self, access_token: &str, cipher_id: &str) -> CoreResult<RawCipher> {
        let url = format!("{}/ciphers/{}", self.endpoints.api_url, cipher_id);
        let resp = self
            .send_with_retry(|| self.http.get(&url).bearer_auth(access_token))
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// partial 同时更新两个用户属性。调用方从最新记录保留未修改的那一项。
    pub async fn update_cipher_metadata(
        &self,
        access_token: &str,
        cipher_id: &str,
        favorite: bool,
        folder_id: Option<&str>,
    ) -> CoreResult<RawCipher> {
        let url = format!("{}/ciphers/{}/partial", self.endpoints.api_url, cipher_id);
        let resp = self.http.put(url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({"favorite": favorite, "folderId": folder_id}))
            .send_vault()
            .await?;
        Self::update_clock_offset_from_headers(resp.headers());
        if !resp.status().is_success() {
            return Err(CoreError::ApiError {
                status: resp.status().as_u16(),
                message: "更新收藏或分组失败".into(),
            });
        }
        let matches = |c: &RawCipher| {
            c.id == cipher_id && c.deleted_date.is_none() && c.organization_id.is_none()
                && c.favorite == favorite && c.folder_id.as_deref() == folder_id
        };
        // 支持返回完整条目的服务器，空响应或不一致时再单独核对。
        if let Ok(saved) = resp.json::<RawCipher>().await
            && saved.name.is_some() && saved.revision_date.is_some() && matches(&saved)
        {
            return Ok(saved);
        }
        let saved = self.get_cipher(access_token, cipher_id).await.map_err(|_| {
            CoreError::Validation("已提交，但无法读回云端条目，请同步后核对".into())
        })?;
        if !matches(&saved) {
            return Err(CoreError::Validation("云端收藏或分组与提交结果不一致，请同步后核对".into()));
        }
        Ok(saved)
    }

    /// 6. 更新个人条目（PUT /api/ciphers/{id}，使用严格规范化的 CipherRequestModel 载荷）
    pub async fn update_cipher(
        &self,
        access_token: &str,
        cipher_id: &str,
        payload: &serde_json::Value,
    ) -> CoreResult<RawCipher> {
        let url = format!("{}/ciphers/{}", self.endpoints.api_url, cipher_id);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(access_token)
            .json(payload)
            .send_vault()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// 7. 移入回收站（PUT /api/ciphers/{id}/delete）
    pub async fn soft_delete_cipher(&self, access_token: &str, cipher_id: &str) -> CoreResult<()> {
        let url = format!("{}/ciphers/{}/delete", self.endpoints.api_url, cipher_id);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(access_token)
            .send_vault()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body_text = resp.text().await.unwrap_or_default();
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(())
    }

    /// 8. 从回收站还原（PUT /api/ciphers/{id}/restore）
    pub async fn restore_cipher(
        &self,
        access_token: &str,
        cipher_id: &str,
    ) -> CoreResult<RawCipher> {
        let url = format!("{}/ciphers/{}/restore", self.endpoints.api_url, cipher_id);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(access_token)
            .send_vault()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// 9. 永久删除回收站条目（DELETE /api/ciphers/{id}）
    pub async fn permanent_delete_cipher(
        &self,
        access_token: &str,
        cipher_id: &str,
    ) -> CoreResult<()> {
        let url = format!("{}/ciphers/{}", self.endpoints.api_url, cipher_id);
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(access_token)
            .send_vault()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body_text = resp.text().await.unwrap_or_default();
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(())
    }

    /// 10. 新建分组（POST /api/folders）
    pub async fn create_folder(
        &self,
        access_token: &str,
        encrypted_name: &str,
    ) -> CoreResult<RawFolder> {
        let url = format!("{}/folders", self.endpoints.api_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "name": encrypted_name }))
            .send_vault()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// 11. 重命名分组（PUT /api/folders/{id}）
    pub async fn update_folder(
        &self,
        access_token: &str,
        folder_id: &str,
        encrypted_name: &str,
    ) -> CoreResult<RawFolder> {
        let url = format!("{}/folders/{}", self.endpoints.api_url, folder_id);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "name": encrypted_name }))
            .send_vault()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(serde_json::from_str(&body_text)?)
    }

    /// 12. 删除分组（DELETE /api/folders/{id}）
    pub async fn delete_folder(&self, access_token: &str, folder_id: &str) -> CoreResult<()> {
        let url = format!("{}/folders/{}", self.endpoints.api_url, folder_id);
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(access_token)
            .send_vault()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body_text = resp.text().await.unwrap_or_default();
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: body_text,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestReleaseInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes_excerpt: Option<String>,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseApiResponse {
    tag_name: String,
    html_url: String,
    published_at: Option<String>,
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

fn normalize_sha256_digest(raw: Option<&str>) -> Option<String> {
    let val = raw?.trim();
    let hex = val
        .strip_prefix("sha256:")
        .or_else(|| val.strip_prefix("SHA256:"))
        .unwrap_or(val)
        .trim();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn select_preferred_release_asset(assets: &[GithubReleaseAsset]) -> Option<&GithubReleaseAsset> {
    assets.iter().find(|asset| asset.name.eq_ignore_ascii_case("LiteWarden_Setup.exe"))
}

pub fn is_allowed_release_download_url(raw_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    lower == "github.com" || lower.ends_with(".githubusercontent.com")
}

fn parse_semver_parts(raw: &str) -> Vec<u64> {
    raw.trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or("")
        .split('.')
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let cur = parse_semver_parts(current);
    let lat = parse_semver_parts(latest);
    if cur.is_empty() || lat.is_empty() {
        return false;
    }
    let max_len = cur.len().max(lat.len());
    for i in 0..max_len {
        let c = *cur.get(i).unwrap_or(&0);
        let l = *lat.get(i).unwrap_or(&0);
        if l != c {
            return l > c;
        }
    }
    false
}

pub async fn fetch_latest_github_release(
    repo: &str,
    current_version: &str,
) -> Result<LatestReleaseInfo, CoreError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(8))
        .build()?;

    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    permit(&url, Purpose::Updates).map_err(CoreError::Validation)?;
    let resp = client
        .get(&url)
        .header(
            reqwest::header::USER_AGENT,
            format!("LiteWarden/{current_version}"),
        )
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await?;

    let status = resp.status();
    if status.as_u16() == 404 {
        return Ok(LatestReleaseInfo {
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            has_update: false,
            release_url: format!("https://github.com/{repo}/releases"),
            published_at: None,
            notes_excerpt: Some("NO_RELEASE_YET".to_string()),
            asset_name: None,
            asset_url: None,
            asset_size: None,
            asset_sha256: None,
        });
    }
    if !status.is_success() {
        return Err(CoreError::ApiError {
            status: status.as_u16(),
            message: format!("获取最新版本失败（HTTP {}）", status.as_u16()),
        });
    }

    let payload: GithubReleaseApiResponse = resp.json().await?;

    let latest_clean = payload.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let has_update = is_newer_version(current_version, &latest_clean);
    let notes_excerpt = payload
        .body
        .map(|b| {
            let trimmed = b.trim();
            if trimmed.chars().count() > 240 {
                let head: String = trimmed.chars().take(240).collect();
                format!("{head}...")
            } else {
                trimmed.to_string()
            }
        })
        .filter(|s| !s.is_empty());

    let preferred_asset = select_preferred_release_asset(&payload.assets);
    let asset_name = preferred_asset.map(|a| a.name.clone());
    let asset_url = preferred_asset.map(|a| a.browser_download_url.clone());
    let asset_size = preferred_asset.map(|a| a.size);
    let asset_sha256 = preferred_asset.and_then(|a| normalize_sha256_digest(a.digest.as_deref()));

    Ok(LatestReleaseInfo {
        current_version: current_version.to_string(),
        latest_version: latest_clean,
        has_update,
        release_url: payload.html_url,
        published_at: payload.published_at,
        notes_excerpt,
        asset_name,
        asset_url,
        asset_size,
        asset_sha256,
    })
}

pub async fn download_release_asset<F>(
    url: &str,
    dest_path: &std::path::Path,
    expected_sha256: Option<&str>,
    current_version: &str,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(u64, Option<u64>),
{
    use sha2::Digest;
    use std::io::Write;

    if !is_allowed_release_download_url(url) {
        return Err("下载地址不在允许的 GitHub 域名白名单内".into());
    }

    let expected = normalize_sha256_digest(expected_sha256).ok_or("缺少有效的 SHA-256，已停止更新")?;
    permit(url, Purpose::Download)?;
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建临时下载目录失败: {e}"))?;
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() >= 10 || !is_allowed_release_download_url(a.url().as_str())
                || permit(a.url().as_str(), Purpose::Download).is_err() {
                return a.error("拒绝安装包重定向");
            }
            a.follow()
        }))
        .timeout(std::time::Duration::from_secs(180))
        .build()
        .map_err(|e| format!("初始化下载客户端失败: {e}"))?;

    let mut resp = client
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            format!("LiteWarden/{current_version}"),
        )
        .send()
        .await
        .map_err(|e| format!("下载安装包请求失败: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("下载安装包失败（HTTP {}）", status.as_u16()));
    }

    let total = resp.content_length();
    let mut file = std::fs::File::create(dest_path)
        .map_err(|e| format!("创建安装包临时文件失败: {e}"))?;
    let mut hasher = sha2::Sha256::new();
    let mut downloaded: u64 = 0;

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取安装包数据流失败: {e}"))?
    {
        file.write_all(&chunk)
            .map_err(|e| format!("写入安装包失败: {e}"))?;
        hasher.update(&chunk);
        downloaded += chunk.len() as u64;
        on_progress(downloaded, total);
    }
    file.flush()
        .map_err(|e| format!("刷新安装包文件缓冲失败: {e}"))?;
    drop(file);

    {
        let actual = data_encoding::HEXLOWER.encode(&hasher.finalize());
        if actual != expected {
            let _ = std::fs::remove_file(dest_path);
            return Err("安装包 SHA-256 校验失败，已终止更新".into());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        BitwardenClient, GithubReleaseAsset, is_allowed_release_download_url, is_newer_version,
        normalize_sha256_digest, select_preferred_release_asset,
    };
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    #[test]
    fn retryable_status_matches_transient_errors_only() {
        assert!(BitwardenClient::is_retryable_status(429));
        assert!(BitwardenClient::is_retryable_status(502));
        assert!(BitwardenClient::is_retryable_status(503));
        assert!(BitwardenClient::is_retryable_status(504));
        assert!(!BitwardenClient::is_retryable_status(200));
        assert!(!BitwardenClient::is_retryable_status(400));
        assert!(!BitwardenClient::is_retryable_status(401));
        assert!(!BitwardenClient::is_retryable_status(404));
    }

    #[test]
    fn parses_and_clamps_retry_after_header() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("2"));
        assert_eq!(BitwardenClient::parse_retry_after_ms(&headers), Some(2000));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("60"));
        assert_eq!(BitwardenClient::parse_retry_after_ms(&headers), Some(5000));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(BitwardenClient::parse_retry_after_ms(&headers), Some(500));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("invalid"));
        assert_eq!(BitwardenClient::parse_retry_after_ms(&headers), None);
    }

    #[test]
    fn semver_comparison_handles_prefixes_and_segments() {
        assert!(is_newer_version("0.1.1", "v0.1.2"));
        assert!(is_newer_version("0.1.1", "0.2.0"));
        assert!(!is_newer_version("0.1.2", "v0.1.2"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(is_newer_version("0.1.1", "0.1.1.1"));
    }

    #[tokio::test]
    async fn update_requires_digest_before_network() {
        for bad in [None, Some("sha256:123"), Some("invalid")] {
            let err = super::download_release_asset("https://github.com/a/b", std::path::Path::new("unused"), bad, "test", |_,_|{}).await.unwrap_err();
            assert!(err.contains("SHA-256"));
        }
    }

    #[test]
    fn preferred_asset_and_url_checks() {
        let assets = vec![
            GithubReleaseAsset {
                name: "LiteWardenSelfSigned.cer".into(),
                browser_download_url: "https://github.com/wuwei0727/LiteWarden/releases/download/v0.1.2/LiteWardenSelfSigned.cer".into(),
                size: 1024,
                digest: None,
            },
            GithubReleaseAsset {
                name: "LiteWarden_Setup.exe".into(),
                browser_download_url: "https://github.com/wuwei0727/LiteWarden/releases/download/v0.1.2/LiteWarden_Setup.exe".into(),
                size: 8_000_000,
                digest: None,
            },
            GithubReleaseAsset {
                name: "LiteWarden_0.1.2_x64.msix".into(),
                browser_download_url: "https://github.com/wuwei0727/LiteWarden/releases/download/v0.1.2/LiteWarden_0.1.2_x64.msix".into(),
                size: 7_500_000,
                digest: Some("sha256:8E3C195601668A2DC334BE11E44E1C3AF808D0D560262D89CBEB070D443FDC88".into()),
            },
        ];
        let picked = select_preferred_release_asset(&assets).unwrap();
        assert_eq!(picked.name, "LiteWarden_Setup.exe");
        assert!(select_preferred_release_asset(&assets[2..]).is_none());
        assert_eq!(
            normalize_sha256_digest(assets[2].digest.as_deref()),
            Some("8e3c195601668a2dc334be11e44e1c3af808d0d560262d89cbeb070d443fdc88".into())
        );
        assert!(is_allowed_release_download_url(&picked.browser_download_url));
        assert!(is_allowed_release_download_url("https://objects.githubusercontent.com/abc/file.msix"));
        assert!(!is_allowed_release_download_url("http://github.com/a/b"));
        assert!(!is_allowed_release_download_url("https://evil.example.com/file.msix"));
    }
}

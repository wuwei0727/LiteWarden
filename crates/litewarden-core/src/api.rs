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

        let http = Client::builder()
            .user_agent("LiteWarden/0.1.0")
            .default_headers(headers)
            .danger_accept_invalid_certs(accept_invalid_certs)
            .timeout(std::time::Duration::from_secs(20))
            .build()?;
        Ok(Self { http, endpoints })
    }

    pub fn endpoints(&self) -> &ServerEndpoints {
        &self.endpoints
    }

    /// 1. Prelogin：获取账号的 KDF 算法与参数
    pub async fn prelogin(&self, email: &str) -> CoreResult<PreloginResponse> {
        let url = format!("{}/accounts/prelogin", self.endpoints.identity_url);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({ "email": email.trim().to_lowercase() }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(CoreError::ApiError {
                status: status.as_u16(),
                message: text,
            });
        }

        Ok(resp.json::<PreloginResponse>().await?)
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
            .form(&form)
            .send()
            .await?;

        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
        let body_text = resp.text().await.unwrap_or_default();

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

        let resp = self.http.post(&url).form(&form).send().await?;
        let status = resp.status();
        Self::update_clock_offset_from_headers(resp.headers());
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

        let resp = self.http.post(&url).form(&form).send().await?;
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

    /// 4. 全量同步密文库（只读）
    pub async fn sync(&self, access_token: &str) -> CoreResult<RawSyncResponse> {
        let url = format!("{}/sync", self.endpoints.api_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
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
            .send()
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
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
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
            .send()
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
            .send()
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
            .send()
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
            .send()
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
            .send()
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
            .send()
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
            .send()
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

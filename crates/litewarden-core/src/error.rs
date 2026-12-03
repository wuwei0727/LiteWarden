use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("无效的服务器地址: {0}")]
    InvalidServerUrl(String),

    #[error("网络请求失败: {0}")]
    Network(#[from] reqwest::Error),

    #[error("服务端返回错误 ({status}): {message}")]
    ApiError { status: u16, message: String },

    #[error("认证失败或主密码错误")]
    InvalidCredentials,

    #[error("不支持的 KDF 类型: {0}")]
    UnsupportedKdf(u8),

    #[error("加密字符串格式无效: {0}")]
    InvalidCipherString(String),

    #[error("密文校验失败（MAC 不匹配或密钥错误）")]
    MacMismatch,

    #[error("解密失败: {0}")]
    DecryptionFailed(String),

    #[error("加密失败: {0}")]
    EncryptionFailed(String),

    #[error("RSA 解密失败: {0}")]
    RsaDecryptionFailed(String),

    #[error("本地存储错误: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("序列化错误: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("TOTP 配置无效: {0}")]
    InvalidTotp(String),

    #[error("密码库处于锁定状态，请先解锁")]
    VaultLocked,

    #[error("{0}")]
    Validation(String),
}

pub type CoreResult<T> = Result<T, CoreError>;

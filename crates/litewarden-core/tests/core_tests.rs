use std::collections::HashMap;

use litewarden_core::api::ServerEndpoints;
use litewarden_core::crypto::{
    KdfConfig, SymmetricKey, decrypt_string, decrypt_user_key, derive_master_key,
    derive_master_password_hash, encrypt_bytes, encrypt_string, stretch_master_key,
};
use litewarden_core::error::CoreError;
use litewarden_core::matcher::{
    AutoTypeStep, DesktopMatchField, DesktopRule, MatchReason, TargetWindowInfo,
    build_desktop_rule_uri, compile_autotype_sequence, inject_clear_before_fields,
    is_browser_executable, parse_desktop_rule, rank_ciphers_for_window,
};
use litewarden_core::models::{
    CipherWriteInput, RawCipher, RawFido2Credential, RawField, RawFolder, RawLogin, RawLoginUri,
    RawProfile, RawSyncResponse, VaultCard, VaultCipher, VaultField, VaultIdentity, VaultUri,
};
use litewarden_core::passkey::{
    CreatePasskeyRequest, LITEWARDEN_AAGUID, SignAssertionRequest, create_passkey,
    decrypt_passkey_record, encrypt_passkey_record, self_test_passkey_record, sign_assertion,
};
use litewarden_core::password_gen::{PasswordOptions, generate_password};
use litewarden_core::pin::{PinPolicy, seal_user_key_with_pin, unseal_user_key_with_pin};
use litewarden_core::store::{StoredAccountMeta, VaultStore};
use litewarden_core::totp::generate_totp_at;
use litewarden_core::vault::{
    build_cipher_update_request, decrypt_sync_response, encrypt_cipher_for_create,
    encrypt_cipher_for_update, encrypt_folder_name,
};

#[test]
fn test_server_endpoints_normalization() {
    let us = ServerEndpoints::from_input("https://vault.bitwarden.com/").unwrap();
    assert_eq!(us.identity_url, "https://identity.bitwarden.com");
    assert_eq!(us.api_url, "https://api.bitwarden.com");

    let eu = ServerEndpoints::from_input("vault.bitwarden.eu").unwrap();
    assert_eq!(eu.identity_url, "https://identity.bitwarden.eu");
    assert_eq!(eu.api_url, "https://api.bitwarden.eu");

    let vw = ServerEndpoints::from_input("https://vw.example.com:8443/").unwrap();
    assert_eq!(vw.base_url, "https://vw.example.com:8443");
    assert_eq!(vw.identity_url, "https://vw.example.com:8443/identity");
    assert_eq!(vw.api_url, "https://vw.example.com:8443/api");
}

#[test]
fn test_pbkdf2_and_argon2id_key_derivation_and_user_key_roundtrip() {
    let email = "TestUser@Example.com ";
    let password = "correct-horse-battery-staple";

    // PBKDF2-SHA256 派生（测试用较低迭代数以加速测试）
    let mk_pbkdf2 = derive_master_key(
        email,
        password,
        KdfConfig::Pbkdf2Sha256 { iterations: 10_000 },
    )
    .unwrap();
    let hash1 = derive_master_password_hash(&mk_pbkdf2, password);
    let hash2 = derive_master_password_hash(
        &derive_master_key(
            "testuser@example.com",
            password,
            KdfConfig::Pbkdf2Sha256 { iterations: 10_000 },
        )
        .unwrap(),
        password,
    );
    assert_eq!(hash1, hash2, "邮箱大小写与首尾空格不应影响派生结果");
    assert!(!hash1.is_empty());

    // Argon2id 派生
    let mk_argon2 = derive_master_key(
        email,
        password,
        KdfConfig::Argon2id {
            iterations: 2,
            memory_mib: 16,
            parallelism: 2,
        },
    )
    .unwrap();
    assert_ne!(mk_pbkdf2.0, mk_argon2.0);

    // 模拟 Bitwarden Protected Symmetric Key 解密闭环
    let stretched = stretch_master_key(&mk_argon2).unwrap();
    let user_key = SymmetricKey {
        enc_key: [0x11; 32],
        mac_key: Some([0x22; 32]),
    };
    let protected = encrypt_bytes(&user_key.to_bytes(), &stretched).unwrap();
    let decrypted_user_key = decrypt_user_key(&protected, &mk_argon2).unwrap();
    assert_eq!(decrypted_user_key.enc_key, user_key.enc_key);
    assert_eq!(decrypted_user_key.mac_key, user_key.mac_key);
}

#[test]
fn test_encstring_roundtrip_and_mac_tamper_detection() {
    let key = SymmetricKey {
        enc_key: [0x42; 32],
        mac_key: Some([0x99; 32]),
    };
    let secret = "中文密码!@#123456_LiteWarden";
    let enc = encrypt_string(secret, &key).unwrap();
    assert!(enc.starts_with("2."));
    assert_eq!(decrypt_string(&enc, &key).unwrap(), secret);

    // 篡改密文末尾 1 个字符必须触发 MacMismatch
    let mut tampered = enc.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let err = decrypt_string(&tampered, &key).unwrap_err();
    assert!(matches!(err, CoreError::MacMismatch | CoreError::InvalidCipherString(_)));
}

#[test]
fn test_rfc6238_totp_and_steam_guard() {
    // RFC 6238 官方测试向量：ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    // T = 59s, 8 位 SHA1 期望值 = "94287082"
    let rfc_uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1";
    let res = generate_totp_at(rfc_uri, 59).unwrap();
    assert_eq!(res.code, "94287082");
    assert_eq!(res.remaining_secs, 1);

    // 常规 6 位裸 Base32 密钥
    let res6 = generate_totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
    assert_eq!(res6.code, "287082");
    assert_eq!(res6.next_code.len(), 6);
    assert_ne!(res6.code, res6.next_code);

    // Steam Guard 5 位字符
    let steam = generate_totp_at("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1_700_000_000).unwrap();
    assert_eq!(steam.code.len(), 5);
    assert_eq!(steam.next_code.len(), 5);
}

#[test]
fn test_desktop_rule_uri_roundtrip() {
    let rule = DesktopRule {
        platform: "win".into(),
        value: "steam.exe".into(),
        field: DesktopMatchField::Exe,
        is_regex: false,
        sequence: Some("{USERNAME}{TAB}{PASSWORD}{ENTER}".into()),
    };
    let uri = build_desktop_rule_uri(&rule);
    let parsed = parse_desktop_rule(&uri).unwrap();
    assert_eq!(parsed, rule);
}

#[test]
fn test_password_generator_respects_options() {
    let opts = PasswordOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: true,
        exclude_strict_symbols: false,
    };
    let pwd = generate_password(&opts);
    assert_eq!(pwd.len(), 24);
    assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pwd.chars().any(|c| c.is_ascii_digit()));
}

#[test]
fn test_full_sync_decrypt_with_passkeys_and_sqlite_cache() {
    let user_key = SymmetricKey {
        enc_key: [0x55; 32],
        mac_key: Some([0xAA; 32]),
    };
    // 模拟 Bitwarden 新版条目级独立密钥（cipher.key）
    let cipher_key = SymmetricKey {
        enc_key: [0x77; 32],
        mac_key: Some([0x88; 32]),
    };
    let enc_cipher_key = encrypt_bytes(&cipher_key.to_bytes(), &user_key).unwrap();

    let raw_sync = RawSyncResponse {
        profile: RawProfile {
            id: "user-1".into(),
            name: Some("测试用户".into()),
            email: "demo@example.com".into(),
            key: None,
            private_key: None,
            organizations: vec![],
            extra: HashMap::new(),
        },
        folders: vec![RawFolder {
            id: "folder-1".into(),
            name: Some(encrypt_string("常用开发", &user_key).unwrap()),
            extra: HashMap::new(),
        }],
        ciphers: vec![RawCipher {
            id: "cipher-1".into(),
            cipher_type: 1,
            organization_id: None,
            folder_id: Some("folder-1".into()),
            key: Some(enc_cipher_key),
            name: Some(encrypt_string("GitHub 主账号", &cipher_key).unwrap()),
            notes: Some(encrypt_string("已绑定通行密钥", &cipher_key).unwrap()),
            favorite: true,
            deleted_date: None,
            revision_date: Some("2026-12-01T10:00:00Z".into()),
            creation_date: None,
            login: Some(RawLogin {
                username: Some(encrypt_string("demo_dev", &cipher_key).unwrap()),
                password: Some(encrypt_string("S3cur3P@ss!", &cipher_key).unwrap()),
                totp: Some(encrypt_string("JBSWY3DPEHPK3PXP", &cipher_key).unwrap()),
                uris: Some(vec![
                    RawLoginUri {
                        uri: Some(encrypt_string("https://github.com/login", &cipher_key).unwrap()),
                        match_type: None,
                        extra: HashMap::new(),
                    },
                    RawLoginUri {
                        uri: Some(
                            encrypt_string("litewarden://win/GitHubDesktop.exe?field=exe", &cipher_key)
                                .unwrap(),
                        ),
                        match_type: None,
                        extra: HashMap::new(),
                    },
                ]),
                fido2_credentials: Some(vec![RawFido2Credential {
                    credential_id: Some(encrypt_string("cred-abc-123", &cipher_key).unwrap()),
                    key_type: Some(encrypt_string("public-key", &cipher_key).unwrap()),
                    key_algorithm: Some(encrypt_string("ECDSA", &cipher_key).unwrap()),
                    key_curve: Some(encrypt_string("P-256", &cipher_key).unwrap()),
                    key_value: Some(encrypt_string("mock-pkcs8-key", &cipher_key).unwrap()),
                    rp_id: Some(encrypt_string("github.com", &cipher_key).unwrap()),
                    rp_name: Some(encrypt_string("GitHub", &cipher_key).unwrap()),
                    user_handle: None,
                    user_name: Some(encrypt_string("demo_dev", &cipher_key).unwrap()),
                    user_display_name: Some(encrypt_string("Demo Dev", &cipher_key).unwrap()),
                    counter: Some(encrypt_string("0", &cipher_key).unwrap()),
                    discoverable: Some(encrypt_string("true", &cipher_key).unwrap()),
                    creation_date: Some("2026-11-15T08:00:00Z".into()),
                    extra: HashMap::new(),
                }]),
                extra: HashMap::new(),
            }),
            card: None,
            identity: None,
            fields: Some(vec![RawField {
                name: Some(encrypt_string("恢复邮箱", &cipher_key).unwrap()),
                value: Some(encrypt_string("backup@example.com", &cipher_key).unwrap()),
                field_type: 0,
                extra: HashMap::new(),
            }]),
            extra: HashMap::new(),
        }],
        extra: HashMap::new(),
    };

    // 验证 SQLite 仅存储原始密文 JSON，可完整重载并解密
    let store = VaultStore::open_in_memory().unwrap();
    let meta = StoredAccountMeta {
        server_url: "https://vw.example.com".into(),
        email: "demo@example.com".into(),
        device_id: "dev-uuid-1".into(),
        kdf: 0,
        kdf_iterations: 600_000,
        kdf_memory: None,
        kdf_parallelism: None,
        protected_key: "2.dummy|dummy|dummy".into(),
        refresh_token: None,
        api_client_id: None,
        encrypted_client_secret: None,
        accept_invalid_certs: false,
        synced_at: Some("2026-12-01T12:00:00Z".into()),
    };
    let raw_json = serde_json::to_string(&raw_sync).unwrap();
    assert!(!raw_json.contains("S3cur3P@ss!"), "落盘 JSON 绝不能含明文密码");
    assert!(!store.has_account().unwrap());
    store.save_account(&meta, Some(&raw_json)).unwrap();
    assert!(store.has_account().unwrap());

    let (loaded_meta, loaded_raw_json) = store.load_account().unwrap().unwrap();
    let parsed_sync: RawSyncResponse =
        serde_json::from_str(loaded_raw_json.as_deref().unwrap()).unwrap();
    let snapshot = decrypt_sync_response(
        &parsed_sync,
        &user_key,
        &loaded_meta.server_url,
        loaded_meta.synced_at,
    )
    .unwrap();

    assert_eq!(snapshot.folders.len(), 1);
    assert_eq!(snapshot.folders[0].name, "常用开发");
    assert_eq!(snapshot.ciphers.len(), 1);
    let item = &snapshot.ciphers[0];
    assert_eq!(item.name, "GitHub 主账号");
    assert_eq!(item.username.as_deref(), Some("demo_dev"));
    assert_eq!(item.password.as_deref(), Some("S3cur3P@ss!"));
    assert_eq!(item.desktop_rules.len(), 1);
    assert_eq!(item.desktop_rules[0].value, "GitHubDesktop.exe");
    assert_eq!(item.passkeys.len(), 1);
    assert_eq!(item.passkeys[0].rp_id, "github.com");
    assert_eq!(item.fields.len(), 1);
    assert_eq!(item.fields[0].name, "恢复邮箱");
}

#[test]
fn test_window_ranking_browser_isolation_and_autotype_sequence() {
    assert!(is_browser_executable("msedge.exe"));
    assert!(is_browser_executable("CHROME.EXE"));
    assert!(!is_browser_executable("steam.exe"));

    let make_cipher = |id: &str, name: &str, rule: Option<DesktopRule>| VaultCipher {
        id: id.into(),
        cipher_type: 1,
        folder_id: None,
        organization_id: None,
        organization_name: None,
        name: name.into(),
        favorite: false,
        deleted: false,
        creation_date: None,
        revision_date: None,
        password_revision_date: None,
        username: Some("alice".into()),
        password: Some("pw123".into()),
        has_totp: false,
        totp_secret: None,
        notes: None,
        uris: vec![],
        uri_entries: vec![],
        desktop_rules: rule.into_iter().collect(),
        passkeys: vec![],
        fields: vec![],
        card: None,
        identity: None,
    };

    let steam_rule = DesktopRule {
        platform: "win".into(),
        value: "steam.exe".into(),
        field: DesktopMatchField::Exe,
        is_regex: false,
        sequence: Some("{USERNAME}{TAB}{PASSWORD}{ENTER}".into()),
    };
    let chrome_rule = DesktopRule {
        platform: "win".into(),
        value: "chrome.exe".into(),
        field: DesktopMatchField::Exe,
        is_regex: false,
        sequence: None,
    };

    let ciphers = vec![
        make_cipher("c1", "普通账号", None),
        make_cipher("c2", "我的 Steam", Some(steam_rule)),
        make_cipher("c3", "被记住的账号", None),
        make_cipher("c4", "浏览器壳", Some(chrome_rule)),
    ];

    // 1. 非浏览器：Remembered (c3) > ExactExe (c2) > 其他
    let steam_win = TargetWindowInfo {
        hwnd: 1001,
        pid: 42,
        exe_name: "steam.exe".into(),
        exe_path: None,
        title: "Steam 登录".into(),
        is_elevated: false,
        is_browser: false,
        product_name: None,
        file_description: None,
        browser_url: None,
        app_icon_data_url: None,
    };
    let empty_usage = HashMap::new();
    let ranked = rank_ciphers_for_window(&ciphers, Some(&steam_win), &["c3".into()], &empty_usage);
    assert_eq!(ranked[0].cipher_id, "c3");
    assert_eq!(ranked[0].reason, Some(MatchReason::Remembered));
    assert_eq!(ranked[1].cipher_id, "c2");
    assert_eq!(ranked[1].reason, Some(MatchReason::ExactExe));
    assert_eq!(
        ranked[1].matched_sequence.as_deref(),
        Some("{USERNAME}{TAB}{PASSWORD}{ENTER}")
    );

    // 2. 浏览器隔离：chrome.exe 的进程规则不应生效
    let chrome_win = TargetWindowInfo {
        hwnd: 1002,
        pid: 43,
        exe_name: "chrome.exe".into(),
        exe_path: None,
        title: "新标签页 - Google Chrome".into(),
        is_elevated: false,
        is_browser: true,
        product_name: None,
        file_description: None,
        browser_url: None,
        app_icon_data_url: None,
    };
    let ranked_browser =
        rank_ciphers_for_window(&ciphers, Some(&chrome_win), &["c3".into()], &empty_usage);
    assert!(ranked_browser.iter().all(|r| r.reason != Some(MatchReason::ExactExe)));
    assert!(ranked_browser.iter().all(|r| r.reason != Some(MatchReason::Remembered)));

    // 2b. 浏览器标题后缀剥离 + 免扩展真实网址域名匹配
    let mut google_fav = make_cipher("g1", "google", None);
    google_fav.favorite = true;
    google_fav.uris = vec!["https://accounts.google.com".into()];
    let mut qq_mail = make_cipher("q1", "qq邮箱", None);
    qq_mail.uris = vec!["https://mail.qq.com".into()];
    let qq_chrome_win = TargetWindowInfo {
        hwnd: 1003,
        pid: 44,
        exe_name: "chrome.exe".into(),
        exe_path: None,
        title: "登录 - Google Chrome".into(), // 故意只写“登录”，验证真实网址域名匹配
        is_elevated: false,
        is_browser: true,
        product_name: None,
        file_description: None,
        browser_url: Some("https://wx.mail.qq.com/login/loginpage".into()),
        app_icon_data_url: None,
    };
    // 同一个内嵌浏览器切换站点，历史使用、宿主标题和桌面规则均不得覆盖实际网址。
    let mut host = TargetWindowInfo {
        exe_name: "arbitrary-host.exe".into(),
        title: "google".into(),
        ..qq_chrome_win.clone()
    };
    let mut bound = google_fav.clone();
    bound.desktop_rules.push(DesktopRule {
        platform: "win".into(), value: "google".into(), field: DesktopMatchField::Title,
        is_regex: false, sequence: Some("{PASSWORD}".into()),
    });
    let entries = [bound, qq_mail.clone()];
    for (url, expected) in [
        (Some("https://mail.qq.com/login"), Some("q1")),
        (Some("https://accounts.google.com/login"), Some("g1")),
        (None, None),
    ] {
        host.browser_url = url.map(String::from);
        let result = rank_ciphers_for_window(
            &entries, Some(&host), &["g1".into()], &HashMap::from([("g1".into(), 999)]),
        );
        assert!(result.iter().all(|row| row.matched_sequence.is_none()));
        let hits: Vec<_> = result.iter().filter(|row| row.reason.is_some())
            .map(|row| row.cipher_id.as_str()).collect();
        assert_eq!(hits, expected.into_iter().collect::<Vec<_>>());
    }

    let ranked_qq = rank_ciphers_for_window(
        &[google_fav.clone(), qq_mail.clone()],
        Some(&qq_chrome_win),
        &[],
        &empty_usage,
    );
    assert_eq!(ranked_qq[0].cipher_id, "q1");
    assert_eq!(ranked_qq[0].reason, Some(MatchReason::DomainMatch));
    assert_eq!(ranked_qq[1].cipher_id, "g1");
    assert_eq!(ranked_qq[1].reason, None);

    // 2b-2. 同根域名下多级独立子域名（如 portal.dev.example.test vs registry.dev.example.test）：
    // 命中精确子域名时，其余同根异子域系统不得再冒充 DomainMatch 推荐出来
    let mut portal = make_cipher("sub_exact", "演示门户", None);
    portal.uris = vec!["https://portal.dev.example.test/auth/login".into()];
    let mut registry = make_cipher("sub_other", "registry.dev.example.test", None);
    registry.uris = vec!["https://registry.dev.example.test".into()];
    let portal_win = TargetWindowInfo {
        hwnd: 10031,
        pid: 44,
        exe_name: "chrome.exe".into(),
        exe_path: None,
        title: "演示门户 - Google Chrome".into(),
        is_elevated: false,
        is_browser: true,
        product_name: None,
        file_description: None,
        browser_url: Some("https://portal.dev.example.test/auth/login".into()),
        app_icon_data_url: None,
    };
    let ranked_sub = rank_ciphers_for_window(
        &[registry.clone(), portal.clone()],
        Some(&portal_win),
        &[],
        &empty_usage,
    );
    assert_eq!(ranked_sub[0].cipher_id, "sub_exact");
    assert_eq!(ranked_sub[0].reason, Some(MatchReason::DomainMatch));
    assert_eq!(ranked_sub[1].cipher_id, "sub_other");
    assert_eq!(ranked_sub[1].reason, None);

    // 2c. 2 字母桌面程序 QQ.exe + PE ProductName 元数据 + wardtype:// 兼容 + 自动学习
    assert!(parse_desktop_rule("wardtype://win/QQ.exe?field=exe").is_some());

    let qq_desktop_win = TargetWindowInfo {
        hwnd: 1004,
        pid: 45,
        exe_name: "QQ.exe".into(),
        exe_path: None,
        title: "QQ".into(),
        is_elevated: false,
        is_browser: false,
        product_name: Some("Tencent QQ".into()),
        file_description: Some("QQ".into()),
        browser_url: None,
        app_icon_data_url: None,
    };
    let ranked_qq_app = rank_ciphers_for_window(
        &[google_fav.clone(), qq_mail.clone()],
        Some(&qq_desktop_win),
        &[],
        &empty_usage,
    );
    assert_eq!(ranked_qq_app[0].cipher_id, "q1");
    assert_eq!(ranked_qq_app[0].reason, Some(MatchReason::SmartGuess));

    // PE 元数据匹配：exe 叫奇怪的 launcher.exe，但 ProductName 是 "GitHub Desktop"
    let gh_cipher = make_cipher("gh1", "GitHub 主账号", None);
    let weird_exe_win = TargetWindowInfo {
        hwnd: 1005,
        pid: 46,
        exe_name: "launcher.exe".into(),
        exe_path: None,
        title: "登录".into(),
        is_elevated: false,
        is_browser: false,
        product_name: Some("GitHub Desktop".into()),
        file_description: None,
        browser_url: None,
        app_icon_data_url: None,
    };
    let ranked_pe = rank_ciphers_for_window(
        &[google_fav.clone(), gh_cipher],
        Some(&weird_exe_win),
        &[],
        &empty_usage,
    );
    assert_eq!(ranked_pe[0].cipher_id, "gh1");
    assert_eq!(ranked_pe[0].reason, Some(MatchReason::SmartGuess));

    // 自动学习：历史在 QQ.exe 填过 g1，下次自动置顶为 RecentUsed；忘掉后恢复原本推荐
    let store_learn = VaultStore::open_in_memory().unwrap();
    store_learn.record_fill_usage("QQ.exe", "QQ", false, "g1").unwrap();
    let learned = store_learn.get_usage_scores("QQ.exe", "QQ", false).unwrap();
    let ranked_learned = rank_ciphers_for_window(
        &[google_fav.clone(), qq_mail.clone()],
        Some(&qq_desktop_win),
        &[],
        &learned,
    );
    assert_eq!(ranked_learned[0].cipher_id, "g1");
    assert_eq!(ranked_learned[0].reason, Some(MatchReason::RecentUsed));

    store_learn.forget_fill_usage("QQ.exe", "QQ", false, "g1").unwrap();
    let after_forget = store_learn.get_usage_scores("QQ.exe", "QQ", false).unwrap();
    let ranked_after_forget = rank_ciphers_for_window(
        &[google_fav.clone(), qq_mail.clone()],
        Some(&qq_desktop_win),
        &[],
        &after_forget,
    );
    assert_eq!(ranked_after_forget[0].cipher_id, "q1");

    // 纯手机 App 条目（androidapp://）不应在浏览器里被推为 RecentUsed
    let mut mobile_only = make_cipher("m1", "com.Qunar", None);
    mobile_only.uris = vec!["androidapp://com.Qunar".into()];
    let mut web_usage = HashMap::new();
    web_usage.insert("m1".to_string(), 730);
    let ranked_mobile = rank_ciphers_for_window(
        &[mobile_only, qq_mail.clone()],
        Some(&qq_chrome_win),
        &[],
        &web_usage,
    );
    assert_eq!(ranked_mobile[0].cipher_id, "q1");
    assert_eq!(ranked_mobile[1].cipher_id, "m1");
    assert_eq!(ranked_mobile[1].reason, None);

    // 无关桌面窗口不应受其他软件的全局历史填充插队影响，仍按收藏优先排序
    let desktop_win = TargetWindowInfo {
        hwnd: 1006,
        pid: 47,
        exe_name: "explorer.exe".into(),
        exe_path: None,
        title: "Program Manager".into(),
        is_elevated: false,
        is_browser: false,
        product_name: Some("Microsoft Windows Operating System".into()),
        file_description: Some("Windows 资源管理器".into()),
        browser_url: None,
        app_icon_data_url: None,
    };
    store_learn.record_fill_usage("QQ.exe", "QQ", false, "q1").unwrap();
    let explorer_usage = store_learn
        .get_usage_scores("explorer.exe", "Program Manager", false)
        .unwrap();
    let ranked_desktop = rank_ciphers_for_window(
        &[qq_mail.clone(), google_fav.clone()],
        Some(&desktop_win),
        &[],
        &explorer_usage,
    );
    assert_eq!(ranked_desktop[0].cipher_id, "g1");
    assert_eq!(ranked_desktop[0].reason, None);

    // 3. Auto-Type 序列编译
    let mut fields = HashMap::new();
    fields.insert("工号".into(), "E0099".into());
    let steps = compile_autotype_sequence(
        "{USERNAME}{TAB}{PASSWORD}{DELAY 200}{FIELD:工号}{SHIFT+TAB}{TOTP}{ENTER}",
        Some("alice"),
        Some("pw!@#"),
        Some("654321"),
        &fields,
    );
    assert_eq!(
        steps,
        vec![
            AutoTypeStep::Text("alice".into()),
            AutoTypeStep::Tab,
            AutoTypeStep::Text("pw!@#".into()),
            AutoTypeStep::DelayMs(200),
            AutoTypeStep::Text("E0099".into()),
            AutoTypeStep::ShiftTab,
            AutoTypeStep::Text("654321".into()),
            AutoTypeStep::Enter,
        ]
    );

    // 3b. 注入键入前清空步骤（每个独立输入框仅在首段文本前清空一次）
    let cleared = inject_clear_before_fields(vec![
        AutoTypeStep::Text("alice".into()),
        AutoTypeStep::Tab,
        AutoTypeStep::Text("pw!@#".into()),
        AutoTypeStep::Enter,
    ]);
    assert_eq!(
        cleared,
        vec![
            AutoTypeStep::ClearField,
            AutoTypeStep::Text("alice".into()),
            AutoTypeStep::Tab,
            AutoTypeStep::ClearField,
            AutoTypeStep::Text("pw!@#".into()),
            AutoTypeStep::Enter,
        ]
    );

    // 4. SQLite 窗口记忆绑定持久化
    let store = VaultStore::open_in_memory().unwrap();
    store.bind_window_cipher("Steam.exe", "c2").unwrap();
    let bound = store.get_bound_ciphers("steam.exe").unwrap();
    assert_eq!(bound, vec!["c2".to_string()]);
}

#[test]
fn test_pin_seal_unseal_and_policy_validation() {
    let user_key = SymmetricKey {
        enc_key: [0x33; 32],
        mac_key: Some([0x66; 32]),
    };

    let policy = PinPolicy {
        max_attempts: 3,
        require_master_on_restart: false,
        min_length: 6,
    };

    // 短于策略最短长度必须被拒绝
    assert!(seal_user_key_with_pin(&user_key, "1234", policy.clone()).is_err());

    // 合规 PIN 封装与解封闭环
    let payload = seal_user_key_with_pin(&user_key, "246810", policy).unwrap();
    assert_eq!(payload.failed_attempts, 0);
    assert_eq!(payload.policy.max_attempts, 3);

    let unsealed = unseal_user_key_with_pin(&payload, "246810").unwrap();
    assert_eq!(unsealed.enc_key, user_key.enc_key);
    assert_eq!(unsealed.mac_key, user_key.mac_key);

    // 错误 PIN 必须触发 MacMismatch
    assert!(matches!(
        unseal_user_key_with_pin(&payload, "000000"),
        Err(CoreError::MacMismatch)
    ));
}

#[test]
fn test_lossless_cipher_crud_preserves_unknown_fields_passkeys_and_cipher_key() {
    let user_key = SymmetricKey {
        enc_key: [0x21; 32],
        mac_key: Some([0x42; 32]),
    };
    let cipher_key = SymmetricKey {
        enc_key: [0x63; 32],
        mac_key: Some([0x84; 32]),
    };
    let enc_cipher_key = encrypt_bytes(&cipher_key.to_bytes(), &user_key).unwrap();

    // 1. 构造一个含条目级密钥、Passkey、密码历史、reprompt 及 URI 自定义匹配策略的原始条目
    let mut existing_extra = HashMap::new();
    existing_extra.insert(
        "passwordHistory".into(),
        serde_json::json!([{"lastUsedDate": "2026-01-01T00:00:00Z", "password": "2.old|hist|mac"}]),
    );
    existing_extra.insert("reprompt".into(), serde_json::json!(1));
    existing_extra.insert("customFutureField".into(), serde_json::json!("keep-me"));

    let mut login_extra = HashMap::new();
    login_extra.insert(
        "passwordRevisionDate".into(),
        serde_json::json!("2026-06-01T00:00:00Z"),
    );

    let existing = RawCipher {
        id: "cipher-passkey-1".into(),
        cipher_type: 1,
        organization_id: None,
        folder_id: None,
        key: Some(enc_cipher_key.clone()),
        name: Some(encrypt_string("GitHub 原名", &cipher_key).unwrap()),
        notes: Some(encrypt_string("旧备注", &cipher_key).unwrap()),
        favorite: false,
        deleted_date: None,
        revision_date: Some("2026-06-01T00:00:00Z".into()),
        creation_date: Some("2026-01-01T00:00:00Z".into()),
        login: Some(RawLogin {
            username: Some(encrypt_string("old@example.com", &cipher_key).unwrap()),
            password: Some(encrypt_string("old-pass", &cipher_key).unwrap()),
            totp: None,
            uris: Some(vec![RawLoginUri {
                uri: Some(encrypt_string("https://github.com", &cipher_key).unwrap()),
                match_type: Some(1), // Host 精确匹配，必须保留
                extra: HashMap::new(),
            }]),
            fido2_credentials: Some(vec![RawFido2Credential {
                credential_id: Some(encrypt_string("cred-keep-001", &cipher_key).unwrap()),
                key_type: Some(encrypt_string("public-key", &cipher_key).unwrap()),
                key_algorithm: Some(encrypt_string("ECDSA", &cipher_key).unwrap()),
                key_curve: Some(encrypt_string("P-256", &cipher_key).unwrap()),
                key_value: Some(encrypt_string("PRIVATE_KEY_BLOB", &cipher_key).unwrap()),
                rp_id: Some(encrypt_string("github.com", &cipher_key).unwrap()),
                rp_name: Some(encrypt_string("GitHub", &cipher_key).unwrap()),
                user_handle: Some(encrypt_string("uh-1", &cipher_key).unwrap()),
                user_name: Some(encrypt_string("octocat", &cipher_key).unwrap()),
                user_display_name: Some(encrypt_string("Octocat", &cipher_key).unwrap()),
                counter: Some(encrypt_string("5", &cipher_key).unwrap()),
                discoverable: Some(encrypt_string("true", &cipher_key).unwrap()),
                creation_date: Some("2026-05-01T00:00:00Z".into()),
                extra: HashMap::new(),
            }]),
            extra: login_extra,
        }),
        card: None,
        identity: None,
        fields: None,
        extra: existing_extra,
    };

    // 2. 执行无损更新：修改名称/密码，并追加一条 litewarden:// 桌面同步规则
    let update_input = CipherWriteInput {
        cipher_type: 1,
        folder_id: Some("folder-dev".into()),
        name: "GitHub 新名".into(),
        favorite: true,
        username: Some("new@example.com".into()),
        password: Some("new-strong-pass".into()),
        totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
        notes: Some("已添加桌面规则".into()),
        uris: vec![
            "https://github.com".into(),
            "litewarden://win/GitHubDesktop.exe?field=exe".into(),
        ],
        uri_entries: None,
        fields: vec![VaultField {
            name: "工号".into(),
            value: "9527".into(),
            field_type: 0,
        }],
        card: None,
        identity: None,
    };

    let updated = encrypt_cipher_for_update(&existing, &update_input, &user_key).unwrap();
    // 原条目独立密钥、密码历史、reprompt、未来扩展字段与 login.extra 必须原封不动保留
    assert_eq!(updated.key.as_deref(), Some(enc_cipher_key.as_str()));
    assert_eq!(
        updated.extra.get("customFutureField"),
        Some(&serde_json::json!("keep-me"))
    );
    assert_eq!(updated.extra.get("reprompt"), Some(&serde_json::json!(1)));
    assert!(updated.extra.contains_key("passwordHistory"));

    // 验证 PUT 请求体剔除只读响应字段并正确携带 lastKnownRevisionDate、key、passwordHistory 与 fido2Credentials
    let mut with_response_noise = updated.clone();
    with_response_noise
        .extra
        .insert("data".into(), serde_json::json!("legacy-string-noise"));
    with_response_noise
        .extra
        .insert("permissions".into(), serde_json::json!({"delete": true}));
    with_response_noise
        .extra
        .insert("object".into(), serde_json::json!("cipher"));
    let req_body = build_cipher_update_request(&with_response_noise);
    assert!(req_body.get("data").is_none());
    assert!(req_body.get("permissions").is_none());
    assert!(req_body.get("object").is_none());
    assert!(req_body.get("id").is_none());
    assert_eq!(
        req_body.get("lastKnownRevisionDate"),
        Some(&serde_json::json!("2026-06-01T00:00:00Z"))
    );
    assert_eq!(
        req_body.get("key"),
        Some(&serde_json::json!(enc_cipher_key.as_str()))
    );
    assert!(req_body.get("passwordHistory").is_some());
    assert!(req_body["login"]["fido2Credentials"].is_array());
    let updated_login = updated.login.as_ref().unwrap();
    let history = &updated.extra["passwordHistory"];
    assert_eq!(history[0]["password"], existing.login.as_ref().unwrap().password.as_ref().unwrap().as_str());
    assert_eq!(history[0]["lastUsedDate"], updated_login.extra["passwordRevisionDate"]);
    assert_eq!(history[1]["password"], "2.old|hist|mac");
    let again = encrypt_cipher_for_update(&updated, &update_input, &user_key).unwrap();
    assert_eq!(&again.extra["passwordHistory"], history);
    // 原有 github.com URI 的 match_type=1 必须保留，桌面规则统一设为 Never(5)
    let updated_uris = updated_login.uris.as_ref().unwrap();
    assert_eq!(updated_uris.len(), 2);
    assert_eq!(updated_uris[0].match_type, Some(1));
    assert_eq!(updated_uris[1].match_type, Some(5));

    // 可读标题规则（含空格、竖线与中文，不编码成 %20）必须能正常解析
    let readable_rule = parse_desktop_rule(
        "litewarden://win/Cloudflare Dashboard | Manage Your Account - Google Chrome?field=title",
    )
    .unwrap();
    assert_eq!(
        readable_rule.value,
        "Cloudflare Dashboard | Manage Your Account - Google Chrome"
    );
    assert_eq!(readable_rule.field, DesktopMatchField::Title);

    // 3. 重新解密整个 RawSyncResponse，验证新字段、Passkey 与桌面规则全部完整可读
    let enc_folder = encrypt_folder_name("研发账号", &user_key).unwrap();
    let sync = RawSyncResponse {
        profile: RawProfile {
            id: "u1".into(),
            name: None,
            email: "tester@example.com".into(),
            key: None,
            private_key: None,
            organizations: vec![],
            extra: HashMap::new(),
        },
        folders: vec![RawFolder {
            id: "folder-dev".into(),
            name: Some(enc_folder),
            extra: HashMap::new(),
        }],
        ciphers: vec![updated],
        extra: HashMap::new(),
    };
    let snap = decrypt_sync_response(&sync, &user_key, "https://vault.example.com", None).unwrap();
    assert_eq!(snap.folders[0].name, "研发账号");
    let dec = &snap.ciphers[0];
    assert_eq!(dec.name, "GitHub 新名");
    assert!(dec.favorite);
    assert_eq!(dec.username.as_deref(), Some("new@example.com"));
    assert_eq!(dec.password.as_deref(), Some("new-strong-pass"));
    assert_eq!(dec.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(dec.desktop_rules.len(), 1);
    assert_eq!(dec.desktop_rules[0].value, "GitHubDesktop.exe");
    assert_eq!(dec.passkeys.len(), 1);
    assert_eq!(dec.passkeys[0].credential_id, "cred-keep-001");
    assert_eq!(dec.passkeys[0].rp_id, "github.com");
    assert_eq!(dec.fields.len(), 1);
    assert_eq!(dec.fields[0].value, "9527");

    // 4. 组织共享条目必须拒绝修改（只读保护）
    let mut org_cipher = existing.clone();
    org_cipher.organization_id = Some("org-1".into());
    assert!(encrypt_cipher_for_update(&org_cipher, &update_input, &user_key).is_err());

    // 5. 新建登录项与安全笔记加密结构验证
    let created_login_json = encrypt_cipher_for_create(&update_input, &user_key).unwrap();
    assert_eq!(created_login_json["type"], 1);
    assert!(created_login_json.get("id").is_none());
    assert!(created_login_json["login"]["username"].is_string());

    let note_input = CipherWriteInput {
        cipher_type: 2,
        folder_id: None,
        name: "服务器恢复码".into(),
        favorite: false,
        username: None,
        password: None,
        totp_secret: None,
        notes: Some("BACKUP-CODE-12345".into()),
        uris: vec![],
        uri_entries: None,
        fields: vec![],
        card: None,
        identity: None,
    };
    let created_note_json = encrypt_cipher_for_create(&note_input, &user_key).unwrap();
    assert_eq!(created_note_json["type"], 2);
    assert_eq!(created_note_json["secureNote"]["type"], 0);
    assert_eq!(
        decrypt_string(created_note_json["notes"].as_str().unwrap(), &user_key).unwrap(),
        "BACKUP-CODE-12345"
    );
}

#[test]
fn test_card_and_identity_cipher_roundtrip_and_lossless_update() {
    let user_key = SymmetricKey {
        enc_key: [0x61; 32],
        mac_key: Some([0x62; 32]),
    };

    // 1. 新建卡片（type = 3）并验证加密结构与解密还原
    let card_input = CipherWriteInput {
        cipher_type: 3,
        folder_id: None,
        name: "招商银行信用卡".into(),
        favorite: true,
        username: None,
        password: None,
        totp_secret: None,
        notes: Some("账单日每月 15 号".into()),
        uris: vec![],
        uri_entries: None,
        fields: vec![],
        card: Some(VaultCard {
            cardholder_name: Some("张三".into()),
            brand: Some("UnionPay".into()),
            number: Some("6225880123454242".into()),
            exp_month: Some("8".into()),
            exp_year: Some("2029".into()),
            code: Some("369".into()),
        }),
        identity: None,
    };
    let created_card_json = encrypt_cipher_for_create(&card_input, &user_key).unwrap();
    assert_eq!(created_card_json["type"], 3);
    assert!(created_card_json["card"]["number"].is_string());

    let mut raw_card_cipher: RawCipher = serde_json::from_value(serde_json::json!({
        "id": "card-1",
        "type": 3,
        "name": created_card_json["name"],
        "notes": created_card_json["notes"],
        "favorite": true,
        "revisionDate": "2026-12-02T10:00:00Z",
        "card": created_card_json["card"],
    }))
    .unwrap();
    raw_card_cipher
        .card
        .as_mut()
        .unwrap()
        .extra
        .insert("futureCardProp".into(), serde_json::json!("keep-card"));

    // 2. 新建身份（type = 4）并验证加密结构与解密还原
    let id_input = CipherWriteInput {
        cipher_type: 4,
        folder_id: None,
        name: "个人身份资料".into(),
        favorite: false,
        username: None,
        password: None,
        totp_secret: None,
        notes: None,
        uris: vec![],
        uri_entries: None,
        fields: vec![],
        card: None,
        identity: Some(VaultIdentity {
            title: Some("先生".into()),
            first_name: Some("三".into()),
            middle_name: None,
            last_name: Some("张".into()),
            address1: Some("科技南十二路 18 号".into()),
            address2: Some("A 栋 1201".into()),
            address3: None,
            city: Some("深圳市".into()),
            state: Some("广东省".into()),
            postal_code: Some("518057".into()),
            country: Some("中国".into()),
            company: Some("LiteWarden Lab".into()),
            email: Some("zhangsan@example.com".into()),
            phone: Some("13800138000".into()),
            ssn: Some("440301199001011234".into()),
            username: Some("zhangsan".into()),
            passport_number: Some("E12345678".into()),
            license_number: Some("DL987654".into()),
        }),
    };
    let created_id_json = encrypt_cipher_for_create(&id_input, &user_key).unwrap();
    assert_eq!(created_id_json["type"], 4);
    assert!(created_id_json["identity"]["email"].is_string());

    let mut raw_id_cipher: RawCipher = serde_json::from_value(serde_json::json!({
        "id": "identity-1",
        "type": 4,
        "name": created_id_json["name"],
        "favorite": false,
        "revisionDate": "2026-12-02T10:00:00Z",
        "identity": created_id_json["identity"],
    }))
    .unwrap();
    raw_id_cipher
        .identity
        .as_mut()
        .unwrap()
        .extra
        .insert("futureIdentityProp".into(), serde_json::json!("keep-id"));

    let sync = RawSyncResponse {
        profile: RawProfile {
            id: "u1".into(),
            name: None,
            email: "tester@example.com".into(),
            key: None,
            private_key: None,
            organizations: vec![],
            extra: HashMap::new(),
        },
        folders: vec![],
        ciphers: vec![raw_card_cipher.clone(), raw_id_cipher.clone()],
        extra: HashMap::new(),
    };
    let snap = decrypt_sync_response(&sync, &user_key, "https://vault.example.com", None).unwrap();
    let dec_card = snap.ciphers.iter().find(|c| c.id == "card-1").unwrap();
    assert_eq!(dec_card.cipher_type, 3);
    assert_eq!(dec_card.card, card_input.card);
    let dec_id = snap.ciphers.iter().find(|c| c.id == "identity-1").unwrap();
    assert_eq!(dec_id.cipher_type, 4);
    assert_eq!(dec_id.identity, id_input.identity);

    // 3. 无损更新卡片与身份，验证 extra 透传与 PUT 请求体格式
    let mut updated_card_input = card_input.clone();
    updated_card_input.card.as_mut().unwrap().exp_year = Some("2031".into());
    let updated_card =
        encrypt_cipher_for_update(&raw_card_cipher, &updated_card_input, &user_key).unwrap();
    let card_put = build_cipher_update_request(&updated_card);
    assert_eq!(card_put["type"], 3);
    assert_eq!(card_put["card"]["futureCardProp"], "keep-card");
    assert_eq!(
        decrypt_string(card_put["card"]["expYear"].as_str().unwrap(), &user_key).unwrap(),
        "2031"
    );

    let mut updated_id_input = id_input.clone();
    updated_id_input.identity.as_mut().unwrap().city = Some("上海市".into());
    let updated_id =
        encrypt_cipher_for_update(&raw_id_cipher, &updated_id_input, &user_key).unwrap();
    let id_put = build_cipher_update_request(&updated_id);
    assert_eq!(id_put["type"], 4);
    assert_eq!(id_put["identity"]["futureIdentityProp"], "keep-id");
    assert_eq!(
        decrypt_string(id_put["identity"]["city"].as_str().unwrap(), &user_key).unwrap(),
        "上海市"
    );
}

#[test]
fn test_uri_match_types_multi_port_starts_with_exact_regex_and_never() {
    let user_key = SymmetricKey {
        enc_key: [0x73; 32],
        mac_key: Some([0x74; 32]),
    };

    // 1. 验证 uri_entries 加密创建、解密回环与桌面规则强制 Never(5)
    let create_input = CipherWriteInput {
        cipher_type: 1,
        folder_id: None,
        name: "群晖 NAS".into(),
        favorite: false,
        username: Some("admin".into()),
        password: Some("nas-pass".into()),
        totp_secret: None,
        notes: None,
        uris: vec![
            "http://192.168.1.10:5000".into(),
            "litewarden://win/synology.exe?field=exe".into(),
        ],
        uri_entries: Some(vec![
            VaultUri {
                uri: "http://192.168.1.10:5000".into(),
                match_type: Some(1), // 域（含端口）
            },
            VaultUri {
                uri: "litewarden://win/synology.exe?field=exe".into(),
                match_type: None, // 后端必须强制设为 5（从不）
            },
        ]),
        fields: vec![],
        card: None,
        identity: None,
    };
    let created_json = encrypt_cipher_for_create(&create_input, &user_key).unwrap();
    let created_uris = created_json["login"]["uris"].as_array().unwrap();
    assert_eq!(created_uris[0]["match"], 1);
    assert_eq!(created_uris[1]["match"], 5);

    let make_web_cipher = |id: &str, name: &str, uri: &str, match_type: Option<u8>| VaultCipher {
        id: id.into(),
        cipher_type: 1,
        folder_id: None,
        organization_id: None,
        organization_name: None,
        name: name.into(),
        favorite: false,
        deleted: false,
        creation_date: None,
        revision_date: None,
        password_revision_date: None,
        username: Some("admin".into()),
        password: Some("secret".into()),
        has_totp: false,
        totp_secret: None,
        notes: None,
        uris: vec![uri.into()],
        uri_entries: vec![VaultUri {
            uri: uri.into(),
            match_type,
        }],
        desktop_rules: vec![],
        passkeys: vec![],
        fields: vec![],
        card: None,
        identity: None,
    };

    // 自动弹窗的站点边界比快捷搜索严格，弱匹配必须留在手动路径。
    let page = url::Url::parse("https://corp.example.com/admin/login").unwrap();
    for (uri, rule, expected) in [
        ("https://corp.example.com:443", None, true),
        ("https://corp.example.com/admin", Some(2), true),
        ("https://corp.example.com/admin/Login", Some(3), false),
        ("https://corp.example.com/admin/login", Some(3), true),
        ("https://corp.example.com/other", Some(2), false),
        ("https://corp.example.com", Some(5), false),
        ("https://corp.example.com", Some(4), false),
        ("https://corp.example.com:8443", Some(0), true),
        ("https://corp.example.com:8443/other", None, true),
        ("https://corp.example.com:8443", Some(1), false),
        ("https://corp.example.com:8443", Some(2), false),
        ("https://corp.example.com:8443/admin/login", Some(3), false),
        ("https://corp.example.com:8443", Some(5), false),
        ("https://other.example.com:8443", None, false),
        ("http://corp.example.com:8443", None, false),
        ("https://example.com", None, false),
        ("https://corp.example.com.evil.example", None, false),
        ("https://other@corp.example.com", None, false),
        ("http://corp.example.com", None, false),
    ] {
        let item = make_web_cipher("popup", "corp.example.com", uri, rule);
        assert_eq!(litewarden_core::matcher::matches_browser_popup(&item, &page), expected, "{uri}");
    }

    use litewarden_core::matcher::{browser_popup_match, PopupPortMatch};
    let alt = url::Url::parse("https://corp.example.com:8443/login").unwrap();
    let mut multi = make_web_cipher("multi", "multi", alt.as_str(), None);
    assert_eq!(browser_popup_match(&multi, &page), Some(PopupPortMatch::Different));
    let same = make_web_cipher("default", "default", page.as_str(), None);
    assert_eq!(browser_popup_match(&same, &alt), Some(PopupPortMatch::Different));
    multi.uri_entries.extend(same.uri_entries);
    assert_eq!(browser_popup_match(&multi, &page), Some(PopupPortMatch::Same));

    use litewarden_core::matcher::{popup_title_score, strip_browser_title_suffix};
    let title = strip_browser_title_suffix("Login - BV - Google Chrome").to_ascii_lowercase();
    let mut smart = make_web_cipher("smart", "BV", "https://panel.example.org/login", None);
    assert_eq!(popup_title_score(&smart, &title), Some(380));
    assert_eq!(popup_title_score(&smart, "bv"), Some(480));
    assert_eq!(popup_title_score(&smart, "example login"), Some(320));
    assert_eq!(popup_title_score(&smart, "abvcd"), None);
    for rule in 1..=5 {
        let strict = make_web_cipher("strict", "BV", "https://portal.example.net", Some(rule));
        assert_eq!(popup_title_score(&strict, "bv"), None);
        smart.uri_entries.extend(strict.uri_entries);
        assert_eq!(popup_title_score(&smart, "bv"), None);
        smart.uri_entries.pop();
    }
    smart.deleted = true;
    assert_eq!(popup_title_score(&smart, "bv"), None);

    let nas_5000 = make_web_cipher("nas", "内网群晖", "http://192.168.1.10:5000", Some(1));
    let router_8080 = make_web_cipher("router", "内网后台", "http://192.168.1.10:8080", Some(1));
    let dev_3000 = make_web_cipher("dev3000", "本地前端", "http://localhost:3000", Some(1));
    let dev_8000 = make_web_cipher("dev8000", "本地接口", "http://localhost:8000", Some(1));
    let oa_prefix = make_web_cipher("oa", "公司 OA", "https://corp.example.com/oa", Some(2));
    let exact_login = make_web_cipher(
        "exact",
        "精准后台",
        "https://corp.example.com/admin/login",
        Some(3),
    );
    let regex_panel = make_web_cipher(
        "regex",
        "监控面板",
        r"^https?://10\.0\.\d+\.\d+:9090/",
        Some(4),
    );
    let never_item = make_web_cipher("never", "禁用匹配", "http://192.168.1.10:5000", Some(5));

    let all = vec![
        nas_5000,
        router_8080,
        dev_3000,
        dev_8000,
        oa_prefix,
        exact_login,
        regex_panel,
        never_item,
    ];

    let make_browser_win = |exe: &str, title: &str, url: &str| TargetWindowInfo {
        hwnd: 2001,
        pid: 100,
        exe_name: exe.into(),
        exe_path: None,
        title: title.into(),
        is_elevated: false,
        is_browser: true,
        product_name: None,
        file_description: None,
        browser_url: Some(url.into()),
        app_icon_data_url: None,
    };

    // 2. 同 IP 多端口隔离：访问 192.168.1.10:5000 只命中 nas，不串号 router(8080) 与 never(5)
    let win_nas = make_browser_win(
        "chrome.exe",
        "内网后台 - Google Chrome", // 即使标题包含 router 条目名，也不得突破严格 Host 隔离
        "192.168.1.10:5000/webman/index.cgi",
    );
    let ranked_nas = rank_ciphers_for_window(&all, Some(&win_nas), &[], &HashMap::new());
    let matched_ids: Vec<&str> = ranked_nas
        .iter()
        .filter(|r| r.reason.is_some())
        .map(|r| r.cipher_id.as_str())
        .collect();
    assert_eq!(matched_ids, vec!["nas"]);

    // 3. localhost 多端口隔离：访问 localhost:8000 只命中 dev8000
    let win_dev = make_browser_win(
        "msedge.exe",
        "Local API - Microsoft Edge",
        "http://localhost:8000/docs",
    );
    let ranked_dev = rank_ciphers_for_window(&all, Some(&win_dev), &[], &HashMap::new());
    let matched_dev: Vec<&str> = ranked_dev
        .iter()
        .filter(|r| r.reason.is_some())
        .map(|r| r.cipher_id.as_str())
        .collect();
    assert_eq!(matched_dev, vec!["dev8000"]);

    // 4. StartsWith（2）匹配开头
    let win_oa = make_browser_win(
        "chrome.exe",
        "Portal - Google Chrome",
        "https://corp.example.com/oa/dashboard",
    );
    let ranked_oa = rank_ciphers_for_window(&all, Some(&win_oa), &[], &HashMap::new());
    let matched_oa: Vec<&str> = ranked_oa
        .iter()
        .filter(|r| r.reason.is_some())
        .map(|r| r.cipher_id.as_str())
        .collect();
    assert_eq!(matched_oa, vec!["oa"]);

    // 5. Exact（3）完全匹配：仅完整路径一致命中，换路径不命中
    let win_exact_ok = make_browser_win(
        "chrome.exe",
        "Admin - Google Chrome",
        "https://corp.example.com/admin/login",
    );
    let ranked_exact = rank_ciphers_for_window(&all, Some(&win_exact_ok), &[], &HashMap::new());
    let matched_exact: Vec<&str> = ranked_exact
        .iter()
        .filter(|r| r.reason.is_some())
        .map(|r| r.cipher_id.as_str())
        .collect();
    assert_eq!(matched_exact, vec!["exact"]);

    let win_exact_miss = make_browser_win(
        "chrome.exe",
        "Admin - Google Chrome",
        "https://corp.example.com/admin/settings",
    );
    let ranked_exact_miss =
        rank_ciphers_for_window(&all, Some(&win_exact_miss), &[], &HashMap::new());
    assert!(ranked_exact_miss.iter().all(|r| r.reason.is_none()));

    // 6. RegularExpression（4）正则匹配
    let win_regex = make_browser_win(
        "chrome.exe",
        "Prometheus - Google Chrome",
        "http://10.0.12.34:9090/graph",
    );
    let ranked_regex = rank_ciphers_for_window(&all, Some(&win_regex), &[], &HashMap::new());
    let matched_regex: Vec<&str> = ranked_regex
        .iter()
        .filter(|r| r.reason.is_some())
        .map(|r| r.cipher_id.as_str())
        .collect();
    assert_eq!(matched_regex, vec!["regex"]);
}

#[test]
fn test_fido2_passkey_create_bitwarden_roundtrip_and_webauthn_sign_verify() {
    let cipher_key = SymmetricKey {
        enc_key: [0x91; 32],
        mac_key: Some([0x92; 32]),
    };

    // 1. 创建符合 Bitwarden 与 W3C WebAuthn 的 ECDSA P-256 通行密钥
    let create_req = CreatePasskeyRequest {
        rp_id: "github.com".into(),
        rp_name: Some("GitHub".into()),
        user_handle_b64url: "dXNlci0xMjM0NTY".into(),
        user_name: "octocat".into(),
        user_display_name: Some("Octocat".into()),
        challenge_b64url: "Y2hhbGxlbmdlLTAwMQ".into(),
        origin: "https://github.com".into(),
        client_data_hash: None,
        discoverable: true,
        user_verified: true,
    };
    let (record, create_resp) = create_passkey(&create_req).unwrap();
    assert_eq!(record.key_algorithm, "ECDSA");
    assert_eq!(record.key_curve, "P-256");
    assert!(!create_resp.attestation_object.is_empty());
    assert!(create_resp.authenticator_data.len() > 55);
    // 验证 authenticatorData 中的 AAGUID 与标志位（UP|UV|BE|BS|AT = 0x5D）
    assert_eq!(create_resp.authenticator_data[32], 0x5d);
    assert_eq!(&create_resp.authenticator_data[37..53], &LITEWARDEN_AAGUID);

    // 2. Bitwarden fido2Credentials 字段级加密 -> 解密闭环
    let raw_cred = encrypt_passkey_record(&record, &cipher_key).unwrap();
    let decrypted = decrypt_passkey_record(&raw_cred, &cipher_key).unwrap();
    assert_eq!(decrypted.credential_id, record.credential_id);
    assert_eq!(decrypted.rp_id, "github.com");
    assert_eq!(decrypted.user_name.as_deref(), Some("octocat"));
    assert_eq!(decrypted.key_value, record.key_value);

    // 3. 使用解密后的私钥执行 WebAuthn GetAssertion 签名
    let sign_req = SignAssertionRequest {
        rp_id: "github.com".into(),
        challenge_b64url: "bG9naW4tY2hhbGxlbmdlLTk5OQ".into(),
        origin: "https://github.com".into(),
        client_data_hash: None,
        user_verified: true,
    };
    let assertion = sign_assertion(&decrypted, &sign_req).unwrap();
    assert_eq!(assertion.authenticator_data.len(), 37);
    assert_eq!(assertion.authenticator_data[32], 0x1d); // UP|UV|BE|BS
    assert!(assertion.signature_der.len() >= 68);

    // 4. 独立从 SPKI 公钥验证 ASN.1 DER 签名（完全模拟服务端 WebAuthn 验签）
    use p256::ecdsa::{DerSignature, VerifyingKey, signature::Verifier};
    use p256::pkcs8::DecodePublicKey;
    use sha2::{Digest, Sha256};

    let pub_key = VerifyingKey::from_public_key_der(&create_resp.public_key_spki_der).unwrap();
    let client_hash = Sha256::digest(assertion.client_data_json.as_bytes());
    let mut msg = Vec::new();
    msg.extend_from_slice(&assertion.authenticator_data);
    msg.extend_from_slice(&client_hash);
    let sig = DerSignature::try_from(assertion.signature_der.as_slice()).unwrap();
    pub_key.verify(&msg, &sig).unwrap();

    // 5. 跨站点域名保护：evil.com 不得使用 github.com 的通行密钥签名
    let bad_req = SignAssertionRequest {
        rp_id: "evil.com".into(),
        ..sign_req
    };
    assert!(sign_assertion(&decrypted, &bad_req).is_err());

    // 6. 本地离线自检闭环
    let self_test = self_test_passkey_record(&decrypted).unwrap();
    assert!(self_test.verified);
    assert_eq!(self_test.rp_id, "github.com");
}

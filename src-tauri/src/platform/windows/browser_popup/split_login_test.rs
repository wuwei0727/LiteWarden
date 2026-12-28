use super::*;

// 仅测试独立 Chrome 与隔离数据库。外部测试驱动点击下一步，不自动提交网页。
#[test]
#[ignore = "公开分步登录练习站或回环 Keycloak，要求 LW_TEST_HWND、LW_FLOW_SITE 和隔离 Chrome"]
fn browser_split_login() {
    use litewarden_core::{crypto::SymmetricKey, store::StoredAccountMeta};
    use serde_json::json;
    use windows::Win32::System::Com::*;
    let hwnd = HWND(
        std::env::var("LW_TEST_HWND")
            .unwrap()
            .parse::<isize>()
            .unwrap() as _,
    );
    let root = std::env::temp_dir().join(format!("lw-flow-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    struct TestDir(std::path::PathBuf);
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _dir = TestDir(root.clone());
    let local = std::env::var("LW_FLOW_SITE").as_deref() == Ok("local");
    let (origin, user, password) = if local {
        (
            "https://localhost:18443",
            "lw-test",
            "lw-demo-pass-1840".to_owned(),
        )
    } else {
        (
            "https://authenticationtest.com",
            "multi@authenticationtest.com",
            std::env::var("LW_DEMO_PASSWORD").unwrap(),
        )
    };
    let meta: StoredAccountMeta = serde_json::from_value(json!({
        "serverUrl":"https://example.test", "email":"test@example.test", "deviceId":"test",
        "kdf":0,"kdfIterations":1,"protectedKey":"test","acceptInvalidCerts":false
    }))
    .unwrap();
    let snapshot = serde_json::from_value(json!({
        "profile":{"id":"test","email":"test@example.test","serverUrl":"https://example.test","organizationCount":0},
        "folders":[], "ciphers":[{"id":"flow","name":"flow","username":user,"password":password,
            "cipherType":1,"deleted":false,"favorite":false,"hasTotp":local,"totpSecret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "uris":[origin],"desktopRules":[],"passkeys":[],"fields":[]}]
    })).unwrap();
    let state = AppState::new(root.join("test.db"));
    *state.session.try_lock().unwrap() = Some(UnlockedSession {
        session_id: Uuid::new_v4(),
        signup_prefs: Default::default(),
        signup_flow: None,
        registrations: vec![],
        draft_status: Default::default(),
        meta,
        user_key: SymmetricKey::from_bytes(&[1; 64]).unwrap(),
        access_token: None,
        snapshot,
    });
    let mut ctx = tauri::generate_context!();
    ctx.config_mut().app.windows.clear();
    let app = tauri::Builder::default()
        .any_thread()
        .manage(state)
        .build(ctx)
        .unwrap();
    let state = app.state::<AppState>();
    let uia = unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
        crate::platform::windows::browser_url::automation().unwrap()
    };
    let pid = unsafe {
        uia.ElementFromHandle(hwnd)
            .unwrap()
            .CurrentProcessId()
            .unwrap() as u32
    };
    let detect = |id, kind| {
        let start = Instant::now();
        let mut error = "未就绪";
        while start.elapsed() < Duration::from_secs(22) {
            std::thread::sleep(Duration::from_millis(120));
            if unsafe { GetForegroundWindow() } != hwnd {
                continue;
            }
            let Ok(focus) = (unsafe { uia.GetFocusedElement() }) else {
                continue;
            };
            if target::classify_focus(&focus).resolved != Ok(kind) {
                continue;
            }
            match Popup::new(
                app.handle(),
                &uia,
                id,
                hwnd,
                pid,
                &mut Attempt::default(),
                &[],
                None,
                None,
                &[],
                None,
                |_| {},
            ) {
                Ok(p) => {
                    assert_eq!(p.target.kind, kind);
                    assert_eq!(p.target.page.origin().ascii_serialization(), origin);
                    assert_eq!(p.target.page, p.target.input_page);
                    assert!(if local {
                        p.target.page.path().starts_with("/realms/flow/")
                    } else {
                        p.target.page.path() == "/multiStepAuth/"
                    });
                    return p;
                }
                Err(e) => {
                    if e != error {
                        eprintln!("检测 {kind:?}: {e}");
                    }
                    error = e;
                }
            }
        }
        panic!("等待 {kind:?} 超时：{error}");
    };
    let first = detect(1, Field::Username);
    assert_eq!(first.data.mode, "username");
    first
        .choose(app.handle(), &uia, 0, None, Instant::now(), &mut None)
        .unwrap();
    let mut follow = Follow::after_fill(&first, 0, None, &state).unwrap();
    eprintln!("账号已填，等待密码");
    let second = detect(2, Field::Password);
    if std::env::var("LW_STOP_AT").as_deref() == Ok("password") {
        follow.username = "wrong-account".to_string();
        assert_eq!(
            follow.fill_password(&second, &state, &uia),
            Err("页面显示的账号与所选账号不一致")
        );
        return;
    }
    assert!(
        second
            .target
            .verify_password_step(&uia, "lw-other@example.test")
            .is_err()
    );
    assert_eq!(follow.fill_password(&second, &state, &uia).unwrap(), local);
    eprintln!("密码已续填");
    if !local {
        return;
    }
    let mut third = detect(3, Field::Totp);
    assert!(
        third
            .target
            .codes
            .as_ref()
            .is_some_and(|c| c.readonly_account.as_deref() == Some(user))
    );
    if std::env::var("LW_STOP_AT").as_deref() == Ok("otp") {
        follow.username = "wrong-account".to_string();
        third.prepare_codes(&state, &mut Some(follow)).unwrap();
        assert!(third.otp.pending.is_none());
        return;
    }
    third.prepare_codes(&state, &mut Some(follow)).unwrap();
    assert_eq!(third.otp.pending, Some((0, true)));
    let started = Instant::now();
    while !third.code_ready() {
        assert!(started.elapsed() < Duration::from_secs(8));
        std::thread::sleep(Duration::from_millis(150));
        third
            .refresh_codes(state.session.try_lock().unwrap().as_ref().unwrap())
            .unwrap();
    }
    eprintln!("换码等待={}ms", started.elapsed().as_millis());
    let (code, remaining) = third.data.codes[0].as_ref().unwrap();
    third
        .target
        .write_code(&uia, code, true, 0, deadline(*remaining))
        .unwrap();
    eprintln!("动态码已续填");
}

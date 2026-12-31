use super::*;

// 仅测试独立 Chrome 与隔离数据库。外部测试驱动点击下一步，不自动提交网页。
// typed：在 127.0.0.1 输入虚构账号，跳转到同端口 localhost/challenge。
// LW_STOP_AT=edited 时外部驱动在跳转前改掉已匹配的账号，必须取消续填。
#[test]
#[ignore = "公开分步登录练习站或回环 Keycloak，要求 LW_TEST_HWND、LW_FLOW_SITE 和隔离 Chrome"]
fn browser_split_login() {
    use windows::Win32::System::Com::*;
    let hwnd = HWND(
        std::env::var("LW_TEST_HWND")
            .unwrap()
            .parse::<isize>()
            .unwrap() as _,
    );
    let local = std::env::var("LW_FLOW_SITE").as_deref() == Ok("local");
    let typed = std::env::var("LW_FLOW_SITE").as_deref() == Ok("typed");
    let inbox = std::env::var("LW_FLOW_SITE").as_deref() == Ok("inbox");
    let port = std::env::var("LW_TEST_PORT").ok().and_then(|p| p.parse::<u16>().ok()).unwrap_or(18443);
    let route = std::env::var("LW_FLOW_SITE").as_deref() == Ok("route");
    let start_origin = if route { format!("https://lw-source.test:{port}") }
        else { format!("https://127.0.0.1:{port}") };
    let end_origin = if route { format!("https://lw-dest.test:{port}") }
        else { format!("https://localhost:{port}") };
    let (origin, user, password) = if inbox {
        (end_origin.as_str(), "demo@example.test", "fixture".to_owned())
    } else if typed || route {
        (start_origin.as_str(), "demo@example.test", "fixture".to_owned())
    } else if local {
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
    let (app, _dir) = isolated_app(origin, user, password.clone(), local || typed || inbox || route);
    let state = app.state::<AppState>();
    if typed {
        state.session.try_lock().unwrap().as_mut().unwrap().snapshot.ciphers[0].uris.push(end_origin.clone());
    }
    if inbox {
        let mut guard = state.session.try_lock().unwrap();
        let items = &mut guard.as_mut().unwrap().snapshot.ciphers;
        for n in 1..=4 {
            let mut other = items[0].clone();
            other.id = format!("other-{n}");
            other.username = Some(format!("other-{n}@example.test"));
            items.insert(0, other);
        }
    }
    let trusted = std::env::var("LW_STOP_AT").as_deref() != Ok("unknown");
    let six = route && std::env::var("LW_STOP_AT").is_ok_and(|v| v.starts_with("six-"));
    if six {
        let mut guard = state.session.try_lock().unwrap();
        let items = &mut guard.as_mut().unwrap().snapshot.ciphers;
        let mut otp = items[0].clone();
        items[0].has_totp = false;
        items[0].totp_secret = None;
        otp.id = "separate".into();
        otp.password = None;
        if std::env::var("LW_STOP_AT").as_deref() == Ok("six-picked") {
            otp.uris = vec!["https://other.example".into()];
        }
        items.push(otp);
    }
    if route && trusted {
        let mut guard = state.session.try_lock().unwrap();
        guard.as_mut().unwrap().snapshot.equivalent_domains =
            vec![vec!["lw-source.test".into(), "lw-dest.test".into()]];
    }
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
                    assert_eq!(p.target.page.origin().ascii_serialization(),
                        if (typed || route) && !six && kind == Field::Totp { end_origin.as_str() } else { origin });
                    assert_eq!(p.target.page, p.target.input_page);
                    assert!(if inbox {
                        p.target.page.path() == "/challenge"
                    } else if six {
                        p.target.page.path() == if kind == Field::Totp { "/six-code" } else { "/six" }
                    } else if typed || route {
                        p.target.page.path() == match kind { Field::Totp => "/challenge", Field::Password => "/password", _ => "/" }
                    } else if local {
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
    let first = (!inbox).then(|| detect(1, Field::Username));
    if let Some(p) = &first { assert_eq!(p.data.mode, if six { "both" } else { "username" }); }
    if route {
        let popup = first.unwrap();
        let case = std::env::var("LW_STOP_AT").unwrap_or_default();
        let split = case.starts_with("password-");
        if split {
            assert!(popup.data.rows[0].follow_password);
            assert!(popup.target.page.as_str().len() > 3000);
        }
        let mut step = if case == "quick" || case.ends_with("-quick") {
            use litewarden_core::matcher::AutoTypeStep::{Text, Tab};
            let (tx, rx) = std::sync::mpsc::sync_channel(4);
            assert!(super::super::SENDER.set(tx).is_ok());
            let info = crate::platform::windows::window_probe::inspect_hwnd(hwnd).unwrap();
            let session = state.session.try_lock().unwrap().as_ref().unwrap().session_id;
            let selection = quick::Selection { id: "flow", session, bound: false, visual: false, shown_site: None };
            assert!(quick::fill(&info, &[Text(user.into()), Tab, Text(password.clone())],
                "{USERNAME}{TAB}{PASSWORD}", true, selection, &|| false, &|| false).unwrap());
            let Message::QuickStep(chosen) = rx.try_recv().unwrap() else { panic!("missing selection"); };
            Follow::after_quick(chosen, &state, &uia).unwrap()
        } else {
            popup.choose(app.handle(), &uia, 0, None, Instant::now(), &mut None).unwrap();
            Follow::after_fill(&popup, 0, None, &state, None).unwrap()
        };
        let start = Instant::now();
        if split {
            assert!(step.password_pending());
            loop {
                assert!(start.elapsed() < Duration::from_secs(9), "未能聚焦密码框");
                std::thread::sleep(Duration::from_millis(120));
                if unsafe { GetForegroundWindow() } != hwnd { panic!("测试窗口已离开前台"); }
                step.check(&uia, &state).unwrap();
                let Ok(owner) = (unsafe { uia.GetFocusedElement() }) else { continue; };
                if target::classify_focus(&owner).resolved == Ok(Field::Password) { break; }
                if step.take_probe() && step.focus_password(&state, &uia, hwnd, &owner) { break; }
            }
            let second = detect(2, Field::Password);
            assert!(second.target.verify_password_step(&uia, "other@example.test").is_err());
            step.fill_password(&second, &state, &uia).unwrap();
            return;
        }
        if six {
            let mut third = detect(3, Field::Totp);
            step.check(&uia, &state).unwrap();
            third.prepare_codes(&state, &mut Some(step.clone())).unwrap();
            if case == "six-picked" {
                assert!(third.otp.pending.is_none());
                assert!(third.data.rows.is_empty());
                // 模拟首次手选后持久化，再从全新请求读取，浏览器只写入一次。
                {
                    let guard = state.session.try_lock().unwrap();
                    let session = guard.as_ref().unwrap();
                    let page = &third.target.input_page;
                    let link = third.otp.selection_link(session, page, "separate").unwrap();
                    let history = history_key(&session.meta.server_url, &session.meta.email, page);
                    remember_choice(&state.open_store().unwrap(), &history, "separate", Some(link)).unwrap();
                }
                third = detect(4, Field::Totp);
                third.prepare_codes(&state, &mut Some(step)).unwrap();
                assert_eq!(third.otp.bound_id.as_deref(), Some("separate"));
            } else {
                assert_eq!(third.otp.linked_login.as_deref(), Some("flow"));
            }
            assert_eq!(third.otp.pending, Some((0, true)), "{:?}", third.data.code_hint);
            assert_eq!(third.data.rows[0].cipher_id, "separate");
            let (code, left) = third.data.codes[0].as_ref().unwrap();
            third.target.write_code(&uia, code, true, 0, deadline(third.otp.generated_at, *left)).unwrap();
            return;
        }
        let inbox_target = loop {
            assert!(start.elapsed() < Duration::from_secs(9), "未识别邮件验证页");
            std::thread::sleep(Duration::from_millis(100));
            let mut trace = Attempt::default();
            let _ = Popup::new(app.handle(), &uia, 2, hwnd, pid, &mut trace, &[], None,
                None, &[], None, |_| {});
            let Some(mail) = trace.inbox else { continue; };
            assert_eq!(mail.page.origin().ascii_serialization(), end_origin);
            step.check(&uia, &state).unwrap();
            let account = mail.verification_account(&uia, Some(user)).unwrap();
            let guard = state.session.try_lock().unwrap();
            step = Follow::checked_inbox(&mail, guard.as_ref().unwrap(), &account, Some(&step)).unwrap();
            assert_eq!(step.id, "flow");
            assert!(!step.password_pending());
            break mail;
        };
        let mut third = detect(3, Field::Totp);
        step.check(&uia, &state).unwrap();
        third.prepare_codes(&state, &mut Some(step.clone())).unwrap();
        assert_eq!(third.data.rows[0].cipher_id, "flow");
        assert_eq!(third.otp.pending, trusted.then_some((0,true)));
        if !trusted {
            // 无关联组、无历史记录。复用实测表单结构回放域名决策，不使用回放对象执行写入。
            replay_partner_choice(popup, inbox_target, third, &state, user);
            return;
        }
        assert!(third.code_ready());
        if std::env::var("LW_STOP_AT").as_deref() == Ok("repeat") {
            let (first_code, left) = third.data.codes[0].as_ref().unwrap();
            third.target.write_code(&uia, first_code, true, 0, deadline(third.otp.generated_at, *left)).unwrap();
            std::thread::sleep(Duration::from_millis(950));
            let mut retry = detect(4, Field::Totp);
            retry.prepare_codes(&state, &mut Some(step)).unwrap();
            assert!(retry.code_ready());
            let (second, remaining) = retry.data.codes[0].as_ref().unwrap();
            assert!(first_code == second, "test crossed time step");
            retry.target.write_code(&uia, second, true, 0, deadline(retry.otp.generated_at, *remaining)).unwrap();
            return;
        }
        let (code, remaining) = third.data.codes[0].as_ref().unwrap();
        third.target.write_code(&uia, code, true, 0, deadline(third.otp.generated_at, *remaining)).unwrap();
        return;
    }
    if typed || inbox {
        let started = Instant::now();
        let mut follow = if inbox {
            let mut trace = Attempt::default();
            assert_eq!(unsafe { GetForegroundWindow() }, hwnd);
            assert!(Popup::new(app.handle(), &uia, 1, hwnd, pid, &mut trace, &[], None,
                None, &[], None, |_| {}).is_err());
            let target = trace.inbox.expect("应当识别邮件验证");
            assert_eq!(target.page.origin().ascii_serialization(), origin);
            let account = target.verification_account(&uia, None);
            if std::env::var("LW_STOP_AT").as_deref() == Ok("masked") {
                assert!(account.is_none());
                return;
            }
            let guard = state.session.try_lock().unwrap();
            let step = Follow::checked_inbox(&target, guard.as_ref().unwrap(), &account.unwrap(), None).unwrap();
            assert!(!step.can_redirect && !step.password_pending());
            Some(step)
        } else {
            let first = first.unwrap();
            let mut step = login::AccountStep::start(&first, &state, &uia).expect("独立账号框");
            let mut follow = None;
            let mut matched = false;
            while started.elapsed() < Duration::from_secs(15) {
                std::thread::sleep(Duration::from_millis(40));
                assert_eq!(unsafe { GetForegroundWindow() }, hwnd);
                if step.finished(&state, &mut follow) { break; }
                if let Some(f) = &follow {
                    assert!(!f.password_pending());
                    matched = true;
                }
                if first.target.validate_source().is_err() { break; }
            }
            assert!(matched, "未识别手输账号");
            follow
        };
        let mut third = detect(3, Field::Totp);
        if std::env::var("LW_STOP_AT").as_deref() == Ok("edited") {
            assert!(follow.is_none());
            third.prepare_codes(&state, &mut follow).unwrap();
            assert!(third.otp.pending.is_none());
            return;
        }
        let f = follow.as_mut().expect("账号关联丢失");
        f.check(&uia, &state).unwrap();
        third.prepare_codes(&state, &mut follow).unwrap();
        assert_eq!(third.otp.pending, Some((0, true)));
        assert_eq!(third.data.rows[0].cipher_id, "flow");
        while !third.code_ready() {
            assert!(started.elapsed() < Duration::from_secs(26));
            std::thread::sleep(Duration::from_millis(150));
            third.refresh_codes(state.session.try_lock().unwrap().as_ref().unwrap()).unwrap();
        }
        let (code, remaining) = third.data.codes[0].as_ref().unwrap();
        third.target.write_code(&uia, code, true, 0, deadline(third.otp.generated_at, *remaining)).unwrap();
        return;
    }
    let first = first.unwrap();
    first
        .choose(app.handle(), &uia, 0, None, Instant::now(), &mut None)
        .unwrap();
    let mut follow = Follow::after_fill(&first, 0, None, &state, None).unwrap();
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
        .write_code(&uia, code, true, 0, deadline(third.otp.generated_at, *remaining))
        .unwrap();
    eprintln!("动态码已续填");
}

fn isolated_state(
    origin: &str,
    user: &str,
    password: String,
    local: bool,
) -> (AppState, impl Drop) {
    use litewarden_core::{crypto::SymmetricKey, store::StoredAccountMeta};
    use serde_json::json;
    let root = std::env::temp_dir().join(format!("lw-flow-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    struct TestDir(std::path::PathBuf);
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _dir = TestDir(root.clone());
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
    (state, _dir)
}

#[test]
fn manual_code_choice_is_saved_only_for_its_login_and_destination() {
    let (state, _dir) = isolated_state("https://login.example.org", "demo", "dummy".into(), false);
    let mut guard = state.session.try_lock().unwrap();
    let session = guard.as_mut().unwrap();
    let page = tauri::Url::parse("https://login.example.org/mfa").unwrap();
    let mut otp = session.snapshot.ciphers[0].clone();
    otp.id = "other".into();
    otp.uris = vec!["https://other.example".into()];
    otp.has_totp = true;
    otp.password = None;
    session.snapshot.ciphers.push(otp);
    let key = binding_key(session, "flow", &page).unwrap();
    let request = Request { source_login: Some("flow".into()), key: Some(key.clone()), ..Default::default() };
    let history = history_key(&session.meta.server_url, &session.meta.email, &page);
    remember_choice(&state.open_store().unwrap(), &history, "other", None).unwrap();
    assert!(bound(&state, session, &key, "flow", &page).is_none());
    let link = request.selection_link(session, &page, "other").unwrap();
    remember_choice(&state.open_store().unwrap(), &history, "other", Some(link)).unwrap();
    let key_again = binding_key(session, "flow", &page).unwrap();
    assert_eq!(bound(&state, session, &key_again, "flow", &page).unwrap().id, "other");
    let mut other = session.snapshot.ciphers[0].clone();
    other.id = "alternate".into();
    session.snapshot.ciphers.push(other);
    let other_key = binding_key(session, "alternate", &page).unwrap();
    assert!(bound(&state, session, &other_key, "alternate", &page).is_none());
    let elsewhere = tauri::Url::parse("https://another.example.org/mfa").unwrap();
    assert!(request.selection_link(session, &elsewhere, "other").is_none());
    session.snapshot.ciphers[0].has_totp = true;
    assert!(bound(&state, session, &key_again, "flow", &page).is_none());
}

fn isolated_app(origin: &str, user: &str, password: String, local: bool) -> (tauri::App, impl Drop) {
    let (state, _dir) = isolated_state(origin, user, password, local);
    let mut ctx = tauri::generate_context!();
    ctx.config_mut().app.windows.clear();
    let app = tauri::Builder::default()
        .any_thread()
        .manage(state)
        .build(ctx)
        .unwrap();
    (app, _dir)
}

#[test]
#[ignore = "仅独立前台 HTTPS 测试页，构造候选并复核，不写入"]
fn live_accessible_popup() {
    let hwnd = HWND(
        std::env::var("LW_TEST_HWND")
            .unwrap()
            .parse::<isize>()
            .unwrap() as _,
    );
    let origin = std::env::var("LW_TEST_ORIGIN").unwrap();
    let (app, _dir) = isolated_app(&origin, "demo@example.test", "dummy".to_owned(), false);
    unsafe {
        windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_MULTITHREADED,
        )
        .ok()
        .unwrap();
    }
    let uia = crate::platform::windows::browser_url::automation().unwrap();
    let mut reader = focus::Reader::new();
    for id in 1..=3 {
        let start = Instant::now();
        let (active, pid) = Target::browser_window(&uia).expect("window");
        assert_eq!(active, hwnd);
        let window = start.elapsed();
        let mut retries = 0;
        let focused = loop {
            if let Some(r) = reader.poll(hwnd, pid) {
                if matches!(r, Err(focus::BUSY)) {
                    let delay =
                        probe_retry(focus::BUSY, retries).expect("focus workers unavailable");
                    retries += 1;
                    std::thread::sleep(delay);
                    continue;
                }
                break r.unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let read = start.elapsed();
        // 模拟后续点击同一位置，覆盖键盘和点击两种探测路径。
        let rect = unsafe { focused.0.CurrentBoundingRectangle().unwrap() };
        probe::track(hwnd, &focused.0);
        let mut trace = Attempt::default();
        trace.focused = Some(focused);
        let budget = probe::Budget::begin(&uia, start);
        let result = Popup::new(
            app.handle(),
            &uia,
            id,
            hwnd,
            pid,
            &mut trace,
            &[],
            None,
            None,
            &[],
            None,
            |_| {},
        );
        drop(budget);
        eprintln!(
            "window={window:?} focus={read:?} popup={:?} {}",
            start.elapsed(),
            trace.timings
        );
        let p = result.unwrap();
        assert_eq!(p.target.page.origin().ascii_serialization(), origin);
        assert_eq!(p.target.page, p.target.input_page);
        assert_eq!(p.data.mode, std::env::var("LW_TEST_MODE").unwrap());
        assert!(!p.data.rows.is_empty());
        p.prepare_click(&app.state::<AppState>(), &uia).unwrap();
        p.target.validate(&uia).unwrap();
        eprintln!("validated {}", p.data.mode);
        focus::wake(
            hwnd,
            Some(windows::Win32::Foundation::POINT {
                x: rect.left.midpoint(rect.right),
                y: rect.top.midpoint(rect.bottom),
            }),
        );
    }
}

#[test]
#[ignore = "使用 Windows UIA 和隔离的 Tauri 数据目录，不操作用户窗口"]
fn redirect_choice_survives_popup_focus_loss() {
    use windows::Win32::System::Com::*;
    let source = "https://accounts.example.org";
    let user = "demo@example.test";
    let (app, _dir) = isolated_app(source, user, "fixture".into(), true);
    let state = app.state::<AppState>();
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap(); }
    {
        let uia = crate::platform::windows::browser_url::automation().unwrap();
        let guard = state.session.try_lock().unwrap();
        let session = guard.as_ref().unwrap();
        let start = Instant::now() - Duration::from_secs(25);
        let original = Follow {
            id: "flow".into(), next: Field::Totp, username: user.into(), related: false,
            bar: unsafe { uia.GetRootElement().unwrap() }, session: session.session_id,
            window: 1, origin: source.into(), can_redirect: true, inferred_account: false, code_site: None,
            direct_code: true, redirected: false, at: start, probe: 0, prompt_retries: 3, resumed: None,
            gap: None, transit: Some(start),
        };
        let mut request = Request { unsent: Some(original), ..Default::default() };
        assert!(request.pending.is_none());
        let mut resumed = request.resume("已离开原浏览器窗口").unwrap();
        assert!(!resumed.wait_for_prompt(0));
        assert!(request.resume("已离开原浏览器窗口").is_none());
        assert_eq!(resumed.at, start);
        let route = CodeRoute::from_follow(&resumed);
        let dest = tauri::Url::parse("https://challenge.example.net/mfa").unwrap();
        let items = &session.snapshot.ciphers;
        let meta = &session.meta;
        let key = route.key(&meta.server_url, &meta.email, &dest);
        let chosen = route.candidate(items, &dest).unwrap();
        assert_eq!(chosen.id, "flow");
        assert!(!route.approved(&state, &key, chosen, &dest, &[]));
        let mut saved = chosen.clone();
        saved.uris.push(dest.origin().ascii_serialization());
        assert!(route.approved(&state, &key, &saved, &dest, &[]));
        request.key = Some(key.clone());
        request.route = Some(route);
        let link = request.selection_link(session, &dest, "flow").unwrap();
        let history = history_key(&meta.server_url, &meta.email, &dest);
        remember_choice(&state.open_store().unwrap(), &history, "flow", Some(link)).unwrap();
        let next = CodeRoute::from_follow(&resumed);
        assert!(next.approved(&state, &key, chosen, &dest, &[]));
        let unrelated = tauri::Url::parse("https://unrelated.example.com").unwrap();
        let other = next.key(&meta.server_url, &meta.email, &unrelated);
        assert!(!next.approved(&state, &other, chosen, &unrelated, &[]));
    }
    unsafe { CoUninitialize(); }
}

// 仅替换隔离会话中的来源元数据，不访问真实账号、改动浏览器 DNS 或向真实站点写入。
fn replay_partner_choice(mut first: Popup, mut mail: Target, mut last: Popup, state: &AppState, user: &str) {
    let start = tauri::Url::parse("https://chatgpt.com/").unwrap();
    let end = tauri::Url::parse("https://auth.openai.com/mfa-challenge").unwrap();
    first.target.page = start.clone();
    first.target.input_page = start.clone();
    for target in [&mut mail, &mut last.target] {
        target.page = end.clone();
        target.input_page = end.clone();
    }
    let offer = {
        let mut guard = state.session.try_lock().unwrap();
        let session = guard.as_mut().unwrap();
        assert!(session.snapshot.equivalent_domains.is_empty());
        let c = &mut session.snapshot.ciphers[0];
        c.uris = vec![start.to_string()];
        offer_site(&first.target, &first.settings, c, first.data.rows[0].kind).unwrap()
    };
    first.data.rows[0].code_site = Some(offer);
    for (shown, expected) in [(None, false), (Some("wrong.example"), false), (Some(offer), true)] {
        let mut step = Follow::after_fill(&first, 0, None, state, shown).unwrap();
        {
            let guard = state.session.try_lock().unwrap();
            let all = &guard.as_ref().unwrap().snapshot.ciphers;
            let choice = quick_choice(Field::Username, &all[0], &start, shown).unwrap();
            let quick = continuation(choice, all, &all[0], &start, &first.settings).unwrap();
            assert_eq!((step.code_site, step.direct_code, step.next), (quick.code_site, quick.direct_code, quick.next));
        }
        step.transit = Some(Instant::now());
        step.gap = step.transit;
        let step = {
            let guard = state.session.try_lock().unwrap();
            Follow::checked_inbox(&mail, guard.as_ref().unwrap(), user, Some(&step)).unwrap()
        };
        last.otp = Request::default();
        last.data.rows.clear();
        last.prepare_codes(state, &mut Some(step)).unwrap();
        assert_eq!(last.otp.pending, expected.then_some((0, true)));
        assert_eq!(last.data.rows[0].cipher_id, "flow");
        assert!(last.data.codes[0].is_some());
    }
    eprintln!("跨域元数据回放通过，已验证未选择、错误目标与明确选择");
}

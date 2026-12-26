use litewarden_core::{
    api,
    network::{self, Permissions},
    password_gen,
};

#[tokio::test]
async fn blocks_optional_requests_before_sending_and_protects_history() {
    network::init(Ok(None));
    let mut stored = String::new();
    let blocked = Permissions {
        exposure: false,
        aliases: false,
        updates: false,
        history: true,
    };
    network::configure(Some(blocked), false, |raw| {
        stored = raw.into();
        Ok(())
    })
    .unwrap();
    network::init(Ok(Some(stored)));
    assert!(
        network::configure(Some(Permissions::default()), false, |_| Err(
            "write failure".into()
        ))
        .is_err()
    );
    let errors = [
        network::exposure("ABCDE").await.unwrap_err(),
        password_gen::duckduckgo_generate_alias("dummy-secret")
            .await
            .unwrap_err(),
        api::fetch_latest_github_release("dummy/project", "0")
            .await
            .unwrap_err()
            .to_string(),
        api::download_release_asset(
            "https://github.com/dummy/project",
            std::path::Path::new("unused"),
            Some(&"a".repeat(64)),
            "0",
            |_, _| {},
        )
        .await
        .unwrap_err(),
    ];
    assert!(errors.iter().all(|e| e.contains("联网权限")));
    let read = || {
        serde_json::to_value(network::configure(None, false, |_| unreachable!()).unwrap()).unwrap()
    };
    let snapshot = read();
    let events = snapshot["events"].as_array().unwrap();
    assert_eq!(events.len(), 4);
    assert!(events.iter().all(|e| e["allowed"] == false));
    assert!(!["ABCDE", "dummy", "secret"]
        .iter()
        .any(|s| snapshot.to_string().contains(s)));
    // An actual local vault request must still work with all optional services denied.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client =
        api::BitwardenClient::new(api::ServerEndpoints::from_input(&url).unwrap(), false).unwrap();
    let server = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut lines = BufReader::new(&conn).lines();
        assert!(lines
            .next()
            .unwrap()
            .unwrap()
            .starts_with("GET /api/ciphers/private-id "));
        for line in lines {
            if line.unwrap().is_empty() {
                break;
            }
        }
        let body = r#"{"id":"private-id","type":1}"#;
        write!(
            conn,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    client.get_cipher("test-token", "private-id").await.unwrap();
    server.join().unwrap();
    let snapshot = read();
    assert_eq!(snapshot["events"][0]["host"], "127.0.0.1");
    assert_eq!(snapshot["events"][0]["purpose"], "vault");
    assert_eq!(snapshot["events"][0]["allowed"], true);
    assert!(!snapshot.to_string().contains("private-id"));
    assert!(!snapshot.to_string().contains("test-token"));
    network::configure(None, true, |_| unreachable!()).unwrap();
    assert_eq!(read()["events"], serde_json::json!([]));
    let _ = network::exposure("ABCDE").await;
    network::configure(
        Some(Permissions {
            history: false,
            ..blocked
        }),
        false,
        |_| Ok(()),
    )
    .unwrap();
    let _ = network::exposure("ABCDE").await;
    assert_eq!(read()["events"], serde_json::json!([]));
}

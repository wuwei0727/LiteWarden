use litewarden_core::{
    api::{BitwardenClient, ServerEndpoints},
    error::CoreError,
    vault::build_cipher_update_request,
};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};

#[tokio::test]
async fn concurrent_updates_send_the_base_revision_and_never_replay_a_conflict() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client =
        || BitwardenClient::new(ServerEndpoints::from_input(&url).unwrap(), false).unwrap();
    let (a, b) = (client(), client());
    let server = std::thread::spawn(move || {
        for index in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut len = 0;
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            assert!(first.starts_with("PUT /api/ciphers/fixture "));
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.trim().is_empty() {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse::<usize>().unwrap();
                }
            }
            assert!(len < 65536);
            let mut bytes = vec![0; len];
            reader.read_exact(&mut bytes).unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["lastKnownRevisionDate"], "v1");
            let (status, response) = if index == 0 {
                (
                    "200 OK",
                    json!({"id":"fixture","type":1,"revisionDate":"v2"}),
                )
            } else {
                ("409 Conflict", json!({"message":"stale"}))
            };
            let data = response.to_string();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
                data.len()
            )
            .unwrap();
        }
    });
    let payload = |name: &str| {
        build_cipher_update_request(
            &serde_json::from_value(json!({
                "id":"fixture","type":1,"revisionDate":"v1","name":name
            }))
            .unwrap(),
        )
    };
    let (one, two) = (payload("a"), payload("b"));
    let (a, b) = tokio::join!(
        a.update_cipher("test", "fixture", &one),
        b.update_cipher("test", "fixture", &two)
    );
    server.join().unwrap();
    let (Ok(updated), Err(CoreError::ApiError { status: 409, .. })) =
        (if a.is_ok() { (a, b) } else { (b, a) })
    else {
        panic!("expected one conflict")
    };
    assert_eq!(updated.revision_date.as_deref(), Some("v2"));
}

#[tokio::test]
async fn metadata_writes_only_user_fields_and_checks_the_readback() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = BitwardenClient::new(ServerEndpoints::from_input(&url).unwrap(), false).unwrap();
    let server = std::thread::spawn(move || {
        for (favorite, folder, stored) in [
            (true, Some("work"), true),
            (false, None, false),
            (true, Some("work"), false),
        ] {
            for write in [true, false] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with(if write {
                    "PUT /api/ciphers/fixture/partial "
                } else {
                    "GET /api/ciphers/fixture "
                }));
                let mut len = 0;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line.trim().is_empty() { break; }
                    if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = n.trim().parse::<usize>().unwrap();
                    }
                }
                let data = if write {
                    let mut bytes = vec![0; len];
                    reader.read_exact(&mut bytes).unwrap();
                    assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                        json!({"favorite":favorite,"folderId":folder}));
                    String::new()
                } else {
                    json!({"id":"fixture","type":1,"favorite":stored,"folderId":folder}).to_string()
                };
                write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}", data.len()).unwrap();
            }
        }
    });
    let save = |favorite, folder| client.update_cipher_metadata("test", "fixture", favorite, folder);
    assert!(save(true, Some("work")).await.unwrap().favorite);
    assert!(!save(false, None).await.unwrap().favorite);
    assert!(matches!(save(true, Some("work")).await, Err(CoreError::Validation(_))));
    server.join().unwrap();
}

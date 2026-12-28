use super::*;
#[test]
fn metadata_batch_persists_verified_favorites_and_folders() {
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let path = std::env::temp_dir().join(format!("lw-meta-{}.db", Uuid::new_v4()));
    let state = AppState::new(path.clone());
    let meta: StoredAccountMeta = serde_json::from_value(json!({
        "serverUrl": url, "email":"fixture@example.test", "deviceId":"test",
        "kdf":0, "kdfIterations":1, "protectedKey":"fixture", "acceptInvalidCerts":false
    }))
    .unwrap();
    let revision = "2026-12-26T12:52:17.6394487Z";
    let mut rows = (0..4)
        .map(|i| {
            json!({
                "id":i.to_string(),"type":1,"name":"fixture","login":{},"revisionDate":revision,
                "favorite":false,"folderId":"work"
            })
        })
        .collect::<Vec<_>>();
    let raw = json!({
        "profile":{"id":"test","email":"fixture@example.test"},
        "folders":[{"id":"work"}],"ciphers":rows
    });
    state
        .open_store()
        .unwrap()
        .save_account(&meta, Some(&raw.to_string()))
        .unwrap();
    let server = std::thread::spawn(move || {
        for row in &mut rows {
            row["revisionDate"] = json!("2026-12-26T12:52:17.64Z");
        }
        for _ in 0..12 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let route = request.split_whitespace().nth(1).unwrap();
            let id: usize = route.split('/').nth(3).unwrap().parse().unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.trim().is_empty() {
                    break;
                }
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
            }
            if request.starts_with("PUT ") {
                assert!(route.ends_with("/partial"));
                let mut bytes = vec![0; length];
                reader.read_exact(&mut bytes).unwrap();
                let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                rows[id]["favorite"] = data["favorite"].clone();
                rows[id]["folderId"] = data["folderId"].clone();
            }
            let data = rows[id].to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
                data.len()
            )
            .unwrap();
        }
    });
    tauri::async_runtime::block_on(async {
        let user_key = SymmetricKey::from_bytes(&[1; 64]).unwrap();
        let snapshot = decrypt_sync_response(
            &load_cached_raw_sync(&state).unwrap(),
            &user_key,
            &url,
            None,
        )
        .unwrap();
        *state.session.lock().await = Some(UnlockedSession {
            session_id: Uuid::new_v4(),
            signup_prefs: Default::default(),
            signup_flow: None,
            registrations: vec![],
            draft_status: Default::default(),
            meta,
            user_key,
            access_token: Some("fixture".into()),
            snapshot,
        });
        let targets = (0..4)
            .map(|i| MetadataTarget {
                id: i.to_string(),
                revision: Some(revision.into()),
            })
            .collect();
        let result = change_metadata(&state, targets, MetadataAction::Favorite(true))
            .await
            .unwrap();
        assert_eq!(result.completed.len(), 4);
        assert_eq!(
            result
                .snapshot
                .ciphers
                .iter()
                .filter(|c| c.favorite)
                .count(),
            4
        );
        assert!(
            load_cached_raw_sync(&state)
                .unwrap()
                .ciphers
                .iter()
                .all(|c| c.favorite)
        );
        let next = perform_toggle_cipher_favorite(&state, "0".into(), false)
            .await
            .unwrap();
        assert_eq!(next.ciphers.last().unwrap().id, "0");
        let target = MetadataTarget {
            id: "1".into(),
            revision: next.ciphers[0].revision_date.clone(),
        };
        change_metadata(&state, vec![target], MetadataAction::Folder(None))
            .await
            .unwrap();
        let saved = load_cached_raw_sync(&state).unwrap();
        assert!(!saved.ciphers[0].favorite);
        assert_eq!(saved.ciphers[0].folder_id.as_deref(), Some("work"));
        assert!(saved.ciphers[1].favorite && saved.ciphers[1].folder_id.is_none());
    });
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
}

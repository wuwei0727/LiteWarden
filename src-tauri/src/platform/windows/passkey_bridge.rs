use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
    SECURITY_SQOS_PRESENT, SECURITY_IDENTIFICATION, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, FlushFileBuffers, ReadFile, WriteFile,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW, GetNamedPipeServerProcessId,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR, w};

const PIPE_NAME: PCWSTR = w!("\\\\.\\pipe\\LiteWardenPasskeyBridge");
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum BridgeRequest {
    Ping,
    GetStatus,
    EnsureUnlocked {
        timeout_secs: u64,
    },
    MakeCredential {
        rp_id: String,
        rp_name: Option<String>,
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: Option<String>,
        client_data_hash: Vec<u8>,
    },
    GetAssertion {
        rp_id: String,
        client_data_hash: Vec<u8>,
        allowed_ids: Vec<Vec<u8>>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum BridgeResponse {
    Pong,
    Status {
        unlocked: bool,
        skip_uv: bool,
    },
    Unlocked {
        ok: bool,
        just_unlocked: bool,
        skip_uv: bool,
        hr: i32,
    },
    MakeCredentialResult {
        ok: bool,
        hr: i32,
        authenticator_data: Vec<u8>,
        attestation_object: Vec<u8>,
        credential_id: Vec<u8>,
        error: Option<String>,
    },
    GetAssertionResult {
        ok: bool,
        hr: i32,
        credential_id: Vec<u8>,
        authenticator_data: Vec<u8>,
        signature_der: Vec<u8>,
        user_handle: Vec<u8>,
        hello_label: String,
        user_name: String,
        user_display_name: String,
        error: Option<String>,
    },
    Error {
        message: String,
    },
}

struct OwnedSd(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSd {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0.0));
            }
        }
    }
}

fn current_user_sid_string() -> Option<String> {
    process_user_sid(unsafe { GetCurrentProcess() })
}

fn process_user_sid(process: HANDLE) -> Option<String> {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token).is_err() {
            return None;
        }
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        if len == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            len,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return None;
        }

        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_w = PWSTR::null();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_w).is_err() || sid_w.is_null() {
            return None;
        }
        let mut l = 0usize;
        while *sid_w.0.add(l) != 0 {
            l += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w.0, l));
        let _ = LocalFree(HLOCAL(sid_w.0 as *mut _));
        Some(s)
    }
}

/// 构造严格限制为当前登录用户与 SYSTEM 可访问的 SDDL 安全描述符
fn build_current_user_sd() -> Option<OwnedSd> {
    let sid = current_user_sid_string()?;
    let sddl = format!("D:(A;;GA;;;{sid})(A;;GA;;;SY)");
    let wide: Vec<u16> = OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok()
    };
    if ok && !sd.0.is_null() {
        Some(OwnedSd(sd))
    } else {
        None
    }
}

fn read_exact_pipe(pipe: HANDLE, buf: &mut [u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut read = 0u32;
        let ok = unsafe { ReadFile(pipe, Some(&mut buf[offset..]), Some(&mut read), None).is_ok() };
        if !ok || read == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                return Err("管道连接已断开".into());
            }
            return Err(format!("读取管道失败: {:?}", err));
        }
        offset += read as usize;
    }
    Ok(())
}

fn write_all_pipe(pipe: HANDLE, buf: &[u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut written = 0u32;
        let ok = unsafe { WriteFile(pipe, Some(&buf[offset..]), Some(&mut written), None).is_ok() };
        if !ok || written == 0 {
            return Err(format!("写入管道失败: {:?}", unsafe { GetLastError() }));
        }
        offset += written as usize;
    }
    Ok(())
}

fn send_frame<T: Serialize>(pipe: HANDLE, value: &T) -> Result<(), String> {
    let payload = serde_json::to_vec(value).map_err(|e| format!("序列化失败: {e}"))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err("管道帧过大".into());
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    write_all_pipe(pipe, &len_bytes)?;
    write_all_pipe(pipe, &payload)
}

fn send_response(pipe: HANDLE, response: &BridgeResponse) -> Result<(), String> {
    send_frame(pipe, response)?;
    // DisconnectNamedPipe 会丢弃未读响应。只在独立连接线程等待客户端读完。
    unsafe { FlushFileBuffers(pipe) }.map_err(|e| format!("等待代理读取响应失败 hr={:?}", e.code()))
}

fn recv_frame<T: for<'de> Deserialize<'de>>(pipe: HANDLE) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    read_exact_pipe(pipe, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(format!("无效的管道帧长度: {len}"));
    }
    let mut payload = vec![0u8; len];
    read_exact_pipe(pipe, &mut payload)?;
    serde_json::from_slice(&payload).map_err(|_| "管道消息格式错误".to_string())
}

/// 在管理员主进程启动安全命名管道服务器，响应来自普通权限 Passkey COM 代理的请求
pub fn start_bridge_server<F>(handler: F)
where
    F: Fn(BridgeRequest) -> BridgeResponse + Send + Sync + 'static,
{
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || loop {
        let sd_guard = build_current_user_sd();
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_guard
                .as_ref()
                .map(|g| g.0.0)
                .unwrap_or(ptr::null_mut()),
            bInheritHandle: false.into(),
        };

        let pipe = unsafe {
            CreateNamedPipeW(
                PIPE_NAME,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&mut sa as *mut _),
            )
        };
        drop(sd_guard);

        if pipe == INVALID_HANDLE_VALUE {
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        }

        let connected = unsafe {
            ConnectNamedPipe(pipe, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED
        };
        if !connected {
            unsafe {
                let _ = CloseHandle(pipe);
            }
            continue;
        }

        let handler_clone = handler.clone();
        let raw_pipe = pipe.0 as isize;
        std::thread::spawn(move || {
            let h = HANDLE(raw_pipe as *mut _);
            if let Ok(req) = recv_frame::<BridgeRequest>(h) {
                let resp = handler_clone(req);
                if let Err(reason) = send_response(h, &resp) {
                    super::passkey_plugin::log_plugin_event(&format!("桥接返回失败 {reason}"));
                }
            }
            unsafe {
                let _ = DisconnectNamedPipe(h);
                let _ = CloseHandle(h);
            }
        });
    });
}

// A Windows session without a split token can also activate the COM proxy
// elevated. Never send that proxy's requests to an unrelated pipe server.
fn is_same_elevated_host(pipe: HANDLE) -> bool {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let mut pid = 0;
    unsafe {
        if GetNamedPipeServerProcessId(pipe, &mut pid).is_err() {
            return false;
        }
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let valid = super::window_probe::is_token_elevated(process) == Some(true)
            && current_user_sid_string().is_some_and(|sid| process_user_sid(process) == Some(sid))
            && super::window_probe::query_process_image(pid).is_some_and(|(_, path)| {
                std::env::current_exe().is_ok_and(|exe| exe.as_os_str().eq_ignore_ascii_case(std::ffi::OsStr::new(&path)))
            });
        let _ = CloseHandle(process);
        valid
    }
}

/// 代理端向管理员主进程发起桥接调用
pub fn call_bridge(req: &BridgeRequest) -> Result<BridgeResponse, String> {
    let result = call_once(req);
    // 只重试无副作用的状态查询，不重复解锁、签名或注册。
    if result.is_err() && matches!(req, BridgeRequest::Ping | BridgeRequest::GetStatus) {
        std::thread::sleep(std::time::Duration::from_millis(30));
        return call_once(req);
    }
    result
}

fn call_once(req: &BridgeRequest) -> Result<BridgeResponse, String> {
    let mut pipe = INVALID_HANDLE_VALUE;
    for attempt in 0..3 {
        let h = unsafe {
            CreateFileW(
                PIPE_NAME,
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        if let Ok(handle) = h {
            if handle != INVALID_HANDLE_VALUE {
                pipe = handle;
                break;
            }
        }
        if attempt < 2 {
            unsafe {
                let _ = WaitNamedPipeW(PIPE_NAME, 1200);
            }
        }
    }

    if pipe == INVALID_HANDLE_VALUE {
        return Err("无法连接管理员主进程 Passkey 桥接管道".into());
    }

    let res = (|| {
        if super::window_probe::is_current_process_elevated() && !is_same_elevated_host(pipe) {
            return Err("无法确认通行密钥主进程身份".into());
        }
        send_frame(pipe, req)?;
        recv_frame::<BridgeResponse>(pipe)
    })();
    unsafe {
        let _ = CloseHandle(pipe);
    }
    res
}

/// 快速探测管理员主进程管道是否在线
pub fn is_bridge_alive() -> bool {
    matches!(call_bridge(&BridgeRequest::Ping), Ok(BridgeResponse::Pong))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_client_receives_unlock_before_disconnect() {
        let name = windows::core::HSTRING::from(format!(
            r"\\.\pipe\LiteWardenTest-{}", uuid::Uuid::new_v4()
        ));
        let server = unsafe {
            CreateNamedPipeW(
                &name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1, 4096, 4096, 0, None,
            )
        };
        assert_ne!(server, INVALID_HANDLE_VALUE);
        let client = std::thread::spawn(move || unsafe {
            let h = CreateFileW(&name, FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                FILE_SHARE_NONE, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None).unwrap();
            let verified = is_same_elevated_host(h);
            std::thread::sleep(std::time::Duration::from_millis(50));
            let result = recv_frame::<BridgeResponse>(h);
            CloseHandle(h).unwrap();
            assert_eq!(verified, super::super::window_probe::is_current_process_elevated());
            result
        });
        unsafe {
            assert!(ConnectNamedPipe(server, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED);
            let sent = send_response(server, &BridgeResponse::Unlocked {
                ok: true, just_unlocked: false, skip_uv: false, hr: 0,
            });
            let _ = DisconnectNamedPipe(server);
            CloseHandle(server).unwrap();
            sent.unwrap();
        }
        assert!(matches!(client.join().unwrap().unwrap(), BridgeResponse::Unlocked {
            ok: true, just_unlocked: false, skip_uv: false, hr: 0,
        }));
    }

    #[test]
    fn bridge_messages_roundtrip_json() {
        let req = BridgeRequest::MakeCredential {
            rp_id: "example.com".into(),
            rp_name: Some("Example".into()),
            user_handle: vec![1, 2, 3, 4],
            user_name: "demo@example.com".into(),
            user_display_name: Some("Demo".into()),
            client_data_hash: vec![9; 32],
        };
        let encoded = serde_json::to_vec(&req).unwrap();
        let decoded: BridgeRequest = serde_json::from_slice(&encoded).unwrap();
        match decoded {
            BridgeRequest::MakeCredential { rp_id, user_name, .. } => {
                assert_eq!(rp_id, "example.com");
                assert_eq!(user_name, "demo@example.com");
            }
            _ => panic!("unexpected variant"),
        }

        let resp = BridgeResponse::GetAssertionResult {
            ok: true,
            hr: 0,
            credential_id: vec![5, 6],
            authenticator_data: vec![7, 8],
            signature_der: vec![9, 10],
            user_handle: vec![1, 2],
            hello_label: "local".into(),
            user_name: "demo@example.com".into(),
            user_display_name: "Demo".into(),
            error: None,
        };
        let resp_bytes = serde_json::to_vec(&resp).unwrap();
        let resp_dec: BridgeResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert!(matches!(resp_dec, BridgeResponse::GetAssertionResult { ok: true, hello_label, user_name, .. } if hello_label == "local" && user_name == "demo@example.com"));
    }

    #[test]
    fn current_user_sid_starts_with_s_1() {
        let sid = current_user_sid_string().expect("should read current user SID");
        assert!(sid.starts_with("S-1-"), "unexpected SID: {sid}");
    }
}

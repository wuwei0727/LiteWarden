use windows::Foundation::IAsyncOperation;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows::core::{HSTRING, factory};

/// 检查当前 Windows 设备是否可用 Windows Hello（指纹 / 人脸 / 系统 PIN）
pub fn check_availability() -> (bool, String) {
    unsafe {
        let co_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let need_uninit = co_hr.is_ok();

        let res = (|| {
            let Ok(op) = UserConsentVerifier::CheckAvailabilityAsync() else {
                return (false, "当前系统环境不支持 Windows Hello 接口".into());
            };
            let Ok(status) = op.get() else {
                return (false, "无法查询 Windows Hello 状态".into());
            };

            match status {
                UserConsentVerifierAvailability::Available => (
                    true,
                    "Windows Hello 可用（支持指纹、人脸或系统 PIN 解锁）".into(),
                ),
                UserConsentVerifierAvailability::DeviceNotPresent => {
                    (false, "未检测到可用的 Windows Hello 验证设备".into())
                }
                UserConsentVerifierAvailability::NotConfiguredForUser => {
                    (false, "尚未在 Windows 系统设置中配置 Windows Hello".into())
                }
                UserConsentVerifierAvailability::DisabledByPolicy => {
                    (false, "Windows Hello 已被系统组策略禁用".into())
                }
                UserConsentVerifierAvailability::DeviceBusy => {
                    (false, "Windows Hello 验证设备正忙，请稍后重试".into())
                }
                _ => (false, "当前系统暂不可用 Windows Hello".into()),
            }
        })();

        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

/// 通过 Win32 IUserConsentVerifierInterop 绑定当前窗口 HWND，拉起系统原生 Windows Hello 弹窗
pub fn request_verification_for_window(parent_hwnd: isize, reason: &str) -> Result<(), String> {
    unsafe {
        let co_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let need_uninit = co_hr.is_ok();

        let res = (|| -> Result<(), String> {
            let hwnd = if parent_hwnd != 0 {
                HWND(parent_hwnd as *mut _)
            } else {
                GetForegroundWindow()
            };

            let interop: IUserConsentVerifierInterop =
                factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                    .map_err(|e| format!("初始化 Windows Hello 桌面互操作接口失败: {e}"))?;

            let msg = HSTRING::from(reason);
            let op: IAsyncOperation<UserConsentVerificationResult> = interop
                .RequestVerificationForWindowAsync(hwnd, &msg)
                .map_err(|e| format!("无法拉起 Windows Hello 验证窗口: {e}"))?;

            let result = op
                .get()
                .map_err(|e| format!("等待 Windows Hello 验证结果失败: {e}"))?;

            match result {
                UserConsentVerificationResult::Verified => Ok(()),
                UserConsentVerificationResult::Canceled => Err("已取消 Windows Hello 验证".into()),
                UserConsentVerificationResult::RetriesExhausted => {
                    Err("Windows Hello 验证失败次数过多，请改用主密码或 PIN 解锁".into())
                }
                UserConsentVerificationResult::DeviceNotPresent
                | UserConsentVerificationResult::NotConfiguredForUser => {
                    Err("当前 Windows 账号未启用 Windows Hello".into())
                }
                UserConsentVerificationResult::DisabledByPolicy => {
                    Err("Windows Hello 已被系统策略禁用".into())
                }
                UserConsentVerificationResult::DeviceBusy => {
                    Err("Windows Hello 验证器正忙，请稍后重试".into())
                }
                _ => Err("Windows Hello 验证未通过".into()),
            }
        })();

        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

import { listen, type EventCallback } from "@tauri-apps/api/event";

// StrictMode 或快速切换页面时，组件可能在异步注册完成前卸载。
export function subscribe<T>(name: string, callback: EventCallback<T>) {
  let disposed = false;
  const registration = listen<T>(name, (event) => {
    if (!disposed) callback(event);
  }).catch(() => {
    console.warn("无法订阅事件", name);
  });
  return () => {
    disposed = true;
    void registration.then((off) => off?.()).catch(() => {});
  };
}

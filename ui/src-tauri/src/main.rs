// kamelio デスクトップ版の入口。本体は lib.rs(Android と共有)。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // WebKitGTK 2.42+ は Debian / Wayland / NVIDIA / VM 環境で DMABUF 描画が失敗し
    // 画面がグレー一色になる既知の問題があるため、Linux では未指定時に既定で無効化する。
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        }
        // Debian 13 + NVIDIA (X11/Wayland) では WebKitGTK の EGL/GLX コンポジタも
        // グレー画面になるため、NVIDIA ドライバ検出時はソフトウェア描画へフォールバックする。
        let has_nvidia = std::path::Path::new("/dev/nvidia0").exists()
            || std::path::Path::new("/proc/driver/nvidia/version").exists();
        if has_nvidia {
            if std::env::var_os("WEBKIT_DISABLE_COMPOSITING_MODE").is_none() {
                std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
            }
            if std::env::var_os("__NV_DISABLE_EXPLICIT_SYNC").is_none() {
                std::env::set_var("__NV_DISABLE_EXPLICIT_SYNC", "1");
            }
        }
    }
    kamelio_app_host_lib::run()
}

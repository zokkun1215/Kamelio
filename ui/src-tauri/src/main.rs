// kamelio デスクトップ版の入口。本体は lib.rs(Android と共有)。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // WebKitGTK 2.42+ は Debian / Wayland / NVIDIA / VM 環境で DMABUF 描画が失敗し
    // 画面がグレー一色になる既知の問題があるため、Linux では未指定時に既定で無効化する。
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
    kamelio_app_host_lib::run()
}

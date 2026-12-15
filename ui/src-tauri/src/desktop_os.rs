//! デスクトップ OS 統合(ウィンドウ状態の記憶・復元、自動起動、`kamelio://` URL スキーム登録)。
//! すべて外部クレートを増やさずに OS 標準の仕組み(Windows レジストリ / XDG Autostart / macOS LaunchAgent)
//! で完結させ、モバイル・Web ビルドには含めない。

use std::path::{Path, PathBuf};

/// 保存するウィンドウの位置・サイズ・最大化状態。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct WindowState {
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub maximized: bool,
}

const WINDOW_STATE_FILE: &str = "window-state.json";
const MAX_WINDOW_STATE_BYTES: u64 = 4096;
const MIN_WIDTH: u32 = 688;
const MIN_HEIGHT: u32 = 600;
const MAX_DIM: u32 = 8000;

fn state_path(dir: &Path) -> PathBuf {
    dir.join(WINDOW_STATE_FILE)
}

pub(crate) fn load_window_state(dir: &Path) -> Option<WindowState> {
    let path = state_path(dir);
    let meta = std::fs::metadata(&path).ok()?;
    if meta.len() > MAX_WINDOW_STATE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let ws: WindowState = serde_json::from_slice(&bytes).ok()?;
    if ws.width < MIN_WIDTH || ws.height < MIN_HEIGHT || ws.width > MAX_DIM || ws.height > MAX_DIM {
        return None;
    }
    Some(ws)
}

pub(crate) fn save_window_state(dir: &Path, ws: &WindowState) {
    if ws.width < MIN_WIDTH || ws.height < MIN_HEIGHT || ws.width > MAX_DIM || ws.height > MAX_DIM {
        return;
    }
    if let Ok(json) = serde_json::to_vec(ws) {
        let _ = crate::platform::write_durable(&state_path(dir), &json);
    }
}

/// 通常(非最大化)状態の現在のウィンドウ状態を取得する。
fn capture_normal_window_state(w: &tauri::WebviewWindow) -> Option<WindowState> {
    let size = w.inner_size().ok()?;
    let pos = w.outer_position().ok()?;
    if size.width < MIN_WIDTH || size.height < MIN_HEIGHT {
        return None;
    }
    Some(WindowState {
        width: size.width.min(MAX_DIM),
        height: size.height.min(MAX_DIM),
        x: pos.x,
        y: pos.y,
        maximized: false,
    })
}

/// 現在のウィンドウ状態を保存する。最大化中の `inner_size` は最大化後のサイズになる
/// ため、最大化中は通常時の位置・サイズを上書きせず `maximized` フラグだけを更新する。
pub(crate) fn save_current_window_state(w: &tauri::WebviewWindow, dir: &Path) {
    if w.is_minimized().unwrap_or(false) {
        return;
    }
    if w.is_maximized().unwrap_or(false) {
        if let Some(mut ws) = load_window_state(dir) {
            if !ws.maximized {
                ws.maximized = true;
                save_window_state(dir, &ws);
            }
        }
        return;
    }
    if let Some(ws) = capture_normal_window_state(w) {
        save_window_state(dir, &ws);
    }
}

/// 保存済みのウィンドウ位置・サイズを安全に復元する。
/// 取り外されたサブモニター上に復元されないよう、利用可能なモニター内に収まる位置だけを適用する。
pub(crate) fn restore_window_state(w: &tauri::WebviewWindow, dir: &Path) {
    let Some(ws) = load_window_state(dir) else {
        return;
    };
    let _ = w.set_size(tauri::Size::Physical(tauri::PhysicalSize::new(
        ws.width, ws.height,
    )));
    if let Ok(monitors) = w.available_monitors() {
        let inside_any = monitors.iter().any(|m| {
            let mp = m.position();
            let ms = m.size();
            let right = mp.x.saturating_add(ms.width as i32);
            let bottom = mp.y.saturating_add(ms.height as i32);
            // 左上端がモニターの可視範囲内にある(タイトルバーを掴める位置)。
            ws.x >= mp.x.saturating_sub(64)
                && ws.x < right.saturating_sub(100)
                && ws.y >= mp.y
                && ws.y < bottom.saturating_sub(64)
        });
        if inside_any {
            let _ = w.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(
                ws.x, ws.y,
            )));
        }
    }
    if ws.maximized {
        let _ = w.maximize();
    }
}

/// コマンドライン引数から `kamelio://` URL を取り出す。
pub(crate) fn extract_deep_link(args: &[String]) -> Option<String> {
    args.iter().find_map(|a| {
        let trimmed = a.trim();
        if trimmed.len() <= 2048
            && trimmed
                .get(..10)
                .is_some_and(|p| p.eq_ignore_ascii_case("kamelio://"))
        {
            Some(trimmed.to_string())
        } else {
            None
        }
    })
}

/// `--minimized` 付きで起動されたか(OS 自動起動時のトレイ常駐開始)。
pub(crate) fn launched_minimized(args: &[String]) -> bool {
    args.iter().any(|a| a == "--minimized")
}

#[cfg(any(target_os = "linux", test))]
const SCHEME_MIME: &str = "x-scheme-handler/kamelio";
#[cfg(any(target_os = "linux", test))]
const HANDLER_DESKTOP_ID: &str = "kamelio-handler.desktop";

/// Desktop Entry の Exec 値用に 1 引数をクォート・エスケープする。
#[cfg(any(target_os = "linux", test))]
fn desktop_exec_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// `mimeapps.list` の `[Default Applications]` に `x-scheme-handler/kamelio` の
/// 既定ハンドラーを設定する。他のセクション・項目はできるだけそのまま残す。
#[cfg(any(target_os = "linux", test))]
fn upsert_mimeapps_default(content: &str, desktop_id: &str) -> String {
    let new_line = format!("{SCHEME_MIME}={desktop_id};");
    let crlf = content.contains("\r\n");
    let lines: Vec<String> = content.lines().map(str::to_string).collect();
    let mut result: Vec<String> = Vec::with_capacity(lines.len() + 2);
    let mut in_default = false;
    let mut found_section = false;
    let mut inserted = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_default = trimmed == "[Default Applications]";
            if in_default {
                found_section = true;
            }
            result.push(line);
            if in_default && !inserted {
                result.push(new_line.clone());
                inserted = true;
            }
            continue;
        }
        if in_default && trimmed.split_once('=').is_some_and(|(k, _)| k.trim() == SCHEME_MIME) {
            continue;
        }
        result.push(line);
    }
    if !found_section {
        if !result.is_empty() && !result.last().is_some_and(|l| l.trim().is_empty()) {
            result.push(String::new());
        }
        result.push("[Default Applications]".to_string());
        result.push(new_line);
    }
    let sep = if crlf { "\r\n" } else { "\n" };
    let mut out = result.join(sep);
    out.push_str(sep);
    out
}

// ---------------------------------------------------------------------------
// OS 自動起動 (Windows Registry / Linux XDG Autostart / macOS LaunchAgent)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod os_impl {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE,
        REG_SZ,
    };

    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "kamelio";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_reg_sz(subkey: &str, name: Option<&str>, val: &str) -> Result<(), String> {
        let subkey_w = wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: Win32 API に NUL 終端 UTF-16 文字列と有効なポインタを渡す。
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(format!("registry open failed: {status}"));
        }
        let name_w = name.map(wide);
        let name_ptr = name_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let val_w = wide(val);
        let byte_len = (val_w.len() * 2) as u32;
        // SAFETY: hkey は開かれたハンドル、val_w は有効な NUL 終端 UTF-16 バッファ。
        let set_status = unsafe {
            RegSetValueExW(
                hkey,
                name_ptr,
                0,
                REG_SZ,
                val_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if set_status != 0 {
            return Err(format!("registry write failed: {set_status}"));
        }
        Ok(())
    }

    pub(crate) fn get_autostart() -> bool {
        let subkey_w = wide(RUN_KEY);
        let name_w = wide(VALUE_NAME);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: Win32 API に NUL 終端 UTF-16 文字列と有効な出力ポインタを渡す。
        let status = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
        };
        if status != 0 {
            return false;
        }
        let mut typ: u32 = 0;
        let mut size: u32 = 0;
        // SAFETY: 値サイズだけ問い合わせる(データポインタは NULL)。
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut typ,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        q == 0 && size > 2
    }

    pub(crate) fn set_autostart(enabled: bool) -> Result<(), String> {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
            let cmd = format!("\"{}\" --minimized", exe.display());
            set_reg_sz(RUN_KEY, Some(VALUE_NAME), &cmd)
        } else {
            let subkey_w = wide(RUN_KEY);
            let name_w = wide(VALUE_NAME);
            let mut hkey: HKEY = std::ptr::null_mut();
            let status = unsafe {
                RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_WRITE, &mut hkey)
            };
            // ERROR_FILE_NOT_FOUND(2) はまだ値がないだけなので成功扱い。
            if status == 2 {
                return Ok(());
            }
            if status != 0 {
                return Err(format!("registry open failed: {status}"));
            }
            let delete_status = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
            unsafe {
                RegCloseKey(hkey);
            }
            if delete_status != 0 && delete_status != 2 {
                return Err(format!("registry delete failed: {delete_status}"));
            }
            Ok(())
        }
    }

    /// `kamelio://` URL スキームを現在のユーザー(HKCU)に登録する(管理者権限不要)。
    pub(crate) fn register_url_scheme() {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let exe_str = exe.display().to_string();
        let _ = set_reg_sz("Software\\Classes\\kamelio", None, "URL:kamelio Protocol");
        let _ = set_reg_sz("Software\\Classes\\kamelio", Some("URL Protocol"), "");
        let _ = set_reg_sz(
            "Software\\Classes\\kamelio\\DefaultIcon",
            None,
            &format!("\"{exe_str}\",0"),
        );
        let _ = set_reg_sz(
            "Software\\Classes\\kamelio\\shell\\open\\command",
            None,
            &format!("\"{exe_str}\" \"%1\""),
        );
    }
}

#[cfg(target_os = "linux")]
mod os_impl {
    use super::{desktop_exec_quote, upsert_mimeapps_default, HANDLER_DESKTOP_ID, SCHEME_MIME};
    use std::path::{Path, PathBuf};

    fn write_if_changed(path: &Path, content: &str) -> Result<(), String> {
        if matches!(std::fs::read(path), Ok(ref b) if b.as_slice() == content.as_bytes()) {
            return Ok(());
        }
        std::fs::write(path, content).map_err(|e| e.to_string())
    }

    fn autostart_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("autostart").join("kamelio.desktop"))
    }

    fn app_executable() -> Option<String> {
        // AppImage 実行時は APPIMAGE 環境変数のパスを使う(マウント先の /tmp/.mount_* は再起動で消える)。
        let exec = std::env::var("APPIMAGE")
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            })?;
        if exec
            .chars()
            .any(|c| c == '\n' || c == '\r' || c == '\0')
        {
            return None;
        }
        Some(exec)
    }

    fn remove_file_if_exists(path: &Path) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub(crate) fn get_autostart() -> bool {
        autostart_path().is_some_and(|p| p.exists())
    }

    pub(crate) fn set_autostart(enabled: bool) -> Result<(), String> {
        let path = autostart_path().ok_or_else(|| "cannot resolve autostart dir".to_string())?;
        if enabled {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let exec = app_executable().ok_or_else(|| "cannot resolve executable".to_string())?;
            let content = format!(
                "[Desktop Entry]\nType=Application\nName=kamelio\nExec={} --minimized\nX-GNOME-Autostart-enabled=true\n",
                desktop_exec_quote(&exec)
            );
            write_if_changed(&path, &content)
        } else {
            remove_file_if_exists(&path)
        }
    }

    pub(crate) fn register_url_scheme() {
        // Flatpak はパッケージ側の .desktop と MIME 設定で登録済み。
        // それ以外(AppImage・deb/rpm 等)はユーザー領域の .desktop と mimeapps.list で
        // `x-scheme-handler/kamelio` の既定ハンドラーにする。
        if std::env::var_os("FLATPAK_ID").is_some() {
            return;
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let data_base = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
        let config_base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        let (Some(data_base), Some(config_base)) = (data_base, config_base) else {
            return;
        };
        let Some(exec) = app_executable() else {
            return;
        };
        let apps_dir = data_base.join("applications");
        if std::fs::create_dir_all(&apps_dir).is_err() {
            return;
        }
        let desktop = apps_dir.join(HANDLER_DESKTOP_ID);
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=kamelio\nExec={} %u\nNoDisplay=true\nMimeType={SCHEME_MIME};\n",
            desktop_exec_quote(&exec)
        );
        if write_if_changed(&desktop, &content).is_err() {
            return;
        }
        let mimeapps = config_base.join("mimeapps.list");
        let existing = match std::fs::read(&mimeapps) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(_) => return,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => return,
        };
        let updated = upsert_mimeapps_default(&existing, HANDLER_DESKTOP_ID);
        if updated != existing {
            if let Some(parent) = mimeapps.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&mimeapps, updated);
        }
    }
}

#[cfg(target_os = "macos")]
mod os_impl {
    use std::path::PathBuf;

    fn plist_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        Some(home.join("Library/LaunchAgents/com.kamelio.app.plist"))
    }

    pub(crate) fn get_autostart() -> bool {
        plist_path().is_some_and(|p| p.exists())
    }

    pub(crate) fn set_autostart(enabled: bool) -> Result<(), String> {
        let path = plist_path().ok_or_else(|| "cannot resolve LaunchAgents dir".to_string())?;
        if enabled {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
            let exe_str = exe.to_string_lossy().into_owned();
            if exe_str
                .chars()
                .any(|c| c == '\n' || c == '\r' || c == '\0')
            {
                return Err("invalid executable path".into());
            }
            let escaped = exe_str
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>com.kamelio.app</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>{escaped}</string>\n    <string>--minimized</string>\n  </array>\n  <key>RunAtLoad</key><true/>\n</dict>\n</plist>\n"
            );
            std::fs::write(&path, plist).map_err(|e| e.to_string())
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        }
    }

    pub(crate) fn register_url_scheme() {
        // macOS はアプリバンドルの Info.plist (CFBundleURLTypes) で OS に登録される。
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
mod os_impl {
    pub(crate) fn get_autostart() -> bool {
        false
    }
    pub(crate) fn set_autostart(_enabled: bool) -> Result<(), String> {
        Err("autostart not supported on this platform".into())
    }
    pub(crate) fn register_url_scheme() {}
}

pub(crate) fn get_autostart() -> bool {
    os_impl::get_autostart()
}

pub(crate) fn set_autostart(enabled: bool) -> Result<(), String> {
    os_impl::set_autostart(enabled)
}

pub(crate) fn register_url_scheme() {
    os_impl::register_url_scheme()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_deep_link_finds_bounded_kamelio_urls() {
        let args = vec![
            "kamelio.exe".to_string(),
            "--minimized".to_string(),
            "  kamelio://add?a=abc&n=127.0.0.1:9393  ".to_string(),
            "kamelio://modlist?a=bb".to_string(),
        ];
        assert_eq!(
            extract_deep_link(&args).as_deref(),
            Some("kamelio://add?a=abc&n=127.0.0.1:9393")
        );
        assert_eq!(extract_deep_link(&["kamelio:/add".to_string()]), None);
        assert_eq!(extract_deep_link(&["https://kamelio.top/#/add?a=1".to_string()]), None);
        // 壊れた UTF-8 境界でも panic せず、上限超過も拒否する。
        assert_eq!(extract_deep_link(&["あkamelio://add?a=1".to_string()]), None);
        let too_long = format!("kamelio://add?a={}", "a".repeat(2048));
        assert!(extract_deep_link(&[too_long]).is_none());
    }

    #[test]
    fn launched_minimized_requires_exact_flag() {
        assert!(launched_minimized(&["kamelio".into(), "--minimized".into()]));
        assert!(!launched_minimized(&["kamelio".into(), "--minimized=1".into()]));
        assert!(!launched_minimized(&["kamelio".into()]));
    }

    #[test]
    fn desktop_exec_quote_escapes_specials_and_field_codes() {
        assert_eq!(desktop_exec_quote("/opt/kamelio"), "\"/opt/kamelio\"");
        assert_eq!(
            desktop_exec_quote("/home/a b/kamelio.AppImage"),
            "\"/home/a b/kamelio.AppImage\""
        );
        assert_eq!(
            desktop_exec_quote("/home/a%b/k$c`d\"e\\f"),
            "\"/home/a%%b/k\\$c\\`d\\\"e\\\\f\""
        );
    }

    #[test]
    fn mimeapps_default_is_inserted_or_replaced_in_place() {
        let fresh = upsert_mimeapps_default("", HANDLER_DESKTOP_ID);
        assert_eq!(
            fresh,
            "[Default Applications]\nx-scheme-handler/kamelio=kamelio-handler.desktop;\n"
        );
        let existing = "[Added Associations]\ntext/plain=editor.desktop;\n\n[Default Applications]\nhttp=firefox.desktop\nx-scheme-handler/kamelio=old.desktop;\nmail=thunderbird.desktop\n";
        let updated = upsert_mimeapps_default(existing, HANDLER_DESKTOP_ID);
        assert_eq!(
            updated,
            "[Added Associations]\ntext/plain=editor.desktop;\n\n[Default Applications]\nx-scheme-handler/kamelio=kamelio-handler.desktop;\nhttp=firefox.desktop\nmail=thunderbird.desktop\n"
        );
        assert_eq!(
            updated.matches("x-scheme-handler/kamelio=").count(),
            1
        );
        let with_other_section_only = "[Added Associations]\ntext/plain=editor.desktop;\n";
        let appended = upsert_mimeapps_default(with_other_section_only, HANDLER_DESKTOP_ID);
        assert!(appended.ends_with(
            "\n[Default Applications]\nx-scheme-handler/kamelio=kamelio-handler.desktop;\n"
        ));
        // 元のセクションと項目は保たれる。
        assert!(appended.starts_with(with_other_section_only));
        let crlf = upsert_mimeapps_default("[Default Applications]\r\nhttp=firefox.desktop\r\n", HANDLER_DESKTOP_ID);
        assert_eq!(
            crlf,
            "[Default Applications]\r\nx-scheme-handler/kamelio=kamelio-handler.desktop;\r\nhttp=firefox.desktop\r\n"
        );
    }

    #[test]
    fn window_state_rejects_invalid_and_oversized_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kamelio-desktop-os-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_window_state(&dir), None);

        let ws = WindowState {
            width: 1280,
            height: 800,
            x: -120,
            y: 40,
            maximized: true,
        };
        save_window_state(&dir, &ws);
        assert_eq!(load_window_state(&dir), Some(ws));

        // 小さすぎる/大きすぎるサイズは保存しない・読み込み時も拒否する。
        let bad = WindowState { width: 100, height: 100, x: 0, y: 0, maximized: false };
        save_window_state(&dir, &bad);
        assert_eq!(load_window_state(&dir).map(|w| w.width), Some(1280));
        let huge = WindowState { width: MAX_DIM + 1, height: 800, x: 0, y: 0, maximized: false };
        save_window_state(&dir, &huge);
        assert_eq!(load_window_state(&dir).map(|w| w.width), Some(1280));

        // 巨大ファイルは読まない。
        let path = state_path(&dir);
        std::fs::write(&path, vec![b' '; (MAX_WINDOW_STATE_BYTES + 1) as usize]).unwrap();
        assert_eq!(load_window_state(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

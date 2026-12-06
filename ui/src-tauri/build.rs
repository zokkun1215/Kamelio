fn main() {
    // 共有コードのブラウザ版の分岐(ui/src-web が有効にする)を既知の cfg として登録する。
    println!("cargo::rustc-check-cfg=cfg(kamelio_web)");
    tauri_build::build()
}

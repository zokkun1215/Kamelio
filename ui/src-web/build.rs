// 共有コード(ui/src-tauri/src)のブラウザ版専用の分岐を有効にする。
fn main() {
    println!("cargo::rustc-check-cfg=cfg(kamelio_web)");
    println!("cargo:rustc-cfg=kamelio_web");
}

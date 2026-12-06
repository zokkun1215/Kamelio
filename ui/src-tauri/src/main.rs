// kamelio デスクトップ版の入口。本体は lib.rs(Android と共有)。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    kamelio_app_host_lib::run()
}

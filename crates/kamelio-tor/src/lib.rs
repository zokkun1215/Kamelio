//! 通信モードとアドレス分類(旧 Tor トランスポート)。
//!
//! onion(Tor)のサーバー公開は 2026-12 に廃止した。`.onion` アドレスの分類と
//! 通信モード(`mode`: Standard / Relay のみ)は永続化データとの互換のため残す。
//! デスクトップ版クライアントの任意 Tor 接続(通常の clearnet ノードへ Arti 経由で
//! 接続する機能)は `ui/src-tauri/src/tor.rs` にあり、このクレートには依存を置かない。
//! `.onion` アドレスは分類だけ行い、接続はエンジン/CLI 側で明示的に拒否する。

pub mod addr;
pub mod mode;

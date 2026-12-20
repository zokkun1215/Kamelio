//! kamelio-net — ネットワークトランスポート層(概要書 §18 / §10)。
//!
//! メールボックスノードとのワイヤプロトコルと TCP トランスポートを実装する。
//!
//! ## プロトコルとメタデータについて
//!
//! 配送物はすべてエンドツーエンドで暗号化されており、ノードは平文を
//! 知らない。ただしネットワーク層のメタデータ(IP アドレス等)は
//! 平文 TCP では保護されない。Tor/onion トランスポートは 2026-12 に廃止し、
//! 現在は clearnet の TCP(およびブラウザ版向けの HTTPS 配信プロキシ)のみ。
//!
//! ## ワイヤ形式
//!
//! フレーム: `len u32be || payload`。payload は CBOR マップ:
//! リクエスト `{ "op": text, ...パラメータ }`、
//! レスポンス `{ "ok": bool, "err": text(optional), ...結果 }`。

pub mod client;
pub mod http;
pub mod protocol;
pub mod server;
pub mod space;

pub use client::{BoxedNodeClient, IoStream, NodeClient};
pub use server::{reindex_restored_posts, HttpOptions, IoTimeout, NoTimeout, NodeServer};

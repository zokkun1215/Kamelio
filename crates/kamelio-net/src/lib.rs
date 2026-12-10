//! kamelio-net — ネットワークトランスポート層(概要書 §18 / §10)。
//!
//! メールボックスノードとのワイヤプロトコルと TCP トランスポートを実装する。
//!
//! ## プロトコルとメタデータについて
//!
//! 配送物はすべてエンドツーエンドで暗号化されており、ノードは平文を
//! 知らない。ただしネットワーク層のメタデータ(IP アドレス等)は
//! 平文 TCP では保護されない。本番では概要書 §10 に従い Tor 経由とする。
//! このクレートはトランスポートの差し替えが可能なよう、ワイヤ形式と
//! ノードロジックを分離している(TCP 実装は検証と非 Tor 環境用)。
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

pub use client::{BoxedNodeClient, IoStream, NodeClient};
pub use server::{reindex_restored_posts, HttpOptions, IoTimeout, NoTimeout, NodeServer};

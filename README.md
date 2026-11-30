# kamelio

**Privacy is yours.**
**あなたのアカウント。あなたのデータ。あなたの自由。**

kamelio は、特定の企業や運営者に依存せず、利用者どうしが直接つながる分散型 P2P SNS です。
投稿・タイムライン・フォロー・返信・DM・グループチャットなど、一般的な SNS と同じ操作感を提供しながら、通信内容・アカウントの管理権・個人データを利用者自身が管理することを目指します。

> **注意**: 本リポジトリは開発初期段階です。仕様は [docs/overview.md](docs/overview.md)（概要書 v2.0）を正本とします。実装済み: 暗号プリミティブ層、Deterministic CBOR、鍵階層・リカバリーフレーズ・Vault、署名オブジェクト(端末リスト/プロフィール/公開投稿/撤回/端末リンク/ローテーション)、KIKA v1 初回鍵合意と Double Ratchet セッション、添付ファイル暗号化、メールボックスノードの保管・認証ロジック(すべてユニットテストつき)。ネットワーク/トランスポート層・アプリケーション層・UI は未実装です。実運用には使用できません。

## リポジトリ構成

```
docs/               概要書・プロトコル仕様・設計決定記録(ADR)
crates/
  kamelio-cbor      Deterministic CBOR コーデック（署名対象の正規化エンコード）
  kamelio-crypto    暗号プリミティブ（Camellia-256/GCM, HKDF, X25519, Ed25519, ML-KEM, ML-DSA 等）
  kamelio-core      アカウント・鍵階層・プレキー・リカバリーフレーズ・Vault・署名オブジェクト
  kamelio-session   初回鍵合意（KIKA v1）とセッション（Double Ratchet 部）
  kamelio-delivery  配送層（メールボックスノードの保管・認証ロジック）
```

## ビルドとテスト

```
cargo build
cargo test --workspace
```

## ドキュメント

- [docs/overview.md](docs/overview.md) — kamelio 概要書 v2.0（設計の正本）
- [docs/spec/crypto-suite.md](docs/spec/crypto-suite.md) — 暗号スイート v1
- [docs/spec/data-format.md](docs/spec/data-format.md) — Deterministic CBOR と署名オブジェクト形式
- [docs/spec/key-hierarchy.md](docs/spec/key-hierarchy.md) — 鍵階層・リカバリー・プレキー
- [docs/spec/session.md](docs/spec/session.md) — KIKA v1 + Double Ratchet
- [docs/spec/mailbox.md](docs/spec/mailbox.md) — 端末別メールボックス認証
- [docs/adr/](docs/adr/) — 設計決定記録

## ライセンス

AGPL-3.0 を第一候補としています。採用ライブラリのライセンスとの互換性を確認のうえ、公開前に正式決定します（概要書 §27.2）。

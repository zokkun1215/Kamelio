# ADR 0001: Camellia-256/GCM の実装バックエンド選定

- ステータス: 採用済み
- 日付: 2025-01(実装時)
- 対象: `kamelio-crypto` の AEAD 実装

## コンテキスト

概要書 §12 の暗号スイート v1 は AEAD に Camellia-256/GCM(96 bit ノンス、
128 bit タグ)を要求する。しかし RustCrypto エコシステムでは:

1. crates.io の `gcm` クレート名は、RustCrypto の GCM 実装ではなく
   無関係な Google Cloud Messaging クライアント(2015 年、バージョン 0.2.x)
   が占有している
2. RustCrypto の GCM 実装は `aes-gcm` クレートに内包されており、
   独立した `gcm` クレートとしては公開されていない
3. Camellia ブロック暗号自体は `camellia` クレート(0.2.x)が存在する

## 決定

`aes-gcm` クレートが公開している汎用型

```rust
aes_gcm::AesGcm<Cipher, NonceSize, TagSize = U16>
```

を `AesGcm<Camellia256, U12>` としてインスタンス化し、Camellia-256/GCM とする。

## 根拠

- `aes-gcm` の GCM 実装は NCC Group の監査を受けたコードパスであり、
  ブロック暗号に対してジェネリックに公開されている。AES 以外の
  128 bit ブロック暗号でインスタンス化しても、GCM としての
  安全性証明の構造はブロック暗号を置換しても保たれる
  (GCM の安全性はブロック暗号の PRP 安全性に帰着する)
- GHASH・カウンタ操作・タグ検証(定数時間)などの critical な部分は
  すべて監査済みの共通コードを通る。Camellia 固有なのはブロック暗号
  プリミティブのみ
- 自前で GCM を実装する選択肢は、認証暗号の実装ミスリスク
  (特に GHASH の定数時間性とタグ比較)を考えると論外

## 検証

- RFC 3713 の Camellia-256 既知解答テスト(key `0123...eeff`、
  plaintext `0123456789abcdeffedcba9876543210` → ciphertext
  `9acc237dff16d76c20ef7c919e3a7509`)でブロック暗号プリミティブを検証
- GCM のラウンドトリップ・改ざん検出・AAD 束縛をユニットテストで検証

## 注意点

- Camellia-256/GCM は標準化された cipher suite としては珍しい
  (TLS 等では Camellia-CBC か AES-GCM が一般的)。これは概要書 §12 の
  意図的な設計判断であり、相互運用性よりもアルゴリズム多様性
  (AES への集中リスクの回避)を取ったものと解釈している
- 将来、CryptoNight 側で Camellia-GCM 専用クレートが出た場合は移行を検討する

## 却下した代替案

| 案 | 却下理由 |
|----|---------|
| `gcm` クレート使用 | 無関係な Google Cloud Messaging クライアント |
| GCM の自前実装 | 認証暗号の実装ミスリスクが高すぎる |
| AES-256-GCM への変更 | 概要書のスイート定義からの逸脱。判断は仕様側で行うべき |
| camellia + 独自 CCM/CTR+HMAC | スイート定義(GCM)からの逸脱 |

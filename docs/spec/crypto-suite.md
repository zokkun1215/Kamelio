# kamelio 暗号スイート v1

概要書 §12 に対応。スイート ID は `1`(`0x0001`)。

## 構成

| 用途 | アルゴリズム | 実装 |
|------|-------------|------|
| AEAD | Camellia-256/GCM(96 bit ノンス、128 bit タグ) | `aes-gcm` クレートの汎用 GCM を Camellia-256 でインスタンス化(ADR 0001) |
| 鍵交換 | X25519 | `x25519-dalek` v3 |
| 耐量子 KEM | ML-KEM-1024(FIPS 203) | `ml-kem` クレート |
| 署名 | Ed25519 + ML-DSA のハイブリッド | `ed25519-dalek` v3 + `ml-dsa` クレート |
| ハッシュ | SHA-256 | `sha2` |
| KDF | HKDF-SHA-256 | `hkdf` |
| MAC | HMAC-SHA-256 | `hmac` |
| パスワード KDF | Argon2id | `argon2` |

## ハイブリッド署名(§14.5)

Ed25519 と ML-DSA の**両方**の検証を必須とする AND モード。
署名入力は `label || 0x00 || body`。`label` はオブジェクト種別文字列で、
`0x00` 区切りによりラベルと本体の境界のあいまいさを排除する。

- アカウント ID = `SHA-256(encode(ハイブリッド検証鍵))`(32 バイト)
- 端末 ID = アカウント ID 計算と同じ値の先頭 16 バイト(端末検証鍵で計算)

## 用途別鍵導出(§12.3)

すべて HKDF-SHA-256 で、ドメインラベルにより分離する。
`info = len(domain)16be || domain || context` として境界を明確にする。

| ドメイン | 用途 |
|---------|------|
| `kamelio-msg-key-v1` | メッセージ暗号鍵(ラチェット/グループ) |
| `kamelio-header-key-v1` | ヘッダー暗号鍵(鍵導出のみ。ワイヤ形式への適用は将来作業) |
| `kamelio-next-header-key-v1` | 次ヘッダー暗号鍵(同上) |
| `kamelio-attachment-key-v1` | 添付ファイル鍵 |
| `kamelio-database-key-v1` | データベース鍵(現行では未使用の予約) |
| `kamelio-backup-key-v1` | バックアップ鍵(現行では未使用の予約) |
| `kamelio-mailbox-auth-key-v1` | メールボックス認証鍵(現行では未使用の予約。端末別マスターは `kamelio-mailbox-cap-*` を使う) |
| `kamelio-ratchet-root-v1` / `kamelio-ratchet-chain-v1` | ラチェットのルート/チェーン鍵 |
| `kamelio-chain-step-v1` | 対称ラチェットのチェーン前進 |
| `kamelio-message-expand-v1` | メッセージ鍵から AEAD 鍵(32B)とノンス(12B)を展開 |
| `kamelio-kika-init-v1` | 初回鍵合意の鍵統合 |
| `kamelio-vault-write-key-v1` | Vault 書き込みごとの鍵 |
| `kamelio-recovery-root-v1` | リカバリーフレーズからのルート鍵 |
| `kamelio-mailbox-cap-{read,ack,delete}-v1` | メールボックス権限分離 |
| `kamelio-sk-msgkey-v1` | グループ Sender Keys のメッセージ鍵 |
| `kamelio-link-channel-v1` | 端末リンクのチャネル鍵 |
| `kamelio-link-mailbox-v1` / `kamelio-link-rendezvous-v2` | 端末リンクのランデブー・メールボックス鍵 |
| `kamelio-space-key-wrap-v1` / `kamelio-space-link-key-wrap-v1` | 音声スペースのルーム鍵ラップ(端末宛て / 共有 URL 用) |

これ以外のラベル(`kamelio-kika-transcript-v1`、`kamelio-mailbox-proof-v2` など)は
HKDF ではなく署名・MAC・検証コードのドメイン分離に使う。署名ラベルの全体は
[data-format.md](data-format.md) を参照。

## ノンス管理(§12.4)

- セッション: メッセージ鍵はメッセージごとに一意。AEAD ノンスは
  メッセージ鍵から HKDF で決定的に導出するため、同一鍵でのノンス再利用は
  構造上発生しない。
- Vault: パスワード由来のマスター鍵は書き込み間で不変なので、書き込みごとに
  ランダムな `write_salt`(16 バイト)を生成して**鍵を一意に**する。
  ノンスの一意性を乱数だけに依存しない。

## X25519 の安全性

非 contributory(全ゼロ)の共有秘密は拒否する
(`SharedSecret::was_contributory` 検査)。小位数点攻撃への対処。

## ML-KEM の取り扱い

- カプセル化鍵のデコード時に FIPS 203 の鍵検証を行う。
- デカプセル化は暗黙拒否(implicit rejection)であり、不正な暗号文でも
  失敗しない。認証は上位プロトコル(AEAD)で行う。

## Argon2id パラメータ(既定)

| パラメータ | 値 |
|-----------|-----|
| m_cost | 64 MiB |
| t_cost | 3 |
| p_cost | 1 |
| salt | 16 バイト乱数 |

Vault フォーマットはヘッダーにパラメータを格納するが、弱い値への
書き換え(ダウングレード)は下限(m ≥ 1 MiB, t ≥ 1, p ≥ 1)で拒否する。
同時に、改ざんされた Vault で巨大な KDF を走らせるメモリ・CPU DoS を防ぐため、
上限(m ≤ 2 GiB, t ≤ 32, p ≤ 16)でも拒否する(認証タグの検証より前に検査する)。

## スイートのバージョニング(§12.2)

すべての署名オブジェクトエンベロープと Vault ヘッダーは `suite` フィールドを
持ち、未知のスイート ID は拒否する。ダウングレードを防止するため、
受信側は自分が理解するスイート以外を受理しない。

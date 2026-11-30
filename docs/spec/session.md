# kamelio セッション — KIKA v1 + Double Ratchet

概要書 §15 / §16 に対応。実装: `kamelio-session` クレート。

## KIKA v1(初回鍵合意)

PQXDH 型のハイブリッド構成。X25519 の DH 群と ML-KEM-1024 の共有秘密を
HKDF で統合し、**どちらか一方の方式が残っていれば秘密性が保たれる**。

```
DH1 = DH(IK_A, SPK_B)    DH2 = DH(EK_A, IK_B)
DH3 = DH(EK_A, SPK_B)    DH4 = DH(EK_A, OPK_B)   ※OPK 使用時
SS1 = KEM(PQSPK_B)       SS2 = KEM(PQOPK_B)      ※PQOPK 使用時

SK = HKDF(None, F || DH1 || DH2 || DH3 || [DH4] || SS1 || [SS2],
          domain = "kamelio-kika-init-v1",
          context = transcript_hash)
```

- `F` は 32 バイトの 0xFF(X3DH 由来のプレフィックス)
- `transcript_hash` は全公開入力(IK_A, IK_B, EK_A, 各プレキー id と
  公開鍵)を Deterministic CBOR で正規化したものの SHA-256。
  中間者がバンドルを差し替えると鍵が不一致になり、AEAD 復号が失敗する

### ワンタイムプレキー

- OPK/PQOPK があれば使用し、ワンタイム性を加える
- 使用済み秘密鍵は `PrekeySecrets::take_*` で取り出し時に除去される
- OPK なしでも鍵合意は成立する(ワンタイム性は失われる、§16.4)

## Double Ratchet(§15)

Signal の Double Ratchet 構成。

- ルート鍵 = KIKA の SK
- 相手の初期ラチェット公開鍵 = SPK_B(Signal 方式)
- DH ラチェット: 相手の新しいラチェット公開鍵の受信ごとに
  自分の鍵を更新し、ルート鍵と送受信チェーンを再導出する
  (`ratchet_root_and_chain`、ドメイン `kamelio-ratchet-{root,chain}-v1`)
- 対称ラチェット: チェーンの前進(`kamelio-chain-step-v1`)とメッセージ鍵
  (`kamelio-msg-key-v1`)は別ドメインで導出する
- セッションコンテキストとして transcript_hash を HKDF context に使い、
  セッション間の鍵分離を多層化する

### メッセージ鍵とノンス

メッセージ鍵から HKDF(`kamelio-message-expand-v1`)で 44 バイトを展開し、
先頭 32 バイトを AEAD 鍵、残り 12 バイトをノンスとする。
メッセージ鍵はメッセージごとに一意なので、ノンスの一意性は鍵の一意性に
由来する(§12.4)。

### 順序外配送

- スキップしたメッセージ鍵は `(ラチェット公開鍵, n)` で索引して保持
- 上限: 1 チェーン 512 メッセージ先まで、総数 2048。超過は拒否
  (メモリ枯渇 DoS 対策)
- 復号失敗時は受信チェーンを進めない(状態の一貫性)

### ヘッダー認証

ヘッダー(dh, pn, n)は AEAD の AAD。書き換えは復号失敗として検出される。

## 現行スコープと将来作業

- DH ラチェットは X25519。継続的な耐量子ラチェット(SPQR 型)は
  将来のスイートで導入する。現行は KIKA の時点で ML-KEM の共有秘密を
  ルート鍵に混ぜ込むことで、初期合意時点の耐量子性を確保する方針
- ヘッダー暗号化(メタデータ保護)の鍵導出は用意済み(`header_key` /
  `next_header_key`)だが、ワイヤ形式への適用は将来作業
- グループセッション(§15 の MLS 参照箇所)は未実装

## セッション確立シーケンス

```
Alice                                  Bob
  | 1. バンドル検証(§16.2)              |
  | 2. Session::initiate               |
  | 3. encrypt + InitialMessage::wrap  |
  |----------------------------------->|
  |     4. Session::respond            | (KIKA 再構成 + ラチェット初期化
  |                                    |  + 最初のメッセージ復号を一括)
  | 5. 以降は encrypt/decrypt のみ     |
```

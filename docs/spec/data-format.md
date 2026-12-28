# kamelio データ形式 — Deterministic CBOR プロファイル

概要書 §12.6 に対応。実装: `kamelio-cbor` クレート。

## エンコード規則

- 整数は最短形式でエンコードする
- 不定長(indefinite length)は使用しない
- マップのキーはテキスト文字列のみ。キーはカノニカル順
  (まずバイト長、次にバイト列の辞書順)で並べる
- 浮動小数点数・タグ・simple value は使用しない
- 負整数は `i128` 演算でエンコードし、`i64::MIN` でのオーバーフローを避ける

`Value::map` は構築時にカノニカル順へ整列するため、同値判定は挿入順に
依存しない。

## デコードの拒否規則(厳格デコーダ)

以下はすべて拒否する:

1. 不定長の文字列・配列・マップ
2. 非最短形式の整数
3. 重複キー
4. テキスト以外のマップキー
5. 不正な UTF-8
6. 浮動小数点数・タグ・simple value
7. トップレベル後の trailing bytes

加えて以下のリソース制限:

- ネスト深度: 最大 64
- 入力サイズ: 最大 4 MiB

## 署名オブジェクトエンベロープ

単一の CBOR ドキュメント:

```
{
  "v": 1,              ; エンベロープ形式バージョン
  "suite": 1,          ; 暗号スイート ID
  "signer": bytes(32), ; 署名者の key_id
  "sig": bytes,        ; ハイブリッド署名(ed25519 64B || ml-dsa-65 3309B = 3373B)
  "body": {...}        ; ペイロード固有の本体
}
```

署名入力は `label || 0x00 || encode(body)`。
`label` はオブジェクト種別(§12.6):

| ラベル | オブジェクト |
|--------|-------------|
| `kamelio-device-list-v1` | 端末リスト |
| `kamelio-public-post-v1` | 公開投稿 |
| `kamelio-key-rotation-v1` | ルート鍵ローテーション |
| `kamelio-prekey-bundle-v1` | プレキー束 |
| `kamelio-spk-v1` / `kamelio-pqspk-v1` | プレキー個別署名 |
| ほか | profile, mailbox-list, device-link, message-revoke 等 |

決定的エンコードなので、デコードした body を再エンコードすれば署名時と
同一のバイト列が得られ、検証が成立する。

## 版管理(§17)

- `version` は単調増加。巻き戻し(受信 < 受理済み)は拒否
- 同一 `version` で内容ハッシュが異なれば競合として警告
- 同一 `version` 同一内容は冪等に受理

## セッションメッセージ形式

ラチェット付きメッセージ:

```
{ "v": 1, "h": bytes(header_cbor), "c": bytes(ciphertext) }
```

ヘッダー: `{ "v": 1, "dh": bytes(32), "pn": uint, "n": uint }`。
ヘッダーは AEAD の AAD として認証される。

初期メッセージ(PrekeyMessage 相当):

```
{ "v": 1, "kika": bytes(kika_msg), "inner": bytes(最初のラチェット付きメッセージ) }
```

KIKA メッセージ(v2): `{ v: 2, ik_a, ek_a, spk_id, pqspk_id, pqspk_ct(1568B),
[opk_id], [pqopk_id], [pqopk_ct], sender_vk, sender_sig }`。v1 は拒否する。

## Vault ファイル形式

```
magic "KMLVLT01" (8 bytes)
header_len u32be
header_cbor   ; { v, suite, kdf{algo,m,t,p,salt}, write_salt(16B), nonce(12B) }
ciphertext    ; Camellia-256/GCM(aad = header_cbor)
```

ヘッダーは AAD として認証されるため、パラメータ改ざんは検出される。
ペイロード上限は 16 MiB。

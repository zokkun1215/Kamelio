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
- 入力サイズ: 既定 4 MiB(CBOR デコーダの既定上限。プロトコルフレームは別に 2 MiB 上限)
- 値ノード予算(値・配列要素・マップのキー/値を数える。平坦な配列によるメモリ増幅対策):
  - 未信頼入力(ネットワークなど): 入力 1 バイトあたり 1/8 ノード、最低 128 ノード。
    `decode` / `decode_with_limits` / `decode_secret_strict_with_limits` が使う
  - 信頼できる入力(Vault・アプリデータ・ローカル状態のスナップショット): 入力 1 バイトあたり
    1/2 ノード、最低 1024 ノード。`decode_secret_with_limits` / `decode_trusted_with_limits` が使う
  - ネットワークプロトコルの CBOR は必ず未信頼用の厳格デコーダ
    (`decode_with_limits` または `decode_secret_strict_with_limits`)を使うこと
- Vault の中身(アプリデータ・エンベロープ)は 16 MiB 上限でデコードする
- 秘密情報の値ツリーは `Zeroizing` で保持し、デコード途中で失敗した
  部分ツリーも破棄時にゼロ化する(`decode_secret_with_limits` /
  `decode_secret_strict_with_limits`)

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

| ラベル | オブジェクト | 署名鍵 |
|--------|-------------|--------|
| `kamelio-profile-v1` | 公開プロフィール | ルート鍵 |
| `kamelio-profile-ext-v1` | プロフィール拡張(ヘッダー・固定投稿・公開フォロー一覧・運営ノード) | ルート鍵 |
| `kamelio-device-list-v1` | 端末リスト | ルート鍵 |
| `kamelio-mailbox-list-v1` | 預け先リスト | ルート鍵 |
| `kamelio-public-post-v1` | 公開投稿 | 端末鍵 |
| `kamelio-mod-list-v1` | 共有モデレーションリスト | ルート鍵 |
| `kamelio-mod-flag-v1` | モデレーションフラグ | 端末鍵 |
| `kamelio-device-link-v1` | 端末リンク | 端末鍵 |
| `kamelio-key-rotation-v1` | ルート鍵ローテーション | 旧ルート鍵 |
| `kamelio-prekey-bundle-v1` | プレキー束 | 端末鍵 |
| `kamelio-spk-v1` / `kamelio-pqspk-v1` | プレキー個別署名 | 端末鍵 |
| `kamelio-message-revoke-v1` | メッセージ撤回要求 | 端末鍵 |

このほか、ハイブリッド署名のラベルとして KIKA トランスクリプト署名
`kamelio-kika-transcript-v1`、音声スペースのルーム鍵ラップ署名
`kamelio-space-key-wrap-sig-v1` がある。

決定的エンコードなので、デコードした body を再エンコードすれば署名時と
同一のバイト列が得られ、検証が成立する。未知の body キーは表示時に無視するが、
再エンコードの署名入力を変えないよう `extra_fields` に保持する(公開投稿の
`poll` のように意味的に無効な既知キーも生値を保持する)。

## 版管理(§17)

- `version` は単調増加。巻き戻し(受信 < 受理済み)は拒否
- 同一 `version` で内容ハッシュが異なれば競合として警告
- 同一 `version` 同一内容は冪等に受理
- ノードのオブジェクト保管(`put_object` / `put_immutable`)では、同一内容の
  再 put は版を上げず期限の延長として扱う。公開投稿は版 0 を拒否し、版 2 以上は
  著者が署名した削除投稿(`dl:`)を確かめた削除マーカーだけを受理する
  (版はノードが決める)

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
[opk_id], [pqopk_id, pqopk_ct], sender_vk, sender_sig }`。v1 は拒否する。
`pqopk_id` と `pqopk_ct` は対で現れ、片方だけの形式は不正として拒否する。
トランスクリプトには `sender_vk`・スイート ID・`kika_version` を含め、
`sender_sig` はそのトランスクリプトハッシュへの端末鍵ハイブリッド署名。

## Vault ファイル形式

```
magic "KMLVLT01" (8 bytes)
header_len u32be
header_cbor   ; { v, suite, kdf{algo,m,t,p,salt}, write_salt(16B), nonce(12B) }
ciphertext    ; Camellia-256/GCM(aad = header_cbor)
```

ヘッダーは AAD として認証されるため、パラメータ改ざんは検出される。
`header_len` は 1〜4096 バイト、ペイロード(暗号文)上限は 16 MiB + 16 バイトの
タグ。KDF パラメータは認証前の Argon2id 実行を防ぐため、下限(1 MiB / 1 / 1)と
上限(2 GiB / 32 / 16)を先に検査する。

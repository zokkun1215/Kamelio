# kamelio メールボックス認証

概要書 §18.4 に対応。実装: `kamelio-core` の `mailbox` モジュール。

## 設計の要点

従来の「全端末共通のメールボックス認証マスター秘密」は採用しない。
端末ごとに独立したマスター秘密(32 バイト、端末生成時に CSPRNG で生成)を持ち、
用途ごとの鍵は HKDF で分離する。

```
端末のメールボックスマスター秘密
   ├── Read Capability
   ├── Ack Capability
   └── Delete Capability
```

## ケイパビリティ鍵の導出

```
cap_key = HKDF(master,
               domain = "kamelio-mailbox-cap-{read|ack|delete}-v1",
               context = len(node_id)16be || node_id || mailbox_id)
```

- 預け先(`node_id`)とメールボックス ID に束縛されるため、1 つのノードの
  鍵が漏れても他の預け先には使えない
- 操作ごとにドメインが異なるため、read の鍵で delete はできない

## 操作証明

証明 v2(要求パラメータの束縛):

```
proof = HMAC-SHA-256(cap_key,
    "kamelio-mailbox-proof-v2" || 0x00 ||
    len(mailbox_id)32be || mailbox_id ||
    op_tag || 0x00 ||
    len(challenge)32be || challenge ||
    expiry64be ||
    params_digest)

params_digest = SHA-256("kamelio-mailbox-proof-params-v2" || 0x00 ||
    op_tag || 0x00 || params)
```

| 要求 | op_tag | 証明に使う鍵 | params |
|------|--------|--------------|--------|
| 取得(Fetch) | `read` | read | (なし) |
| 受領確認(Ack) | `ack` | ack | 件数 64be ‖ 対象 id 列(送信順) |
| 削除(Delete) | `delete` | delete | 件数 64be ‖ 対象 id 列(送信順) |
| 鍵上書き(Register) | `register-overwrite` | **旧** delete | 新 read ‖ 新 ack ‖ 新 delete |

- `challenge` はノードが発行する使い捨て値。ノードは発行時に保存せず、
  `nonce(16) || HMAC(ノード鍵, "kamelio-node-challenge-v1" || 0x00 || nonce || expiry(64be))[..16]` で自己検証する
  (大量発行で正規の未使用チャレンジが失効しない)。使い捨てはメールボックス
  ごとの使用済み記録で強制し、記録は証明の検証に成功したときだけ追加する
  (第三者が記録を押し流して捕獲済みの証明を再利用できない)
- ノードは受領確認されないエンベロープを次回以降の取得で後回しにする
  (返却が古い順)。一時的に処理できないものを残しても新着の取得を塞がない
- `expiry` は証明の有効期限(エポック秒)。ノードは期限切れを拒否する
- 検証は定数時間比較(`verify_hmac_sha256`)
- v1 は要求パラメータを束縛しておらず、平文経路上の攻撃者が
  (1) 正規の上書き登録の新ケイパビリティを差し替える、(2) 横取りした
  削除要求の証明で上書き登録する、(3) 受領確認の対象 id を差し替えて
  未取得メッセージを消す、ことができた。v2 でいずれも証明不一致になる
  (v1 のノード・クライアントとは互換性がない。ワイヤのフィールドは同一)

## 脅威への対応

| 脅威 | 対策 |
|------|------|
| 証明の別操作への流用 | op_tag への束縛 + 鍵のドメイン分離 |
| 要求内容の差し替え(対象 id・新ケイパビリティ) | params_digest への束縛(v2) |
| リプレイ | ノード発行チャレンジ + expiry |
| ノード間の横流し | node_id / mailbox_id への束縛 |
| 端末失効時の全書き換え | 端末別マスターのため影響はその端末のみ |
| タイミング攻撃 | 定数時間比較 |

## 配送層・ネットワーク層との対応

- 実際の配送プロトコル(Register / Deposit / Fetch / Ack / Delete)、チャレンジ発行、
  使用済みチャレンジの記録は `kamelio-delivery` と `kamelio-net` で実装済み
- メールボックス・暗号文・公開オブジェクトは `--state` の追記型ジャーナルに永続化する
  (`kamelio_delivery::journal`)。**チャレンジ MAC 鍵と使用済みチャレンジ記録は保存しない** —
  鍵は起動ごとに新規生成するため再起動前の証明はすべて無効(リプレイ不可)で、
  記録の周期保存がクラッシュで抜けるリプレイ窓も作らない
- 複数預け先への冗長配送と重複排除(§7.2)はクライアント層(`kamelio-client` / アプリエンジン)が担う

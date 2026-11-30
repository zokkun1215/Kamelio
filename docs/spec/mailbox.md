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

```
proof = HMAC-SHA-256(cap_key,
    "kamelio-mailbox-proof-v1" || 0x00 ||
    len(mailbox_id)16be || mailbox_id ||
    op_tag || 0x00 ||
    len(challenge)16be || challenge ||
    expiry64be)
```

- `challenge` はノードが発行する使い捨て乱数。リプレイを防ぐ
- `expiry` は証明の有効期限(エポック秒)。ノードは期限切れを拒否する
- 検証は定数時間比較(`verify_hmac_sha256`)

## 脅威への対応

| 脅威 | 対策 |
|------|------|
| 証明の別操作への流用 | op_tag への束縛 + 鍵のドメイン分離 |
| リプレイ | ノード発行チャレンジ + expiry |
| ノード間の横流し | node_id / mailbox_id への束縛 |
| 端末失効時の全書き換え | 端末別マスターのため影響はその端末のみ |
| タイミング攻撃 | 定数時間比較 |

## 未実装の部分

- ノードとの実際の配送プロトコル(§18 全体)、メールボックス ID の発行、
  チャレンジ発行の手続きはネットワーク層の実装とともに将来作業
- 複数預け先への重複排除(§7.2)は配送層の責務

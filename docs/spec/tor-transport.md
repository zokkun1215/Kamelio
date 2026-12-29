# kamelio Tor トランスポート仕様(kamelio-tor)

> **廃止済み(2026-12)**: onion(Tor)はサーバー志向への転換に伴い廃止しました。
> `tor.rs` / `policy.rs` と Arti 依存は削除済みで、`kamelio-tor` には
> `addr`(アドレス分類)と `mode`(Standard / Relay のみ)が残っています。
> 本書は当時の設計記録です。
>
> 現在の Tor 機能は、**デスクトップ版クライアントの任意の Tor 接続**
> (`ui/src-tauri/src/tor.rs`、Arti 0.49)だけです。サーバー側の onion 公開・
> `.onion` ノード・ノード向け PEX の onion 対応は廃止し、デスクトップ版は
> 通常の clearnet ノードへの接続だけを Tor 経由にできます(Web 版・Android 版は
> Tor 非対応)。詳細は `AGENTS.md` の「デスクトップ版の任意 Tor 接続」を参照。

概要書 §5 / §6 / §10 の実装仕様。

## 1. 構成

```
kamelio-tor
├── mode.rs    通信モード(§5): Standard / Relay / Onion / Strict
├── addr.rs    ノードアドレス: clearnet IP / .onion の型区別
├── policy.rs  接続ポリシー: モード×アドレス→接続可否(純粋ロジック)
└── tor.rs     内蔵 Arti 統合(feature "arti" のみ)
```

ポリシー判定は Tor 実装に依存しない純粋ロジックで、全パターンを
ユニットテストする。arti 統合は feature ゲートで、依存が要らない
ビルド(サーバーノード等)では無効化できる。

## 2. モード別接続マトリクス(§5)

| モード | clearnet 宛て | .onion 宛て | Tor 不可時 |
|---|---|---|---|
| Standard | 直接接続 | Tor 経由 | clearnet は継続可 |
| Relay | ノード経由で接続 | Tor 経由 | clearnet は継続可 |
| Onion | **拒否**(OnionRequired) | Tor 経由 | **通信停止**(TorUnavailable) |
| Strict | **拒否**(ClearnetForbidden) | 許可リストのみ Tor 経由 | **通信停止** |

§5.3/§5.4 のフェイルクローズ: Tor が必要なのに使えない場合、
clearnet へのフォールバック経路は存在しない。`connect_decision` が
`TorUnavailable` を返し、呼び出し側は通信を停止する。

## 3. アドレス正規化

- 接続先は IP リテラルまたは `.onion` に限定する。ホスト名は
  アドレス型に入らない(§6.3: Tor モードで通常 DNS を使わないため、
  配布時点で正規化済みである前提)。
- v3 onion は 56 文字の base32 + `.onion` を形式検証する。
  チェックサム検証は Tor 接続時に行われる。

## 4. Arti 統合(§6.1)

- 専用 tokio ランタイムを `TorRuntime` 内部に持ち、同期 API に
  `Handle::block_on` でブリッジする。`TorStream` は
  `std::io::Read + Write` を実装し、`NodeClient::over_stream` に
  そのまま渡せる。
- 回路分離(§10): `connect_isolated(addr, account_id)` は
  アカウントごとに `isolated_client` をキャッシュし、同一アカウントの
  接続どうしのみ回路共有を許す。アカウント間では回路が混ざらない。
- ランタイムは接続ストリームより長く生存させること(Drop で停止)。

## 5. オニオンサービスの公開(ノード運用者向け)

`kamelio-node --onion <ニックネーム>`(feature `onion`)を使うと、内蔵 Arti の
`launch_onion_service` で直接 Tor オニオンサービスとして公開できます(アプリの
「このアプリをノードにする」も同じ仕組み)。サービス鍵は Arti のキーストアに
永続化され、再起動後も `.onion` アドレスが維持されます。

代替として、外部の `tor` デーモンで公開することもできます:

```
# torrc の例(kamelio-node は 127.0.0.1:9711 にバインド)
HiddenServiceDir /var/lib/tor/kamelio-node/
HiddenServicePort 9711 127.0.0.1:9711
```

公開された `.onion` アドレスを、ノードのアドレスとしてプロフィールの
destinations(§7.2)やコンタクトカードに載せる。アドレス文字列が
そのままメールボックス ID の導出入力(node_id)になるため、
clearnet と onion で別のメールボックスとして扱われる点に注意
(同一ノードでも預け先は別物として登録する運用)。

## 6. CLI での利用

```
KAMELIO_MODE=onion kamelio fetch bob.vault pass <addr>
KAMELIO_MODE=strict KAMELIO_ALLOWLIST=xxx.onion kamelio send ...
```

Tor 必要時は自動でブートストラップする(初回 30〜60 秒)。

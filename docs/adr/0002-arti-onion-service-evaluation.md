# ADR 0002: Arti 0.48 の評価とオニオンサービス対応の判断

## 状態

採用(2026-12) — ただしサービス側の判断は後に覆っている。`tor-hsservice` の
experimental 指定は残るが、実際に組み込んで運用してみると安定して動いたため、
`kamelio-node --onion` とアプリ埋め込みノードの両方で arti のオニオンサービスを
採用した(2026-12)。クライアント側の評価は現在も有効。

## 背景

概要書 §6.1 は「Artiの機能範囲・API安定性・Onion Service対応状況はリリースごとに検証します」と要求している。kamelio-tor クレートの導入にあたり、arti-client 0.48.0 を検証した。

## 検証結果(arti-client 0.48.0)

### クライアント側(Tor 経由で接続) — 採用可

- `TorClient::create_bootstrapped` + `connect` は安定しており、
  `DataStream` は tokio/futures の AsyncRead/AsyncWrite を実装する。
- `isolated_client` による回路分離(§10「回路・接続先の分離」)が
  利用可能で、アカウント間の出口 IP 相関を防げる。
- ブリッジ設定(§6.4)は `BridgesConfig` として存在する
  (PT は `pt-client` feature、外部バイナリが必要)。

### サービス側(オニオンサービスのホスト) — 実験的、組み込みは見送り

- onion service のホスト側は `tor-hsservice` クレートで
  `onion-service-service` feature の下に存在するが、0.48 時点で
  `experimental` フラグつきであり、API は semver 安定性の対象外。
- メールボックスノードをオニオンサービスとして公開する手段として、
  組み込み実装ではなく **運用者が tor デーモンまたは arti バイナリで
  ノードの TCP ポートを onion service として公開する** デプロイを
  推奨パスとする。kamelio-node は 127.0.0.1 にバインドし、
  onion service の公開は既存の Tor エコシステムに委ねる。
- arti の onion-service API が安定化した時点で組み込みを再検討する。

## 依存上の注意(Windows)

- arti の状態保存は rusqlite/sqlite を使う。Windows にはシステムの
  sqlite3.lib がないため、`libsqlite3-sys` の `bundled` feature で
  C ソースからビルドする。
- rustls 0.23 は CryptoProvider の自動判定に失敗し panic する環境が
  あるため、`ring` プロバイダを bootstrap 時に明示インストールする。

## 既知の制限(arti-client ドキュメントより)

- arti はコンセンサスで obsolete と判断されると `exit(1)` を呼ぶ
  可能性がある。長期運用では定期的なアップグレードが必要。
- API は 1.x 前で、リリースごとに破壊的変更がありうる。

## 結果

- クライアント側 Tor トランスポート: arti-client 0.48 で実装(kamelio-tor)。
- ノードのオニオン公開: tor デーモン/arti バイナリによる運用デプロイを
  ドキュメント化。組み込みは experimental 指定解除まで保留。

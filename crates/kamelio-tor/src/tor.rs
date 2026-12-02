//! 内蔵 Tor(Arti)統合(§6.1)。`arti` feature でのみコンパイルされる。
//!
//! 設計:
//! - Arti は async(tokio)。kamelio の通信層は同期なので、専用の
//!   tokio ランタイムを内部に持ち、`Handle::block_on` で同期 API に
//!   ブリッジする。ランタイムスレッド上からは絶対に block_on しない
//!   (このモジュールの公開 API はすべて呼び出しスレッドで実行される)。
//! - `TorStream` は `std::io::Read + Write` を実装し、そのまま
//!   `kamelio_net::NodeClient::over_stream` に渡せる。
//! - §10「回路の分離」: アカウントごとに `TorClient::isolated_client` を
//!   キャッシュし、同一アカウント内では回路を共有しつつ、
//!   アカウント間では回路が混ざらないようにする。
//!
//! 注意(arti-client のドキュメントより):
//! - Arti はコンセンサスにより obsolete と判断されると exit(1) を
//!   呼ぶ可能性がある。長期運用ではアップグレードが必要。
//! - ブートストラップには時間がかかる(初回は数十秒)。

use crate::addr::NodeAddr;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use arti_client::{HasKind, TorClient, TorClientConfig};
use tor_rtcompat::PreferredRuntime;

type ArtiClient = TorClient<PreferredRuntime>;

/// Tor 統合のエラー。
#[derive(Debug)]
pub enum TorError {
    /// Arti のブートストラップまたは接続に失敗。
    Arti(String),
    /// ストリーム I/O エラー。
    Io(std::io::Error),
}

impl std::fmt::Display for TorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TorError::Arti(m) => write!(f, "tor error: {m}"),
            TorError::Io(e) => write!(f, "tor stream io: {e}"),
        }
    }
}

impl std::error::Error for TorError {}

impl From<std::io::Error> for TorError {
    fn from(e: std::io::Error) -> Self {
        TorError::Io(e)
    }
}

pub type TorResult<T> = Result<T, TorError>;

/// 内蔵 Tor ランタイム。tokio ランタイムと Arti クライアントを保持する。
///
/// 生成は `TorRuntime::bootstrap` — Tor ネットワークへの接続確立まで
/// ブロックする(初回は数十秒かかりうる)。失敗した場合は通信を停止
/// するポリシー(§5.3 フェイルクローズ)を呼び出し側で適用すること。
pub struct TorRuntime {
    runtime: tokio::runtime::Runtime,
    client: Arc<ArtiClient>,
    /// アカウントごとの分離クライアント(§10)。キーは分離用 ID
    /// (アカウント ID 等)。`isolated_client` は作成ごとに新しい
    /// トークンを割り振るため、キャッシュしないと分離が効かない。
    isolated: Mutex<HashMap<[u8; 32], Arc<ArtiClient>>>,
}

const TOR_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const TOR_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl TorRuntime {
    /// 既定の設定で Tor をブートストラップする。
    pub fn bootstrap() -> TorResult<Self> {
        Self::bootstrap_with_config(TorClientConfig::default())
    }

    /// 設定を指定してブートストラップする。
    pub fn bootstrap_with_config(config: TorClientConfig) -> TorResult<Self> {
        // rustls 0.23: 複数の CryptoProvider が候補になりうる環境では
        // 自動判定で panic するため、ring を明示的にインストールする。
        // 既にインストール済みの場合は Err が返るが無視してよい。
        let _ = rustls::crypto::ring::default_provider().install_default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| TorError::Arti(format!("runtime build: {e}")))?;
        let client = runtime
            .block_on(async { TorClient::create_bootstrapped(config).await })
            .map_err(|e| TorError::Arti(sanitized("bootstrap", &e)))?;
        Ok(TorRuntime {
            runtime,
            client,
            isolated: Mutex::new(HashMap::new()),
        })
    }

    /// 指定アドレスへ Tor 経由で接続する。
    ///
    /// 返り値のストリームは `std::io::Read + Write` で、ブロッキング。
    /// 接続可否のポリシー判定は呼び出し側の責任(§5)。
    pub fn connect(&self, addr: &NodeAddr) -> TorResult<TorStream> {
        self.connect_via(Arc::clone(&self.client), addr)
    }

    /// アカウント分離した接続(§10「回路・接続先の分離」)。
    ///
    /// 同じ `isolation` ID どうしは回路を共有できるが、異なる ID や
    /// 分離なし接続とは回路を共有しない。アカウント ID を渡せば
    /// アカウント間の相関を出口 IP の一致から防げる。
    pub fn connect_isolated(&self, addr: &NodeAddr, isolation: &[u8; 32]) -> TorResult<TorStream> {
        let client = {
            let mut map = self
                .isolated
                .lock()
                .map_err(|_| TorError::Arti("isolation cache poisoned".into()))?;
            map.entry(*isolation)
                .or_insert_with(|| self.client.isolated_client())
                .clone()
        };
        self.connect_via(client, addr)
    }


    /// オニオンサービスを公開し、受信したストリームを `handler` に渡す(§10)。
    ///
    /// NAT の内側からでも公開できる(オニオンサービスは外向き接続だけで
    /// 成立する)うえ、ホスト側の IP は Tor 網に隠れる。戻り値は
    /// `xxxx.onion` のアドレス本体(ポートは含まない)。鍵は arti の
    /// キーストアに永続化されるため、同じデータディレクトリで起動する
    /// 限り再起動後もアドレスは変わらない。
    ///
    /// handler はブロッキングでよい — 各接続ごとに専用スレッドで呼ばれる。
    pub fn launch_onion_service<F>(&self, nickname: &str, handler: F) -> TorResult<String>
    where
        F: Fn(TorStream) + Send + Sync + 'static,
    {
        use tor_hsservice::{HsNickname, OnionServiceConfig};

        let nick = HsNickname::new(nickname.to_string())
            .map_err(|_| TorError::Arti("bad nickname".into()))?;
        let mut builder = OnionServiceConfig::builder();
        builder.nickname(nick);
        let config = builder
            .build()
            .map_err(|e| TorError::Arti(format!("onion config: {e}")))?;

        let launched = self
            .client
            .launch_onion_service(config)
            .map_err(|e| TorError::Arti(format!("launch onion service: {}", sanitized("launch", &e))))?;
        let Some((service, rend_stream)) = launched else {
            return Err(TorError::Arti("onion service disabled".into()));
        };
        let hsid = service
            .onion_address()
            .ok_or_else(|| TorError::Arti("no onion address".into()))?;
        use safelog::DisplayRedacted as _;
        let addr = hsid.display_unredacted().to_string();
        let addr = if addr.ends_with(".onion") {
            addr
        } else {
            format!("{addr}.onion")
        };

        // 受付ループ: rend 要求を accept して DataStream を得て、
        // 同期ラッパーに包んで専用スレッドのハンドラへ渡す。
        let handler = std::sync::Arc::new(handler);
        let handle = self.runtime.handle().clone();
        self.runtime.spawn(async move {
            use futures::StreamExt;
            // RunningOnionService はドロップするとサービスが停止する
            // (tor-hsservice の #[must_use] 契約)。受付ループの存続期間
            // いっぱい保持するため、ここにムーブして握り続ける。
            let _service = service;
        let mut rend_stream = Box::pin(rend_stream);
            while let Some(rend) = rend_stream.next().await {
                let Ok(mut requests) = rend.accept().await else {
                    continue;
                };
                let handle2 = handle.clone();
                let handler2 = std::sync::Arc::clone(&handler);
                // 各レンデヴー回路は独立に駆動する(1 回路に複数ストリームが来うる)。
                tokio::spawn(async move {
                    while let Some(req) = requests.next().await {
                        let Ok(data) = req
                            .accept(tor_cell::relaycell::msg::Connected::new_empty())
                            .await
                        else {
                            continue;
                        };
                        let ts = TorStream {
                            inner: std::sync::Arc::new(tokio::sync::Mutex::new(data)),
                            handle: handle2.clone(),
                        };
                        let h = std::sync::Arc::clone(&handler2);
                        // ハンドラ(ノードプロトコル)は同期ブロッキングなので専用スレッド。
                        std::thread::spawn(move || h(ts));
                    }
                });
            }
        });
        Ok(addr)
    }

    fn connect_via(&self, client: Arc<ArtiClient>, addr: &NodeAddr) -> TorResult<TorStream> {
        let host = addr.host().to_string();
        let port = addr.port();
        let stream = self
            .runtime
            .block_on(async move {
                tokio::time::timeout(TOR_CONNECT_TIMEOUT, client.connect((host.as_str(), port)))
                    .await
            })
            .map_err(|_| TorError::Arti("connect timed out".into()))?
            .map_err(|e| TorError::Arti(sanitized("connect", &e)))?;
        Ok(TorStream {
            inner: Arc::new(tokio::sync::Mutex::new(stream)),
            handle: self.runtime.handle().clone(),
        })
    }
}

/// arti のエラーを、接続先を含まない分類だけの文字列にする。
///
/// arti のエラーの `Debug`/`Display` は宛先ホスト・ポート・.onion アドレス
/// などを含みうる。Tor モードではエラー文言がログや標準エラーに出ても
/// 接続先と相関できないよう、エラー種別(`ErrorKind`)だけを残す。
fn sanitized<E: HasKind>(stage: &str, e: &E) -> String {
    format!("{stage} failed ({})", e.kind())
}

/// Tor 経由のストリームを `std::io::Read + Write` に適合させたもの。
///
/// 各操作は内部で `Handle::block_on` により async 操作を駆動する。
/// 呼び出し元がランタイムスレッドでないことが前提(アプリの通信
/// スレッドから使う)。
pub struct TorStream {
    inner: Arc<tokio::sync::Mutex<arti_client::DataStream>>,
    handle: tokio::runtime::Handle,
}

impl Read for TorStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let inner = Arc::clone(&self.inner);
        self.handle.block_on(async move {
            use tokio::io::AsyncReadExt;
            let mut guard = inner.lock().await;
            tokio::time::timeout(TOR_IO_TIMEOUT, guard.read(buf))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "tor read timed out")
                })?
        })
    }
}

impl Write for TorStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let inner = Arc::clone(&self.inner);
        // buf のライフタイムを async ブロック内に限定するためコピーする(秘密鍵送信時のゼロ化付き)。
        let data = zeroize::Zeroizing::new(buf.to_vec());
        let len = data.len();
        self.handle.block_on(async move {
            use tokio::io::AsyncWriteExt;
            let mut guard = inner.lock().await;
            tokio::time::timeout(TOR_IO_TIMEOUT, async {
                guard.write_all(&data).await?;
                guard.flush().await?;
                Ok::<usize, std::io::Error>(len)
            })
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "tor write timed out")
            })?
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let inner = Arc::clone(&self.inner);
        self.handle.block_on(async move {
            use tokio::io::AsyncWriteExt;
            let mut guard = inner.lock().await;
            tokio::time::timeout(TOR_IO_TIMEOUT, guard.flush())
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "tor flush timed out")
                })?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::NodeAddr;

    /// 実際の Tor ネットワークに接続するライブテスト。
    /// ネットワークと Tor 到達性が必要なため、既定では無視する。
    /// 実行: `cargo test -p kamelio-tor --features arti -- --ignored`
    #[test]
    #[ignore]
    fn live_tor_bootstrap_and_connect() {
        let rt = TorRuntime::bootstrap().expect("bootstrap");
        let addr = NodeAddr::Clearnet {
            host: "www.torproject.org".into(),
            port: 443,
        };
        let mut stream = rt.connect(&addr).expect("connect over tor");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: www.torproject.org\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).expect("read");
        assert!(n > 0);
    }
}

//! 内蔵 Tor(Arti)統合(§6.1)。`arti` feature でのみコンパイルされる。
//!
//! 設計:
//! - Arti は async(tokio)。kamelio の通信層は同期なので、専用の
//!   tokio ランタイムを内部に持ち、`bridge`(`Handle::block_on`)で同期 API に
//!   ブリッジする。呼び出し元が別の tokio ランタイムの中(Tauri の async コマンドは
//!   tokio のワーカー上で動く)でも panic しないよう、`bridge` が呼び出し元の状況に
//!   合わせて待ち方を変える(素の `block_on` はランタイムの中から呼ぶと panic し、
//!   panic=abort のアプリはそのまま落ちる — 2026-12-07 に実際に起きた)。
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

use arti_client::config::TorClientConfigBuilder;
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
    /// 所有権だけを持つ(Drop で `shutdown_background` する)。操作は `handle` で行う。
    runtime: Option<tokio::runtime::Runtime>,
    handle: tokio::runtime::Handle,
    client: Arc<ArtiClient>,
    /// アカウントごとの分離クライアント(§10)。キーは分離用 ID
    /// (アカウント ID 等)。`isolated_client` は作成ごとに新しい
    /// トークンを割り振るため、キャッシュしないと分離が効かない。
    isolated: Mutex<HashMap<[u8; 32], Arc<ArtiClient>>>,
}

impl Drop for TorRuntime {
    fn drop(&mut self) {
        // 素の Runtime のドロップは、別のランタイムの中(async コンテキスト)だと panic する。
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

/// 同期コードから、Tor ランタイム上で future を完了まで動かして待つ。
///
/// - 呼び出し元がどのランタイムの中でもない: そのまま `block_on`
/// - マルチスレッドのランタイムの中(Tauri の async コマンドなど): `block_in_place` で
///   そのワーカーを待機用に切り替えてから `block_on`
/// - シングルスレッドのランタイムの中: 別のスレッドで `block_on` して待つ
///
/// 待てなかった(スレッドを作れない・中で panic した)ときは `None`。
fn bridge<F>(handle: &tokio::runtime::Handle, fut: F) -> Option<F::Output>
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Err(_) => Some(handle.block_on(fut)),
        Ok(cur) if cur.runtime_flavor() == RuntimeFlavor::CurrentThread => std::thread::scope(|s| {
            std::thread::Builder::new()
                .name("kamelio-tor-bridge".into())
                .spawn_scoped(s, || handle.block_on(fut))
                .ok()?
                .join()
                .ok()
        }),
        Ok(_) => Some(tokio::task::block_in_place(|| handle.block_on(fut))),
    }
}

fn bridge_io<T: Send>(
    handle: &tokio::runtime::Handle,
    fut: impl std::future::Future<Output = std::io::Result<T>> + Send,
) -> std::io::Result<T> {
    bridge(handle, fut).unwrap_or_else(|| Err(std::io::Error::other("tor bridge failed")))
}

const TOR_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const TOR_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// オニオンサービス 1 つあたりの同時処理ストリーム数の上限。
///
/// 各ストリームは専用スレッドで処理されるため、上限がないと、公開アドレス
/// (PEX で誰にでも伝わる)に大量のストリームを開くだけで、スレッドとメモリを
/// 使い切らせてホストのプロセスごと落とせる(アプリ埋め込みノードでは利用者の
/// アプリそのもの)。clearnet 側の `kamelio_net::server::MAX_CONNECTIONS` と同じ値。
pub const MAX_ONION_STREAMS: usize = 256;

/// 同時処理ストリームの枠。`try_acquire` で取った枠はドロップで返る。
#[derive(Clone, Default)]
struct StreamSlots(Arc<std::sync::atomic::AtomicUsize>);

struct StreamSlot(Arc<std::sync::atomic::AtomicUsize>);

impl StreamSlots {
    fn try_acquire(&self, max: usize) -> Option<StreamSlot> {
        use std::sync::atomic::Ordering;
        let mut cur = self.0.load(Ordering::SeqCst);
        loop {
            if cur >= max {
                return None;
            }
            match self
                .0
                .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Some(StreamSlot(Arc::clone(&self.0))),
                Err(actual) => cur = actual,
            }
        }
    }

    #[cfg(test)]
    fn in_use(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Tor の状態・キャッシュの置き場所(未設定ならプラットフォームの既定の場所)。
static STORAGE_ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Tor の状態(鍵・ディレクトリ情報)を置く場所を決める。最初の 1 回だけ有効。
///
/// Android にはホームディレクトリが無く、既定の場所を決められない(ブートストラップが
/// 失敗する)ので、アプリのデータディレクトリを渡す。デスクトップでは呼ばない
/// (既定の場所に既存のオニオンサービスの鍵があり、変えるとアドレスが変わる)。
pub fn set_storage_root(dir: std::path::PathBuf) {
    let _ = STORAGE_ROOT.set(dir);
}

fn default_config() -> TorResult<TorClientConfig> {
    match STORAGE_ROOT.get() {
        Some(root) => TorClientConfigBuilder::from_directories(root.join("state"), root.join("cache"))
            .build()
            .map_err(|e| TorError::Arti(format!("config: {e}"))),
        None => Ok(TorClientConfig::default()),
    }
}

impl TorRuntime {
    /// 既定の設定で Tor をブートストラップする。
    pub fn bootstrap() -> TorResult<Self> {
        Self::bootstrap_with_config(default_config()?)
    }

    /// ブートストラップの進捗(0〜100%)を通知しながら起動する。
    ///
    /// `on_progress` は Tor ランタイムのタスクから呼ばれる(短く・ブロックしないこと)。
    pub fn bootstrap_with_progress<F>(on_progress: F) -> TorResult<Self>
    where
        F: Fn(u8) + Send + 'static,
    {
        Self::bootstrap_inner(default_config()?, Some(Box::new(on_progress)))
    }

    /// 設定を指定してブートストラップする。
    pub fn bootstrap_with_config(config: TorClientConfig) -> TorResult<Self> {
        Self::bootstrap_inner(config, None)
    }

    #[allow(clippy::type_complexity)]
    fn bootstrap_inner(
        config: TorClientConfig,
        on_progress: Option<Box<dyn Fn(u8) + Send + 'static>>,
    ) -> TorResult<Self> {
        // rustls 0.23: 複数の CryptoProvider が候補になりうる環境では
        // 自動判定で panic するため、ring を明示的にインストールする。
        // 既にインストール済みの場合は Err が返るが無視してよい。
        let _ = rustls::crypto::ring::default_provider().install_default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| TorError::Arti(format!("runtime build: {e}")))?;
        let handle = runtime.handle().clone();
        let result = bridge(&handle, async move {
                let client = TorClient::builder().config(config).create_unbootstrapped()?;
                // 進捗の購読はブートストラップ開始前に始める(初期の変化を取りこぼさない)。
                let watcher = on_progress.map(|cb| {
                    let mut events = client.bootstrap_events();
                    tokio::spawn(async move {
                        use futures::StreamExt;
                        while let Some(st) = events.next().await {
                            let pct = (st.as_frac().clamp(0.0, 1.0) * 100.0) as u8;
                            cb(pct);
                        }
                    })
                });
                let r = client.bootstrap().await;
                if let Some(w) = watcher {
                    w.abort();
                }
                r.map(|()| client)
            });
        let client = match result {
            Some(Ok(c)) => c,
            other => {
                // 失敗時もランタイムは async コンテキストで捨てても panic しないように止める。
                runtime.shutdown_background();
                return Err(match other {
                    Some(Err(e)) => TorError::Arti(sanitized("bootstrap", &e)),
                    _ => TorError::Arti("bootstrap bridge failed".into()),
                });
            }
        };
        Ok(TorRuntime {
            runtime: Some(runtime),
            handle,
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
    /// ホスト名(DNS 名)のノードへ、分離回路で接続する。名前は Tor の出口で
    /// 解決され、手元の DNS は使わない(§6.3 に沿う)。ノード間のゴシップなど、
    /// ホスト名で告知されたピアに Tor 経由で届く必要がある用途に使う。
    pub fn connect_hostname_isolated(
        &self,
        host: &str,
        port: u16,
        isolation: &[u8; 32],
    ) -> TorResult<TorStream> {
        // 内部表現は Clearnet を流用するが、解決は出口で行われる(arti の connect は
        // ホスト名をそのまま出口に渡す)。
        let addr = NodeAddr::Clearnet {
            host: host.to_owned(),
            port,
        };
        self.connect_isolated(&addr, isolation)
    }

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
    /// 同時に処理するストリームは [`MAX_ONION_STREAMS`] までで、超過分は
    /// 受け付けずに拒否する(資源枯渇によるプロセス停止を防ぐ)。
    pub fn launch_onion_service<F>(&self, nickname: &str, handler: F) -> TorResult<String>
    where
        F: Fn(TorStream) + Send + Sync + 'static,
    {
        // 停止しない用途(CLI ノード等)向け。停止ハンドルは手放す(ドロップしても
        // サービスは止まらない — 止めるのは明示的な `OnionService::stop` だけ)。
        self.launch_onion_service_stoppable(nickname, handler)
            .map(|svc| svc.address().to_owned())
    }

    /// [`Self::launch_onion_service`] と同じだが、実行中に停止できるハンドルを返す。
    ///
    /// `stop()` で受付ループを抜けてサービス(RunningOnionService)を破棄し、
    /// 新しい接続を受け付けなくなる。受付済みの接続は次の読み書きで終わる
    /// (読み込みは最長 `TOR_IO_TIMEOUT` で戻る)。ディスクリプタは Tor 網に
    /// しばらく残るため、外から見たアドレスが即座に消えるわけではない。
    pub fn launch_onion_service_stoppable<F>(
        &self,
        nickname: &str,
        handler: F,
    ) -> TorResult<OnionService>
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

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        // 受付ループの終了通知(サービスを破棄し終えたら送る)。stop() はこれを待つので、
        // 停止直後に同じニックネームで起動し直しても、旧サービスと衝突しない。
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // 受付ループ: rend 要求を accept して DataStream を得て、
        // 同期ラッパーに包んで専用スレッドのハンドラへ渡す。
        let handler = std::sync::Arc::new(handler);
        let handle = self.handle.clone();
        let slots = StreamSlots::default();
        let stopped_loop = Arc::clone(&stopped);
        self.handle.spawn(async move {
            use futures::StreamExt;
            // RunningOnionService はドロップするとサービスが停止する
            // (tor-hsservice の #[must_use] 契約)。受付ループの存続期間
            // いっぱい保持するため、ここにムーブして握り続ける。停止要求で
            // ループを抜けると、ここで破棄されてサービスが止まる。
            let service_holder = service;
            let mut rend_stream = Box::pin(rend_stream);
            let mut stop_rx_loop = stop_rx.clone();
            loop {
                let rend = tokio::select! {
                    _ = wait_stop(&mut stop_rx_loop) => break,
                    r = rend_stream.next() => match r {
                        Some(r) => r,
                        None => break,
                    },
                };
                // レンデヴーの受け入れ中も停止要求を見る(止まったまま停止を待たせない)。
                let accepted = tokio::select! {
                    _ = wait_stop(&mut stop_rx_loop) => break,
                    r = rend.accept() => r,
                };
                let Ok(mut requests) = accepted else {
                    continue;
                };
                let handle2 = handle.clone();
                let handler2 = std::sync::Arc::clone(&handler);
                let slots2 = slots.clone();
                let mut stop_rx_circ = stop_rx.clone();
                let stopped2 = Arc::clone(&stopped_loop);
                // 各レンデヴー回路は独立に駆動する(1 回路に複数ストリームが来うる)。
                tokio::spawn(async move {
                    loop {
                        let req = tokio::select! {
                            _ = wait_stop(&mut stop_rx_circ) => break,
                            r = requests.next() => match r {
                                Some(r) => r,
                                None => break,
                            },
                        };
                        // 枠を先に確保する。満杯なら accept せずに拒否する(資源を使う前に断る)。
                        let Some(slot) = slots2.try_acquire(MAX_ONION_STREAMS) else {
                            let _ = req
                                .reject(tor_cell::relaycell::msg::End::new_with_reason(
                                    tor_cell::relaycell::msg::EndReason::RESOURCELIMIT,
                                ))
                                .await;
                            continue;
                        };
                        let Ok(data) = req
                            .accept(tor_cell::relaycell::msg::Connected::new_empty())
                            .await
                        else {
                            continue;
                        };
                        let ts = TorStream {
                            inner: std::sync::Arc::new(tokio::sync::Mutex::new(data)),
                            handle: handle2.clone(),
                            stopped: Some(Arc::clone(&stopped2)),
                        };
                        let h = std::sync::Arc::clone(&handler2);
                        // ハンドラ(ノードプロトコル)は同期ブロッキングなので専用スレッド。
                        // 枠はスレッドの終了まで保持する。std::thread::spawn は生成失敗で
                        // panic する(リリースは panic=abort でプロセスごと落ちる)ので、
                        // Builder::spawn で失敗をエラーとして受け、ストリームを捨てる。
                        let spawned = std::thread::Builder::new()
                            .name("kamelio-onion-conn".into())
                            .spawn(move || {
                                let _slot = slot;
                                h(ts);
                            });
                        if spawned.is_err() {
                            // クロージャ(枠とストリームを含む)は破棄済み。枠も返っている。
                            continue;
                        }
                    }
                });
            }
            drop(rend_stream);
            drop(service_holder);
            let _ = done_tx.send(());
        });
        Ok(OnionService {
            addr,
            stop_tx,
            stopped,
            done_rx,
        })
    }

    fn connect_via(&self, client: Arc<ArtiClient>, addr: &NodeAddr) -> TorResult<TorStream> {
        let host = addr.host().to_string();
        let port = addr.port();
        let stream = bridge(&self.handle, async move {
            tokio::time::timeout(TOR_CONNECT_TIMEOUT, client.connect((host.as_str(), port))).await
        })
        .ok_or_else(|| TorError::Arti("connect bridge failed".into()))?
        .map_err(|_| TorError::Arti("connect timed out".into()))?
            .map_err(|e| TorError::Arti(sanitized("connect", &e)))?;
        Ok(TorStream {
            inner: Arc::new(tokio::sync::Mutex::new(stream)),
            handle: self.handle.clone(),
            stopped: None,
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

/// 起動中のオニオンサービス。`stop()` で停止する。ドロップしても止まらない
/// (`wait_stop` は送信側の消滅を停止とみなさない。ドロップで止まると、
/// ハンドルの保持漏れで「公開されたのに繋がらない」不具合になる)。
pub struct OnionService {
    addr: String,
    stop_tx: tokio::sync::watch::Sender<bool>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
    done_rx: std::sync::mpsc::Receiver<()>,
}

/// 停止時に受付ループの終了を待つ上限。
const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

impl OnionService {
    /// `xxxx.onion` のアドレス本体(ポートは含まない)。
    pub fn address(&self) -> &str {
        &self.addr
    }

    /// サービスを停止する。新しい接続の受付をやめ、受付済みの接続にも
    /// 終了を知らせる(次の読み書きでエラーになる)。受付ループがサービスを
    /// 破棄し終えるまで待つ(最長 `STOP_WAIT`)。Tor ランタイムのタスクから
    /// 呼ばないこと(ブロックする)。
    pub fn stop(self) {
        self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.stop_tx.send(true);
        let _ = self.done_rx.recv_timeout(STOP_WAIT);
    }
}

/// 停止要求(値が true になる)を待つ。送信側が消えた場合は永久に待つ
/// (ハンドルを手放しただけでサービスが止まらないように)。
async fn wait_stop(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Tor 経由のストリームを `std::io::Read + Write` に適合させたもの。
///
/// 各操作は内部で `bridge`(`Handle::block_on`)により async 操作を駆動する。
/// 呼び出し元が別の tokio ランタイムの中(Tauri の async コマンド)でも使える。
pub struct TorStream {
    inner: Arc<tokio::sync::Mutex<arti_client::DataStream>>,
    handle: tokio::runtime::Handle,
    /// 受け側(オニオンサービス)のストリームなら、サービス停止の印。
    stopped: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl TorStream {
    fn check_open(&self) -> std::io::Result<()> {
        match &self.stopped {
            Some(f) if f.load(std::sync::atomic::Ordering::SeqCst) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "onion service stopped",
            )),
            _ => Ok(()),
        }
    }
}

impl Read for TorStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.check_open()?;
        let inner = Arc::clone(&self.inner);
        bridge_io(&self.handle, async move {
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
        self.check_open()?;
        let inner = Arc::clone(&self.inner);
        // buf のライフタイムを async ブロック内に限定するためコピーする(秘密鍵送信時のゼロ化付き)。
        let data = zeroize::Zeroizing::new(buf.to_vec());
        let len = data.len();
        bridge_io(&self.handle, async move {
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
        bridge_io(&self.handle, async move {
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

    /// Tor 用のランタイムと同じ形(マルチスレッド・2 ワーカー)。
    fn tor_like_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    fn sample(handle: &tokio::runtime::Handle) -> Option<u32> {
        let mut buf = [0u8; 4];
        let out = bridge(handle, async {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            buf[0] = 7; // 呼び出し元の借用を future に渡せる
            41u32
        })?;
        Some(out + buf[0] as u32 / 7)
    }

    #[test]
    fn bridge_works_outside_any_runtime() {
        let tor = tor_like_runtime();
        assert_eq!(sample(tor.handle()), Some(42));
    }

    /// Tauri の async コマンドと同じ状況(マルチスレッドのランタイムのワーカー上で同期コード
    /// を実行)。以前は「Cannot start a runtime from within a runtime」で panic し、
    /// panic=abort のアプリが落ちていた。
    #[test]
    fn bridge_works_on_a_multi_thread_worker() {
        let tor = tor_like_runtime();
        let handle = tor.handle().clone();
        let app = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let got = app.block_on(async move { tokio::spawn(async move { sample(&handle) }).await.unwrap() });
        assert_eq!(got, Some(42));
    }

    #[test]
    fn bridge_works_inside_a_current_thread_runtime() {
        let tor = tor_like_runtime();
        let handle = tor.handle().clone();
        let app = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert_eq!(app.block_on(async move { sample(&handle) }), Some(42));
    }

    /// TorRuntime と同じく、別のランタイムの中で捨てても panic しない(Drop で
    /// shutdown_background する)ことの確認に相当: Runtime を素で捨てると panic する状況。
    #[test]
    fn shutdown_background_is_safe_inside_a_runtime() {
        let app = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        app.block_on(async {
            tokio::spawn(async {
                let inner = tor_like_runtime();
                inner.shutdown_background();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn wait_stop_fires_on_stop_but_not_on_handle_drop() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 停止要求で戻る。
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            tx.send(true).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(1), wait_stop(&mut rx))
                .await
                .expect("stop must be observed");
            // 送信側が消えただけでは戻らない(サービスは動き続ける)。
            let (tx2, mut rx2) = tokio::sync::watch::channel(false);
            drop(tx2);
            let r = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                wait_stop(&mut rx2),
            )
            .await;
            assert!(r.is_err(), "dropping the handle must not stop the service");
        });
    }

    #[test]
    fn stream_slots_cap_and_release() {
        let slots = StreamSlots::default();
        let mut held: Vec<_> = (0..MAX_ONION_STREAMS)
            .map(|_| slots.try_acquire(MAX_ONION_STREAMS).expect("slot"))
            .collect();
        // 上限に達したら取れない。
        assert!(slots.try_acquire(MAX_ONION_STREAMS).is_none());
        assert_eq!(slots.in_use(), MAX_ONION_STREAMS);
        // 1 つ返せば 1 つ取れる。
        drop(held.pop());
        assert_eq!(slots.in_use(), MAX_ONION_STREAMS - 1);
        let again = slots.try_acquire(MAX_ONION_STREAMS);
        assert!(again.is_some());
        assert!(slots.try_acquire(MAX_ONION_STREAMS).is_none());
        // すべて返せば 0 に戻る。
        drop(held);
        drop(again);
        assert_eq!(slots.in_use(), 0);
    }

    #[test]
    fn stream_slots_concurrent_acquire_never_exceeds_cap() {
        let slots = StreamSlots::default();
        let cap = 8;
        let threads: Vec<_> = (0..32)
            .map(|_| {
                let s = slots.clone();
                std::thread::spawn(move || {
                    let mut held = Vec::new();
                    for _ in 0..100 {
                        if let Some(g) = s.try_acquire(cap) {
                            assert!(s.in_use() <= cap);
                            held.push(g);
                        }
                        if held.len() > 2 {
                            held.clear();
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(slots.in_use(), 0);
    }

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

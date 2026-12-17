//! 組み込み Tor(Arti)クライアント。
//!
//! デスクトップ版だけが使う。通常の clearnet ノード(TCP)への接続を Arti の
//! 出口ノード経由にする。ノード側のプロトコル・アドレス・ポートは変わらない。
//! サーバー側の onion 公開や `.onion` ノードは引き続き扱わない。
//!
//! - 既定では何も起動しない。Tor 接続が有効なときだけランタイムと TorClient を作る
//! - ブートストラップは専用 Tokio ランタイム上でバックグラウンド実行し、UI は進捗を読む
//! - ノード接続はブロッキング API(`Read + Write`)のままにするため、Tor の
//!   非同期ストリームをチャネル経由の同期ストリームに橋渡しする
//! - ロック・アカウント切り替え・オフで停止し、Tor の状態はデータディレクトリ配下だけに置く

use arti_client::config::TorClientConfigBuilder;
use arti_client::{
    BootstrapBehavior, DangerouslyIntoTorAddr, StreamPrefs, TorClient, TorClientConfig,
};
use kamelio_net::BoxedNodeClient;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc as tokio_mpsc;
use tor_rtcompat::PreferredRuntime;

const STATE_SUBDIR: &str = "tor-state";
const CACHE_SUBDIR: &str = "tor-cache";
/// 初回の Tor ブートストラップを諦めるまでの時間。
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);
/// 1 本の Tor ストリームを開くまでの上限(Arti 内部の connect_timeout 10 秒もかかる)。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// ノードの 1 リクエストは write(最大 2 MiB)+ read。Tor は遅いので直接接続より長めに取る。
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(45);
/// 同期側がチャネルの返答を待つ上限(非同期側のタイムアウトより少し長い)。
const REPLY_TIMEOUT: Duration = Duration::from_secs(50);
/// ブートストラップに失敗してから自動で再試行するまでの間隔。
const FAILED_RETRY: Duration = Duration::from_secs(15);
/// 1 回の Read で返す最大バイト数(NodeClient の読み出し単位に合わせる)。
const MAX_READ_BYTES: usize = 16 * 1024;

type Client = TorClient<PreferredRuntime>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Stopped,
    Starting,
    Bootstrapping,
    Ready,
    Failed,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Stopped => "stopped",
            Phase::Starting => "starting",
            Phase::Bootstrapping => "bootstrapping",
            Phase::Ready => "ready",
            Phase::Failed => "failed",
        }
    }
}

struct State {
    /// 停止・切替のたびに増える。古いブートストラップタスクの完了を無視する。
    generation: u64,
    phase: Phase,
    data_dir: Option<PathBuf>,
    percent: u8,
    retry_at: Option<Instant>,
    runtime: Option<tokio::runtime::Runtime>,
    handle: Option<tokio::runtime::Handle>,
    client: Option<Arc<Client>>,
}

impl State {
    fn new() -> Self {
        State {
            generation: 0,
            phase: Phase::Stopped,
            data_dir: None,
            percent: 0,
            retry_at: None,
            runtime: None,
            handle: None,
            client: None,
        }
    }
}

/// 停止時にロックの外で破棄するもの。
struct Retired {
    client: Option<Arc<Client>>,
    runtime: Option<tokio::runtime::Runtime>,
}

fn manager() -> &'static Mutex<State> {
    static MANAGER: OnceLock<Mutex<State>> = OnceLock::new();
    MANAGER.get_or_init(|| Mutex::new(State::new()))
}

fn lock_state() -> MutexGuard<'static, State> {
    match manager().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// 現在のランタイム・クライアントを外して世代を進める。
fn take_active(st: &mut State) -> Retired {
    st.generation = st.generation.wrapping_add(1);
    st.phase = Phase::Stopped;
    st.data_dir = None;
    st.percent = 0;
    st.retry_at = None;
    st.handle = None;
    Retired {
        client: st.client.take(),
        runtime: st.runtime.take(),
    }
}

fn retire(old: Retired) {
    // クライアントを先に落としてからランタイムを止める(タスクが残っていても止まる)。
    drop(old.client);
    if let Some(rt) = old.runtime {
        rt.shutdown_background();
    }
}

fn secure_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

fn build_config(data_dir: &Path) -> Result<TorClientConfig, String> {
    let state_dir = data_dir.join(STATE_SUBDIR);
    let cache_dir = data_dir.join(CACHE_SUBDIR);
    secure_dir(&state_dir).map_err(|_| "tor state directory".to_string())?;
    secure_dir(&cache_dir).map_err(|_| "tor cache directory".to_string())?;
    TorClientConfigBuilder::from_directories(&state_dir, &cache_dir)
        .build()
        .map_err(|_| "tor config failed".to_string())
}

fn build_client(
    data_dir: &Path,
) -> Result<(tokio::runtime::Runtime, tokio::runtime::Handle, Arc<Client>), String> {
    // warmup の専用スレッドから呼ばれる。TorClient::builder() は現在の Tokio
    // ランタイムを参照するため、作ったランタイムに入って構築する。
    let config = build_config(data_dir)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("kamelio-tor")
        .enable_all()
        .build()
        .map_err(|_| "tor runtime failed".to_string())?;
    let handle = runtime.handle().clone();
    let client = {
        let _enter = runtime.enter();
        TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .local_resource_timeout(Duration::from_secs(2))
            .create_unbootstrapped()
            .map_err(|_| "tor client init failed".to_string())?
    };
    Ok((runtime, handle, client))
}

/// ブートストラップを失敗として記録し、一定時間後に自動で再試行するスレッドを起動する。
fn set_failed(generation: u64, dir: &Path) {
    let scheduled = {
        let mut st = lock_state();
        if st.generation == generation
            && st.data_dir.as_deref() == Some(dir)
            && matches!(st.phase, Phase::Starting | Phase::Bootstrapping)
        {
            st.phase = Phase::Failed;
            st.percent = 0;
            st.retry_at = Some(Instant::now() + FAILED_RETRY);
            true
        } else {
            false
        }
    };
    if !scheduled {
        return;
    }
    let dir = dir.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("kamelio-tor-retry".into())
        .spawn(move || {
            std::thread::sleep(FAILED_RETRY + Duration::from_millis(100));
            let should_retry = {
                let st = lock_state();
                st.generation == generation
                    && st.phase == Phase::Failed
                    && st.data_dir.as_deref() == Some(dir.as_path())
            };
            if should_retry {
                warmup(&dir);
            }
        });
}

fn mark_bootstrapped(generation: u64) {
    let mut st = lock_state();
    if st.generation == generation && st.phase == Phase::Bootstrapping {
        st.phase = Phase::Ready;
        st.percent = 100;
        st.retry_at = None;
    }
}

/// Tor クライアントを起動する(既に起動中・接続済みなら何もしない)。
///
/// ブートストラップはバックグラウンドで行う。オンにした直後はまだ `Ready` でないため、
/// `connect_tor` は `TOR_NOT_READY` を返し、揃ったら後続の接続から使えるようになる。
pub fn warmup(data_dir: &Path) {
    let dir = data_dir.to_path_buf();
    let (generation, retired) = {
        let mut st = lock_state();
        let same_dir = st.data_dir.as_deref() == Some(dir.as_path());
        match st.phase {
            Phase::Starting | Phase::Bootstrapping | Phase::Ready if same_dir => return,
            Phase::Failed
                if same_dir
                    && st
                        .retry_at
                        .is_some_and(|at| Instant::now() < at) =>
            {
                return
            }
            _ => {}
        }
        let retired = take_active(&mut st);
        let generation = st.generation;
        st.phase = Phase::Starting;
        st.data_dir = Some(dir.clone());
        (generation, retired)
    };
    retire(retired);

    // 初期化(設定・ランタイム生成)は専用スレッドで行い、呼び出し元(UI やエンジン)を
    // 待たせない。完了前に停止・別ディレクトリへの切替があれば世代で捨てる。
    let build_dir = dir.clone();
    let spawned = std::thread::Builder::new()
        .name("kamelio-tor-build".into())
        .spawn(move || match build_client(&build_dir) {
            Ok((runtime, handle, client)) => {
                let mut runtime = Some(runtime);
                let installed = {
                    let mut st = lock_state();
                    if st.generation == generation
                        && st.phase == Phase::Starting
                        && st.data_dir.as_deref() == Some(build_dir.as_path())
                    {
                        st.runtime = runtime.take();
                        st.handle = Some(handle.clone());
                        st.client = Some(Arc::clone(&client));
                        st.phase = Phase::Bootstrapping;
                        st.percent = 0;
                        true
                    } else {
                        false
                    }
                };
                if !installed {
                    // 停止・切替が割り込んだ。作ったランタイムとクライアントは捨てる。
                    drop(client);
                    if let Some(rt) = runtime.take() {
                        rt.shutdown_background();
                    }
                    return;
                }
                let retry_dir = build_dir.clone();
                handle.spawn(async move {
                    let result = tokio::time::timeout(BOOTSTRAP_TIMEOUT, client.bootstrap()).await;
                    match result {
                        Ok(Ok(())) => mark_bootstrapped(generation),
                        Ok(Err(_)) | Err(_) => set_failed(generation, &retry_dir),
                    }
                });
            }
            Err(_) => set_failed(generation, &build_dir),
        });
    if spawned.is_err() {
        set_failed(generation, &dir);
    }
}

/// Tor を停止し、ランタイムと Tor のバックグラウンド通信を終わらせる。
pub fn stop() {
    let retired = {
        let mut st = lock_state();
        take_active(&mut st)
    };
    retire(retired);
}

/// 現在の Tor ランタイムの状態(UI 表示用)。
pub fn status() -> crate::platform::TorRuntimeStatus {
    let st = lock_state();
    let percent = if st.phase == Phase::Bootstrapping {
        st.client
            .as_ref()
            .map(|c| {
                let frac = c.bootstrap_status().as_frac();
                if frac.is_finite() {
                    (frac.clamp(0.0, 1.0) * 100.0).round() as u8
                } else {
                    st.percent
                }
            })
            .unwrap_or(st.percent)
    } else if st.phase == Phase::Ready {
        100
    } else {
        0
    };
    crate::platform::TorRuntimeStatus {
        phase: st.phase.as_str().to_string(),
        percent,
    }
}

/// 現在の DataStream に対する同期コマンド。
enum StreamCmd {
    Write(Vec<u8>, mpsc::SyncSender<io::Result<()>>),
    Read(usize, mpsc::SyncSender<io::Result<Vec<u8>>>),
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "tor stream timed out")
}

fn stream_closed() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "tor stream closed")
}

async fn stream_task(
    mut stream: arti_client::DataStream,
    mut cmds: tokio_mpsc::UnboundedReceiver<StreamCmd>,
) {
    while let Some(cmd) = cmds.recv().await {
        match cmd {
            StreamCmd::Write(data, reply) => {
                let result = tokio::time::timeout(STREAM_IO_TIMEOUT, async {
                    stream.write_all(&data).await?;
                    stream.flush().await?;
                    Ok::<(), io::Error>(())
                })
                .await;
                let failed = !matches!(result, Ok(Ok(())));
                let out = match result {
                    Ok(r) => r,
                    Err(_) => Err(timed_out()),
                };
                let _ = reply.send(out);
                if failed {
                    break;
                }
            }
            StreamCmd::Read(max, reply) => {
                let max = max.clamp(1, MAX_READ_BYTES);
                let mut buf = vec![0u8; max];
                let result =
                    tokio::time::timeout(STREAM_IO_TIMEOUT, stream.read(&mut buf)).await;
                // EOF(0 バイト)・エラー・タイムアウトはストリームを閉じる。
                let failed = !matches!(result, Ok(Ok(n)) if n > 0);
                let out = match result {
                    Ok(Ok(n)) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(timed_out()),
                };
                let _ = reply.send(out);
                if failed {
                    break;
                }
            }
        }
    }
}

/// Arti の DataStream をブロッキングな `Read + Write` として使うためのブリッジ。
///
/// 呼び出し側はエンジンの同期スレッド(Tauri の非同期コンテキスト内でも可)なので、
/// ここでは Tokio の `block_on` を呼ばず、専用ランタイム上のタスクと標準チャネルで
/// やり取りする。
struct TorStream {
    cmd: tokio_mpsc::UnboundedSender<StreamCmd>,
}

impl Read for TorStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max = buf.len().min(MAX_READ_BYTES);
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd
            .send(StreamCmd::Read(max, tx))
            .map_err(|_| stream_closed())?;
        match rx.recv_timeout(REPLY_TIMEOUT) {
            Ok(Ok(data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            Ok(Err(e)) => Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(timed_out()),
            // Tor のランタイム停止(ロック・切り替え)でストリームのタスクが消えた。
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(stream_closed()),
        }
    }
}

impl Write for TorStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd
            .send(StreamCmd::Write(buf.to_vec(), tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tor stream closed"))?;
        match rx.recv_timeout(REPLY_TIMEOUT) {
            Ok(Ok(())) => Ok(buf.len()),
            Ok(Err(e)) => Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(timed_out()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "tor stream closed"))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // Write ごとに stream_task が flush している。
        Ok(())
    }
}

fn not_ready_or_unavailable(st: &State) -> String {
    match st.phase {
        Phase::Starting | Phase::Bootstrapping => crate::platform::TOR_NOT_READY.to_string(),
        _ => crate::platform::TOR_UNAVAILABLE.to_string(),
    }
}

fn open_stream(addr: &str, data_dir: &Path) -> Result<TorStream, String> {
    let sa: SocketAddr = addr
        .parse()
        .map_err(|_| "invalid node address".to_string())?;
    if sa.port() == 0 {
        return Err("invalid node address".to_string());
    }
    // 接続要求から Tor を起動しない(無効化と競合した古い接続要求が、止めた Tor を
    // 再起動しないように)。起動は有効化・アンロック・状態確認側で行う。
    let (handle, client) = {
        let st = lock_state();
        let same_dir = st.data_dir.as_deref() == Some(data_dir);
        if !same_dir || st.phase != Phase::Ready {
            return Err(not_ready_or_unavailable(&st));
        }
        let handle = st
            .handle
            .clone()
            .ok_or_else(|| crate::platform::TOR_UNAVAILABLE.to_string())?;
        let client = st
            .client
            .clone()
            .ok_or_else(|| crate::platform::TOR_UNAVAILABLE.to_string())?;
        (handle, client)
    };

    let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<TorStream, String>>(1);
    handle.spawn(async move {
        let target = match sa.into_tor_addr_dangerously() {
            Ok(t) => t,
            Err(_) => {
                let _ = reply_tx.send(Err("node unreachable".to_string()));
                return;
            }
        };
        let mut prefs = StreamPrefs::new();
        if sa.is_ipv6() {
            prefs.ipv6_only();
        } else {
            prefs.ipv4_only();
        }
        let result = tokio::time::timeout(
            CONNECT_TIMEOUT,
            client.connect_with_prefs(target, &prefs),
        )
        .await;
        match result {
            Ok(Ok(stream)) => {
                let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
                tokio::spawn(stream_task(stream, cmd_rx));
                let _ = reply_tx.send(Ok(TorStream { cmd: cmd_tx }));
            }
            Ok(Err(_)) | Err(_) => {
                let _ = reply_tx.send(Err("node unreachable".to_string()));
            }
        }
    });
    match reply_rx.recv_timeout(CONNECT_TIMEOUT + Duration::from_secs(5)) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err("node unreachable".to_string()),
        // 停止・切替でランタイムが落ちた。ノードの失敗ではない。
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(crate::platform::TOR_UNAVAILABLE.to_string())
        }
    }
}

/// Tor 経由でノードに接続する(既存のノードプロトコルをそのまま流す)。
pub fn connect_node(addr: &str, data_dir: &Path) -> Result<BoxedNodeClient, String> {
    let stream = open_stream(addr, data_dir)?;
    Ok(kamelio_net::NodeClient::over_stream(stream).boxed())
}

/// Tor 経由でノードの `/kamelio-node.json` を取得する(運営者バッジ確認用)。
pub fn fetch_node_info(
    addr: &str,
    data_dir: &Path,
) -> Option<kamelio_net::http::NodeInfo> {
    let mut stream = open_stream(addr, data_dir).ok()?;
    kamelio_net::http::fetch_node_info_over_stream(&mut stream, addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_uses_data_directory_only() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-tor-config-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = build_config(&dir).expect("config");
        assert!(dir.join(STATE_SUBDIR).is_dir());
        assert!(dir.join(CACHE_SUBDIR).is_dir());
        // 既定の場所ではなく指定ディレクトリ以下に作られる。
        let _ = cfg;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_starts_stopped_without_starting_tor() {
        stop();
        let st = status();
        assert_eq!(st.phase, "stopped");
        assert_eq!(st.percent, 0);
    }

    #[test]
    fn closed_stream_reports_eof_and_broken_pipe() {
        let (tx, rx) = tokio_mpsc::unbounded_channel();
        drop(rx);
        let mut stream = TorStream { cmd: tx };
        let mut buf = [0u8; 8];
        assert_eq!(
            stream.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            stream.write(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    #[ignore = "実際の Tor ネットワークに接続する手動確認用"]
    fn live_tor_connects_to_official_node() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-tor-live-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        stop();
        warmup(&dir);
        let deadline = Instant::now() + Duration::from_secs(150);
        loop {
            let st = status();
            match st.phase.as_str() {
                "ready" => break,
                "failed" => panic!("Tor bootstrap failed: {st:?}"),
                other => {
                    assert!(Instant::now() < deadline, "Tor bootstrap timed out: {other}");
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
        let info = fetch_node_info("168.138.222.165:9393", &dir).expect("node info over Tor");
        assert!(info.operator.is_some() || info.advertise.is_some());
        let mut client = connect_node("168.138.222.165:9393", &dir).expect("connect over Tor");
        let (challenge, expiry) = client.challenge().expect("challenge over Tor");
        assert!(expiry > 0 && challenge.iter().any(|b| *b != 0));
        stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! HTTP の受け口(ブラウザ版クライアント用)。
//!
//! ブラウザは生の TCP を張れないので、ノードは同じポートで HTTP/1.1 も受ける。
//! 判別は先頭バイトで行う: 通常のフレームは長さ(u32be、上限 2 MiB)で始まるため
//! 先頭は必ず 0x00、HTTP のリクエスト行は英大文字で始まる。
//!
//! - `POST /rpc`: 本文は TCP と同じフレーム(`len u32be || payload`)1 つ。
//!   応答も同じ形のフレーム 1 つ。処理は TCP と同じ `NodeServer::handle`。
//! - `POST /rpc?to=<IP:ポート>`: 中継(`gateway` が有効なときだけ)。HTTPS で配信された
//!   ページは http:// のノードを直接呼べない(混在コンテンツ)ため、ページの配信元の
//!   ノードが他のノードへ中継する。中継先は IP リテラルの公開アドレスに限り
//!   (手元のネットワークを探らせない)、本文は正しい形のリクエストであることを
//!   確かめてから送る(任意のバイト列を任意のサービスへ送る踏み台にさせない)。
//!   中継ノードには通信の相手ノードと時刻が見える(内容は E2EE)。
//! - `GET /kamelio-node.json`: ノードであることと中継の可否(ブラウザ版が、配信元の
//!   ノードを中継に使えるかを判断する)。
//! - `GET`/`HEAD`: `web_root` が設定されていれば、ブラウザ版の静的ファイルを返す。
//! - CORS は全オリジンに開く(Cookie などの暗黙の権限を持たないため安全)。
//!
//! 資源の上限は TCP と同じ(ヘッダー 16 KiB、本文はフレーム上限、総時間期限、接続寿命)。

use crate::protocol::{Request, Response, MAX_FRAME_LEN};
use crate::server::{read_frame_body_tcp, write_frame_all_tcp, IoTimeout, NodeServer, FRAME_DEADLINE, IO_TIMEOUT};
use kamelio_delivery::MailboxNode;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use web_time::Instant;

/// ブラウザからの `.onion` 宛て中継要求を Tor 経由で転送するコールバック。
/// 引数は `(宛先アドレス "<56文字>.onion:<port>", 長さプレフィックス付き要求フレーム)`、
/// 戻り値は応答フレームの本体(長さプレフィックス無し)。
pub type OnionForwarder = Arc<dyn Fn(&str, &[u8]) -> Result<Vec<u8>, ()> + Send + Sync>;

/// `.onion` 中継の同時実行上限(遅い Tor 回線でノードのスレッドが枯渇するのを防ぐ)。
const MAX_ONION_FORWARDS: usize = 16;
static ACTIVE_ONION_FORWARDS: AtomicUsize = AtomicUsize::new(0);

/// HTTP の受け口の設定。
#[derive(Clone, Default)]
pub struct HttpOptions {
    /// ブラウザ版の静的ファイルを置いたディレクトリ(None なら配信しない)。
    pub web_root: Option<PathBuf>,
    /// 他ノードへの中継を許すか。
    pub gateway: bool,
    /// 中継先にループバック・プライベートアドレスも許すか(手元での検証用)。
    pub gateway_private: bool,
    /// 配信するブラウザ版に公式シードを使わせない(手元での検証用)。
    pub isolated: bool,
    /// このノードの公開アドレス(ブラウザ版がシードとして使う)。
    pub advertise: Option<String>,
    /// `.onion` ノードへの中継手段(Tor が起動した後に差し込めるよう `OnceLock` を共有)。
    pub onion_forwarder: Arc<OnceLock<OnionForwarder>>,
}

impl std::fmt::Debug for HttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOptions")
            .field("web_root", &self.web_root)
            .field("gateway", &self.gateway)
            .field("gateway_private", &self.gateway_private)
            .field("isolated", &self.isolated)
            .field("advertise", &self.advertise)
            .field("onion_gateway", &self.onion_forwarder.get().is_some())
            .finish()
    }
}

/// リクエストヘッダーの上限。
const MAX_HEAD: usize = 16 * 1024;
/// 静的ファイルを送信するときの分割読み出しの単位。ファイルはメモリに全読みせず
/// この単位で読んでは書きするので、大きなファイル(ONNX モデル 約 13 MiB・
/// ONNX Runtime の wasm 約 15 MiB)を同時接続数倍のメモリで持たなくて済む。
/// 以前は 8 MiB 上限つきで全読みしており、モデル導入で上限を超えたファイルが
/// 404 になって判定系が静かに停止していた(2026-12-14 の事故)。
const STATIC_FILE_CHUNK: usize = 64 * 1024;
/// 中継先への接続タイムアウト。
const FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// HTML に付けるコンテンツセキュリティポリシー。ノードへの通信は任意の http(s) 先、
/// スクリプトは同一オリジンと WebAssembly だけ。
const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; \
connect-src 'self' http: https:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; \
font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

struct HttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    content_length: Option<usize>,
    keep_alive: bool,
    chunked: bool,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    /// 静的ファイル用: 設定時は body の代わりにこのファイルを送信時に分割で読んで送る
    /// (パス, 長さ)。メモリに全読みしないので大きなファイルを置いても
    /// 同時接続数に比例したメモリを使わない。body は空で、Content-Length はこの長さ。
    body_file: Option<(std::path::PathBuf, u64)>,
    extra: Vec<(&'static str, String)>,
}

impl HttpResponse {
    fn text(status: u16, reason: &'static str, body: &str) -> Self {
        HttpResponse {
            status,
            reason,
            content_type: "text/plain; charset=utf-8",
            body: body.as_bytes().to_vec(),
            body_file: None,
            extra: Vec::new(),
        }
    }
}

/// HTTP 接続を処理する(`prefix` はフレーム判定のために読んだ先頭 4 バイト)。
pub(crate) fn serve_http<S: Read + Write + IoTimeout>(
    stream: &mut S,
    prefix: &[u8],
    node: &Arc<Mutex<MailboxNode>>,
    opts: &HttpOptions,
    conn_deadline: Instant,
) -> std::io::Result<()> {
    let mut pending: Vec<u8> = prefix.to_vec();
    loop {
        if Instant::now() >= conn_deadline {
            return Ok(());
        }
        let head_deadline = (Instant::now() + IO_TIMEOUT).min(conn_deadline);
        let (head, rest) = match read_head(stream, std::mem::take(&mut pending), head_deadline) {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(()), // 待機中に切断された
            Err(HeadError::TooLarge) => {
                let r = HttpResponse::text(431, "Request Header Fields Too Large", "header too large");
                return write_response(stream, &r, false, false, conn_deadline);
            }
            Err(HeadError::Io) => return Ok(()),
        };
        let Some(req) = parse_head(&head) else {
            let r = HttpResponse::text(400, "Bad Request", "bad request");
            return write_response(stream, &r, false, false, conn_deadline);
        };
        if req.chunked {
            let r = HttpResponse::text(411, "Length Required", "chunked bodies are not supported");
            return write_response(stream, &r, false, false, conn_deadline);
        }
        // 本文(フレーム 1 つ分まで)。
        let body_len = req.content_length.unwrap_or(0);
        if body_len > 4 + MAX_FRAME_LEN as usize {
            let r = HttpResponse::text(413, "Payload Too Large", "body too large");
            return write_response(stream, &r, false, false, conn_deadline);
        }
        let mut body = rest;
        if body.len() > body_len {
            // 次のリクエストの先頭まで読んでいた(パイプライン)。
            pending = body.split_off(body_len);
        }
        if body.len() < body_len {
            let body_deadline = (Instant::now() + FRAME_DEADLINE).min(conn_deadline);
            let more = read_frame_body_tcp(stream, body_len - body.len(), body_deadline)?;
            body.extend_from_slice(&more);
        }
        let head_only = req.method == "HEAD";
        let resp = route(&req, &body, node, opts);
        let keep = req.keep_alive && resp.status < 400;
        write_response(stream, &resp, head_only, keep, conn_deadline)?;
        if !keep {
            return Ok(());
        }
    }
}

enum HeadError {
    TooLarge,
    Io,
}

/// 読めたヘッダーと、その後ろに続けて読めた分。
type Head = (Vec<u8>, Vec<u8>);

/// ヘッダーの終わり(空行)まで読む。返り値は (ヘッダー, ヘッダーの後ろに読めた分)。
fn read_head<S: Read + Write + IoTimeout>(
    stream: &mut S,
    mut buf: Vec<u8>,
    deadline: Instant,
) -> Result<Option<Head>, HeadError> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_head_end(&buf) {
            let rest = buf.split_off(pos + 4);
            buf.truncate(pos);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Err(HeadError::TooLarge);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HeadError::Io);
        }
        stream
            .set_io_timeout(remaining.min(IO_TIMEOUT))
            .map_err(|_| HeadError::Io)?;
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(HeadError::Io),
        };
        if n == 0 {
            return if buf.is_empty() { Ok(None) } else { Err(HeadError::Io) };
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_head(head: &[u8]) -> Option<HttpRequest> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?;
    let version = first.next()?;
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };
    let mut content_length = None;
    let mut keep_alive = version == "HTTP/1.1";
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                // 複数の Content-Length は曖昧なので拒否する。
                if content_length.is_some() {
                    return None;
                }
                content_length = Some(value.parse::<usize>().ok()?);
            }
            "connection" => {
                let v = value.to_ascii_lowercase();
                if v.contains("close") {
                    keep_alive = false;
                } else if v.contains("keep-alive") {
                    keep_alive = true;
                }
            }
            "transfer-encoding" => chunked = true,
            _ => {}
        }
    }
    Some(HttpRequest {
        method,
        path,
        query,
        content_length,
        keep_alive,
        chunked,
    })
}

fn route(req: &HttpRequest, body: &[u8], node: &Arc<Mutex<MailboxNode>>, opts: &HttpOptions) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("OPTIONS", _) => HttpResponse {
            status: 204,
            reason: "No Content",
            content_type: "text/plain",
            body: Vec::new(),
            body_file: None,
            extra: vec![
                ("Access-Control-Allow-Methods", "POST, GET, OPTIONS".into()),
                ("Access-Control-Allow-Headers", "Content-Type".into()),
                ("Access-Control-Max-Age", "86400".into()),
            ],
        },
        ("POST", "/rpc") => rpc(req, body, node, opts),
        ("GET" | "HEAD", "/kamelio-node.json") => HttpResponse {
            status: 200,
            reason: "OK",
            content_type: "application/json",
            body: node_info_json(opts).into_bytes(),
            body_file: None,
            extra: vec![("Cache-Control", "no-store".into())],
        },
        ("GET" | "HEAD", _) => static_file(&req.path, opts),
        _ => HttpResponse::text(405, "Method Not Allowed", "method not allowed"),
    }
}

/// `/kamelio-node.json` の中身。アドレスは IP:ポートか .onion:ポートの形だけを出す。
fn node_info_json(opts: &HttpOptions) -> String {
    let advertise = opts
        .advertise
        .as_deref()
        .filter(|a| kamelio_delivery::valid_node_addr(a) && a.bytes().all(|c| c.is_ascii_graphic() && c != b'"' && c != b'\\'));
    let onion_gw = opts.gateway && opts.onion_forwarder.get().is_some();
    let onion_field = if onion_gw { ",\"onion_gateway\":true" } else { "" };
    match advertise {
        Some(a) => format!(
            "{{\"kamelio\":1,\"gateway\":{},\"isolated\":{}{onion_field},\"advertise\":\"{a}\"}}",
            opts.gateway, opts.isolated
        ),
        None => format!(
            "{{\"kamelio\":1,\"gateway\":{},\"isolated\":{}{onion_field}}}",
            opts.gateway, opts.isolated
        ),
    }
}

/// 本文のフレームを検査してリクエストを取り出す。
fn decode_frame(body: &[u8]) -> Option<Request> {
    if body.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if len > MAX_FRAME_LEN || body.len() - 4 != len as usize {
        return None;
    }
    Request::decode(&body[4..]).ok()
}

fn frame_response(payload: Vec<u8>) -> HttpResponse {
    let mut body = Vec::with_capacity(payload.len() + 4);
    body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    body.extend_from_slice(&payload);
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/octet-stream",
        body,
        body_file: None,
        extra: vec![("Cache-Control", "no-store".into())],
    }
}

fn rpc(req: &HttpRequest, body: &[u8], node: &Arc<Mutex<MailboxNode>>, opts: &HttpOptions) -> HttpResponse {
    let Some(request) = decode_frame(body) else {
        return HttpResponse::text(400, "Bad Request", "malformed frame");
    };
    let to = req
        .query
        .as_deref()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("to=")))
        .and_then(percent_decode);
    let payload = match to {
        None => {
            let response = NodeServer::handle(node, &request);
            match response.encode() {
                Ok(p) if p.len() <= MAX_FRAME_LEN as usize => p.to_vec(),
                _ => match Response::Error("response-too-large".into()).encode() {
                    Ok(p) => p.to_vec(),
                    Err(_) => return HttpResponse::text(500, "Internal Server Error", "encode"),
                },
            }
        }
        Some(to) => {
            if !opts.gateway {
                return HttpResponse::text(403, "Forbidden", "gateway disabled");
            }
            match forward(&to, body, opts) {
                Ok(p) => p,
                Err(ForwardError::Denied) => return HttpResponse::text(403, "Forbidden", "destination not allowed"),
                Err(ForwardError::Unreachable) => return HttpResponse::text(502, "Bad Gateway", "node unreachable"),
            }
        }
    };
    frame_response(payload)
}

enum ForwardError {
    Denied,
    Unreachable,
}

/// 中継先として許すアドレスか(IP リテラルのみ。公開アドレスに限る)。
fn forward_target(to: &str, opts: &HttpOptions) -> Option<std::net::SocketAddr> {
    let sa: std::net::SocketAddr = to.parse().ok()?;
    if !opts.gateway_private && !kamelio_delivery::routable_discovered_addr(to) {
        return None;
    }
    if sa.port() == 0 {
        return None;
    }
    Some(sa)
}

/// v3 `.onion:port` の形式かを検査する(56 文字の base32 + `.onion:` + 1..=65535)。
fn is_valid_onion_target(to: &str) -> bool {
    let Some((host, port_s)) = to.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_s.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let Some(label) = host.strip_suffix(".onion").or_else(|| host.strip_suffix(".ONION")) else {
        return false;
    };
    label.len() == 56
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'2'..=b'7'))
}

struct OnionForwardGuard;

impl OnionForwardGuard {
    fn try_acquire() -> Option<Self> {
        let mut cur = ACTIVE_ONION_FORWARDS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_ONION_FORWARDS {
                return None;
            }
            match ACTIVE_ONION_FORWARDS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for OnionForwardGuard {
    fn drop(&mut self) {
        ACTIVE_ONION_FORWARDS.fetch_sub(1, Ordering::Release);
    }
}

/// フレームを中継先へ送り、応答フレームの本体を返す(応答も形を確かめる)。
fn forward(to: &str, frame: &[u8], opts: &HttpOptions) -> Result<Vec<u8>, ForwardError> {
    if let Some(sa) = forward_target(to, opts) {
        let mut s = std::net::TcpStream::connect_timeout(&sa, FORWARD_CONNECT_TIMEOUT)
            .map_err(|_| ForwardError::Unreachable)?;
        s.set_nodelay(true).ok();
        let deadline = Instant::now() + FRAME_DEADLINE;
        write_frame_all_tcp(&mut s, frame, deadline).map_err(|_| ForwardError::Unreachable)?;
        let hdr = read_frame_body_tcp(&mut s, 4, deadline).map_err(|_| ForwardError::Unreachable)?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if len > MAX_FRAME_LEN {
            return Err(ForwardError::Unreachable);
        }
        let payload = read_frame_body_tcp(&mut s, len as usize, deadline).map_err(|_| ForwardError::Unreachable)?;
        Response::decode(&payload).map_err(|_| ForwardError::Unreachable)?;
        return Ok(payload.to_vec());
    }
    if is_valid_onion_target(to) {
        let fwd = opts.onion_forwarder.get().ok_or(ForwardError::Denied)?;
        let _guard = OnionForwardGuard::try_acquire().ok_or(ForwardError::Unreachable)?;
        let payload = fwd(to, frame).map_err(|_| ForwardError::Unreachable)?;
        if payload.len() > MAX_FRAME_LEN as usize {
            return Err(ForwardError::Unreachable);
        }
        Response::decode(&payload).map_err(|_| ForwardError::Unreachable)?;
        return Ok(payload);
    }
    Err(ForwardError::Denied)
}

/// `%XX` を戻す(`+` は空白にしない — アドレスには現れない)。
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn content_type_of(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// 静的ファイル。パスは英数字と `._-/` だけを許し、`..` を含むものは拒否する。
fn static_file(path: &str, opts: &HttpOptions) -> HttpResponse {
    let Some(root) = opts.web_root.as_ref() else {
        return HttpResponse::text(404, "Not Found", "not found");
    };
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let safe = rel
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/'))
        && !rel.split('/').any(|seg| seg.is_empty() || seg.starts_with('.'));
    if !safe {
        return HttpResponse::text(404, "Not Found", "not found");
    }
    let full = root.join(rel);
    let len = match std::fs::metadata(&full) {
        Ok(m) if m.is_file() => m.len(),
        _ => return HttpResponse::text(404, "Not Found", "not found"),
    };
    let content_type = content_type_of(rel);
    // Vite ビルドの assets/ 配下は内容ハッシュ付きファイル名なので長期キャッシュ可。
    // index.html 等のルートファイルは更新反映のため毎回再検証する。
    let cache = if rel.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let mut extra = vec![("Cache-Control", cache.to_string())];
    if content_type.starts_with("text/html") {
        extra.push(("Content-Security-Policy", CSP.to_string()));
        extra.push(("Referrer-Policy", "no-referrer".to_string()));
    }
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type,
        body: Vec::new(),
        body_file: Some((full, len)),
        extra,
    }
}

fn write_response<S: Read + Write + IoTimeout>(
    stream: &mut S,
    r: &HttpResponse,
    head_only: bool,
    keep_alive: bool,
    conn_deadline: Instant,
) -> std::io::Result<()> {
    let content_len = r.body_file.as_ref().map(|(_, len)| *len).unwrap_or(r.body.len() as u64);
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nConnection: {}\r\n",
        r.status,
        r.reason,
        r.content_type,
        content_len,
        if keep_alive { "keep-alive" } else { "close" },
    );
    for (k, v) in &r.extra {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let deadline = (Instant::now() + FRAME_DEADLINE).min(conn_deadline);
    write_frame_all_tcp(stream, head.as_bytes(), deadline)?;
    if head_only {
        return stream.flush();
    }
    match &r.body_file {
        Some((path, len)) => write_file_body(stream, path, *len, conn_deadline)?,
        None => write_frame_all_tcp(stream, &r.body, deadline)?,
    }
    stream.flush()
}

/// ファイルを分割で読みながら送る。メモリに全読みしないので大きなファイルでも
/// 1 接続あたりの占有はチャンク 1 つ分で済む。書き出しはチャンクごとに期限を設け、
/// 全体は接続の寿命(conn_deadline)で抑える。宣言した長さを送り切れなかった
/// (送信中にファイルが変化した)ときは Err にして接続ごと閉じる — Content-Length と
/// 食い違ったまま keep-alive を続けると後続の応答の境界が壊れるため。
fn write_file_body<S: Read + Write + IoTimeout>(
    stream: &mut S,
    path: &std::path::Path,
    len: u64,
    conn_deadline: Instant,
) -> std::io::Result<()> {
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; STATIC_FILE_CHUNK];
    let mut sent: u64 = 0;
    while sent < len {
        let want = usize::try_from(len - sent).unwrap_or(usize::MAX).min(buf.len());
        let n = match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let deadline = (Instant::now() + FRAME_DEADLINE).min(conn_deadline);
        write_frame_all_tcp(stream, &buf[..n], deadline)?;
        sent += n as u64;
    }
    if sent != len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "static file changed while streaming",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_head() {
        let r = parse_head(b"POST /rpc?to=1.2.3.4%3A9393 HTTP/1.1\r\nHost: x\r\nContent-Length: 12").unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/rpc");
        assert_eq!(r.query.as_deref(), Some("to=1.2.3.4%3A9393"));
        assert_eq!(r.content_length, Some(12));
        assert!(r.keep_alive);
        assert!(parse_head(b"GET x HTTP/1.1").is_none(), "target must be absolute path");
        assert!(parse_head(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2").is_none());
        assert!(parse_head(b"GET / HTTP/1.0").is_some_and(|r| !r.keep_alive));
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("1.2.3.4%3A9393").as_deref(), Some("1.2.3.4:9393"));
        assert_eq!(percent_decode("%5B%3A%3A1%5D%3A1").as_deref(), Some("[::1]:1"));
        assert!(percent_decode("%Z1").is_none());
        assert!(percent_decode("%4").is_none());
    }

    #[test]
    fn gateway_targets_are_public_ip_literals() {
        let opts = HttpOptions { gateway: true, ..Default::default() };
        assert!(forward_target("8.8.8.8:9393", &opts).is_some());
        assert!(forward_target("127.0.0.1:9393", &opts).is_none());
        assert!(forward_target("192.168.1.2:9393", &opts).is_none());
        assert!(forward_target("example.com:9393", &opts).is_none());
        assert!(forward_target("8.8.8.8:0", &opts).is_none());
        let private = HttpOptions { gateway: true, gateway_private: true, ..Default::default() };
        assert!(forward_target("127.0.0.1:9393", &private).is_some());
    }

    #[test]
    fn static_paths_are_confined() {
        let dir = std::env::temp_dir().join(format!("kamelio-http-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), b"<html>").unwrap();
        std::fs::write(dir.join("assets/a.js"), b"x").unwrap();
        let opts = HttpOptions { web_root: Some(dir.clone()), ..Default::default() };
        let r = static_file("/", &opts);
        assert_eq!(r.status, 200);
        assert!(r.extra.iter().any(|(k, _)| *k == "Content-Security-Policy"));
        assert!(r.extra.iter().any(|(k, v)| *k == "Cache-Control" && v == "no-cache"));
        let asset = static_file("/assets/a.js", &opts);
        assert_eq!(asset.content_type, "text/javascript; charset=utf-8");
        assert!(asset.extra.iter().any(|(k, v)| *k == "Cache-Control" && v.contains("immutable")));
        for bad in ["/../x", "/assets/../index.html", "/.git/config", "//etc/passwd", "/a%2e%2e"] {
            assert_eq!(static_file(bad, &opts).status, 404, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_files_stream_without_size_cap() {
        // ONNX モデル(約 13 MiB)や ONNX Runtime の wasm(約 15 MiB)を配信できることが
        // ブラウザ版の画像モデレーションの前提。以前は 8 MiB 上限つきで全読みしていたため
        // 上限を超えたファイルが 404 になり判定系が静かに停止していた(2026-12-14 の事故)。
        // 分割送信になった今はサイズ上限がなく、同時接続数に比例したメモリも使わない。
        let dir = std::env::temp_dir().join(format!("kamelio-http-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut big = vec![0u8; 9 * 1024 * 1024 + 123];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        std::fs::write(dir.join("big.wasm"), &big).unwrap();
        let opts = HttpOptions { web_root: Some(dir.clone()), ..Default::default() };
        let r = static_file("/big.wasm", &opts);
        assert_eq!(r.status, 200);
        assert_eq!(r.content_type, "application/wasm");
        assert!(r.body.is_empty(), "大きなファイルはメモリに載せない");
        let (_, len) = r.body_file.clone().expect("file-backed body");
        assert_eq!(len, big.len() as u64);

        // 実際の接続で write_response がヘッダと内容をそのまま流すことを確かめる。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let mut server = listener.accept().unwrap().0;
        let deadline = Instant::now() + Duration::from_secs(30);
        let writer = std::thread::spawn(move || {
            write_response(&mut server, &r, false, true, deadline).unwrap();
        });
        let mut head_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !head_buf.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            head_buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head_buf).into_owned();
        let clen: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .and_then(|v| v.trim().parse().ok())
            .expect("content-length header");
        assert_eq!(clen, big.len());
        let mut got = vec![0u8; clen];
        client.read_exact(&mut got).unwrap();
        writer.join().unwrap();
        assert_eq!(got, big, "ストリーミングされた内容はファイルと一致する");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rpc_over_http_roundtrip() {
        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();
        let payload = Request::ListNodes.encode().unwrap();
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let req = parse_head(b"POST /rpc HTTP/1.1\r\nContent-Length: 1").unwrap();
        let r = rpc(&req, &frame, &node, &HttpOptions::default());
        assert_eq!(r.status, 200);
        let len = u32::from_be_bytes([r.body[0], r.body[1], r.body[2], r.body[3]]) as usize;
        assert_eq!(len, r.body.len() - 4);
        assert!(matches!(Response::decode(&r.body[4..]).unwrap(), Response::Nodes { .. }));
        // 長さの合わないフレーム・中継の無効時は拒否する。
        assert_eq!(rpc(&req, &frame[..frame.len() - 1], &node, &HttpOptions::default()).status, 400);
        let fwd = parse_head(b"POST /rpc?to=8.8.8.8%3A1 HTTP/1.1").unwrap();
        assert_eq!(rpc(&fwd, &frame, &node, &HttpOptions::default()).status, 403);
        let info = parse_head(b"GET /kamelio-node.json HTTP/1.1").unwrap();
        let gw = HttpOptions { gateway: true, ..Default::default() };
        let r = route(&info, &[], &node, &gw);
        assert_eq!(r.body, br#"{"kamelio":1,"gateway":true,"isolated":false}"#);
        let adv = HttpOptions { advertise: Some("1.2.3.4:9393".into()), isolated: true, ..Default::default() };
        assert_eq!(node_info_json(&adv), r#"{"kamelio":1,"gateway":false,"isolated":true,"advertise":"1.2.3.4:9393"}"#);
        let bad = HttpOptions { advertise: Some("x\"y:1".into()), ..Default::default() };
        assert!(!node_info_json(&bad).contains("advertise"));
    }

    #[test]
    fn onion_gateway_validation_and_forwarding() {
        let valid_v3 = "htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion:9393";
        assert!(is_valid_onion_target(valid_v3));
        assert!(!is_valid_onion_target("short.onion:9393"));
        assert!(!is_valid_onion_target("htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion:0"));
        assert!(!is_valid_onion_target("htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hra1.onion:9393"));
        assert!(!is_valid_onion_target("8.8.8.8:9393"));

        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();
        let payload = Request::ListNodes.encode().unwrap();
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let req_line = format!("POST /rpc?to={}%3A9393 HTTP/1.1", valid_v3.strip_suffix(":9393").unwrap());
        let req = parse_head(req_line.as_bytes()).unwrap();

        // forwarder 未設定時は 403、onion_gateway も出ない。
        let gw = HttpOptions { gateway: true, ..Default::default() };
        assert!(!node_info_json(&gw).contains("onion_gateway"));
        assert_eq!(rpc(&req, &frame, &node, &gw).status, 403);

        // forwarder 設定時は onion_gateway:true を返し、正常な応答フレームを中継できる。
        let resp_bytes = Response::Nodes { addrs: vec![] }.encode().unwrap().to_vec();
        gw.onion_forwarder
            .set(Arc::new(move |_peer, _frame| Ok(resp_bytes.clone())))
            .ok();
        assert!(node_info_json(&gw).contains("\"onion_gateway\":true"));
        let r = rpc(&req, &frame, &node, &gw);
        assert_eq!(r.status, 200);
        assert!(matches!(Response::decode(&r.body[4..]).unwrap(), Response::Nodes { .. }));
    }
}

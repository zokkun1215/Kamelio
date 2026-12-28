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
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use web_time::Instant;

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
    /// ノード運営者のアカウント ID(64 桁 16 進、任意)。
    /// 運営者のプロフィール(ProfileExt.operator_nodes)と advertise が相互一致したときだけ検証済みバッジを付ける。
    pub operator: Option<String>,
    /// ノード個別情報(JSON)のファイル。`/kamelio-node.json` の `operatorInfo` に載せる。
    pub node_info_path: Option<PathBuf>,
    /// 新規メールボックス登録に要求する PoW ビット数(0 なら要求しない)。
    pub register_pow: u8,
    /// 音声スペース API(招待制・E2EE)。無効なら `/space/config` が enabled=false を返す。
    pub space: Option<Arc<crate::space::SpaceService>>,
}

impl std::fmt::Debug for HttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOptions")
            .field("web_root", &self.web_root)
            .field("gateway", &self.gateway)
            .field("gateway_private", &self.gateway_private)
            .field("isolated", &self.isolated)
            .field("advertise", &self.advertise)
            .field("operator", &self.operator)
            .field("node_info_path", &self.node_info_path)
            .field("register_pow", &self.register_pow)
            .field("space", &self.space.is_some())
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
/// 中継先への接続タイムアウト。ブラウザ版は単一 Worker で待つため短く打ち切る。
const FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// 中継先との 1 フレームの送受信期限(接続タイムアウトと合わせてブラウザの
/// 中継 XHR タイムアウト 14 秒の内側に収める)。
const FORWARD_FRAME_DEADLINE: Duration = Duration::from_secs(8);

// --- 中継先ごとのコネクションプール ---
// PEX で配られた第三者ノードへの中継がゲートウェイの IP から 1 RPC ごとに新規 TCP で
// 集中すると、先方の 1 送信元あたり同時接続上限(MAX_CONNECTIONS_PER_SOURCE = 16)を
// 全利用者で超えて 502 が多発する。宛先ごとに接続を使い回し、同時接続数を上限で抑える。
/// 宛先 1 つあたりの同時接続の上限(先方の 16 より十分小さく取る)。
const POOL_MAX_ACTIVE: usize = 12;
/// 宛先 1 つあたりに保持するアイドル接続の数。
const POOL_MAX_IDLE: usize = 8;
/// プールを保持する宛先の数(使っていないものから捨てる)。
const POOL_MAX_TARGETS: usize = 32;
/// アイドル接続を使い回す期限(先方の無通信切断 IO_TIMEOUT = 30s より短く)。
const POOL_IDLE_TTL: Duration = Duration::from_secs(15);
/// 1 接続の最大利用年齢(先方の MAX_CONN_LIFETIME = 600s より短く)。
const POOL_CONN_MAX_AGE: Duration = Duration::from_secs(540);
/// 同時接続枠の空きを待つ上限の時間。
const POOL_SLOT_WAIT: Duration = Duration::from_secs(3);

/// HTML に付けるコンテンツセキュリティポリシー。ノードへの通信は任意の http(s) 先、
/// スクリプトは同一オリジンと WebAssembly だけ。
const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; \
connect-src 'self' http: https: ws: wss:; img-src 'self' data: blob:; media-src 'self' data: blob:; \
style-src 'self' 'unsafe-inline'; \
font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

struct HttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    content_length: Option<usize>,
    keep_alive: bool,
    chunked: bool,
    /// `Accept-Encoding` ヘッダー(小文字化・結合済み)。
    accept_encoding: String,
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
        // 接続寿命の残りが短い間に keep-alive で応答すると、次のリクエスト送信直後に
        // 寿命切れで閉じられてプロキシ(Caddy)側に 502 が出ることがある。余裕がなければ
        // ここで明示的に Connection: close で閉じる。
        let keep = req.keep_alive
            && resp.status < 400
            && conn_deadline.saturating_duration_since(Instant::now()) > IO_TIMEOUT + Duration::from_secs(5);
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
    let mut accept_encoding = String::new();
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
            "accept-encoding" => {
                if !accept_encoding.is_empty() {
                    accept_encoding.push(',');
                }
                accept_encoding.push_str(&value.to_ascii_lowercase());
            }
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
        accept_encoding,
    })
}

fn route(req: &HttpRequest, body: &[u8], node: &Arc<Mutex<MailboxNode>>, opts: &HttpOptions) -> HttpResponse {
    if let Some(reply) = crate::space::handle(opts.space.as_deref(), &req.method, &req.path, body) {
        return HttpResponse {
            status: reply.status,
            reason: reply.reason,
            content_type: "application/json; charset=utf-8",
            body: reply.body,
            body_file: None,
            extra: vec![("Cache-Control", "no-store".into())],
        };
    }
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
        ("GET" | "HEAD", p) if p.starts_with("/obj/") => serve_object(req, node, opts),
        ("GET", "/node-info") => gateway_node_info(req, opts),
        ("GET" | "HEAD", "/kamelio-node.json") => HttpResponse {
            status: 200,
            reason: "OK",
            content_type: "application/json",
            body: node_info_json(opts).into_bytes(),
            body_file: None,
            extra: vec![("Cache-Control", "no-store".into())],
        },
        ("GET" | "HEAD", _) => static_file(&req.path, &req.accept_encoding, opts),
        _ => HttpResponse::text(405, "Method Not Allowed", "method not allowed"),
    }
}

/// ノード個別情報(運営規約の別紙)。値はすべて文字列で、`/kamelio-node.json` の
/// `operatorInfo` にだけ出す。未信頼のファイル・上流ノードの JSON をそのまま
/// 返さないため、項目・長さ・制御文字をここで正規化する。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeOperatorInfo {
    pub name: String,
    pub operator: String,
    pub contact: String,
    pub jurisdiction: String,
    pub logging: String,
    pub extra_policy: String,
    pub policy_url: String,
    pub transparency_url: String,
    pub updated_at: String,
}

fn json_escape_into(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

fn clean_info_text(value: &str, max_chars: usize, multiline: bool) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in value.trim().chars() {
        if count >= max_chars {
            break;
        }
        match ch {
            '\r' => continue,
            '\n' if multiline => out.push('\n'),
            '\n' | '\t' => out.push(' '),
            c if c.is_control() => continue,
            c => out.push(c),
        }
        count += 1;
    }
    out.trim().to_string()
}

impl NodeOperatorInfo {
    pub fn has_any(&self) -> bool {
        !self.name.is_empty()
            || !self.operator.is_empty()
            || !self.contact.is_empty()
            || !self.jurisdiction.is_empty()
            || !self.logging.is_empty()
            || !self.extra_policy.is_empty()
            || !self.policy_url.is_empty()
            || !self.transparency_url.is_empty()
            || !self.updated_at.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"name\":\"");
        json_escape_into(&mut out, &self.name);
        out.push_str("\",\"operator\":\"");
        json_escape_into(&mut out, &self.operator);
        out.push_str("\",\"contact\":\"");
        json_escape_into(&mut out, &self.contact);
        out.push_str("\",\"jurisdiction\":\"");
        json_escape_into(&mut out, &self.jurisdiction);
        out.push_str("\",\"logging\":\"");
        json_escape_into(&mut out, &self.logging);
        out.push_str("\",\"extraPolicy\":\"");
        json_escape_into(&mut out, &self.extra_policy);
        out.push_str("\",\"policyUrl\":\"");
        json_escape_into(&mut out, &self.policy_url);
        out.push_str("\",\"transparencyUrl\":\"");
        json_escape_into(&mut out, &self.transparency_url);
        out.push_str("\",\"updatedAt\":\"");
        json_escape_into(&mut out, &self.updated_at);
        out.push_str("\"}");
        out
    }
}

/// ノード個別情報の項目を正規化する。値が文字列でない項目は空として扱う。
pub fn sanitize_operator_info(value: &serde_json::Value) -> Option<NodeOperatorInfo> {
    let obj = value.as_object()?;
    let field = |key: &str| obj.get(key).and_then(|v| v.as_str()).unwrap_or("");
    let info = NodeOperatorInfo {
        name: clean_info_text(field("name"), 100, false),
        operator: clean_info_text(field("operator"), 100, false),
        contact: clean_info_text(field("contact"), 300, false),
        jurisdiction: clean_info_text(field("jurisdiction"), 100, false),
        logging: clean_info_text(field("logging"), 500, true),
        extra_policy: clean_info_text(field("extraPolicy"), 2000, true),
        policy_url: clean_info_text(field("policyUrl"), 300, false),
        transparency_url: clean_info_text(field("transparencyUrl"), 300, false),
        updated_at: clean_info_text(field("updatedAt"), 40, false),
    };
    Some(info)
}

/// ノード個別情報の JSON ファイル(トップレベルのオブジェクト)を読む。
/// ファイルが無ければ `Ok(None)`、大きすぎる・壊れた JSON は `Err`。
pub fn read_operator_info_file(path: &Path) -> Result<Option<NodeOperatorInfo>, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = path;
        return Ok(None);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        const MAX_INFO_FILE: u64 = 64 * 1024;
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read node info file: {e}")),
        };
        if meta.len() > MAX_INFO_FILE {
            return Err("node info file is too large (max 64 KiB)".into());
        }
        let bytes = std::fs::read(path).map_err(|e| format!("cannot read node info file: {e}"))?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| "node info file is not UTF-8".to_string())?;
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| format!("node info file is not valid JSON: {e}"))?;
        sanitize_operator_info(&value)
            .map(Some)
            .ok_or_else(|| "node info file must be a JSON object".to_string())
    }
}

/// `/kamelio-node.json` の中身。アドレスは IP:ポートの形だけを出す。
fn node_info_json(opts: &HttpOptions) -> String {
    let advertise = opts
        .advertise
        .as_deref()
        .filter(|a| {
            kamelio_delivery::valid_node_addr(a)
                && !kamelio_delivery::is_onion_addr(a)
                && a.bytes().all(|c| c.is_ascii_graphic() && c != b'"' && c != b'\\')
        });
    let operator = opts
        .operator
        .as_deref()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    // objget: GET /obj/<sha256> で内容アドレスの添付オブジェクトを配信できる。
    let mut out = format!(
        "{{\"kamelio\":1,\"gateway\":{},\"isolated\":{},\"objget\":true",
        opts.gateway, opts.isolated
    );
    if let Some(a) = advertise {
        out.push_str(&format!(",\"advertise\":\"{a}\""));
    }
    if let Some(op) = operator {
        out.push_str(&format!(",\"operator\":\"{}\"", op.to_ascii_lowercase()));
    }
    if opts.register_pow > 0 {
        out.push_str(&format!(",\"registerPow\":{}", opts.register_pow));
    }
    if let Some(info) = opts
        .node_info_path
        .as_deref()
        .and_then(|p| read_operator_info_file(p).ok().flatten())
        .filter(NodeOperatorInfo::has_any)
    {
        out.push_str(",\"operatorInfo\":");
        out.push_str(&info.to_json());
    }
    out.push('}');
    out
}

/// ノードの `/kamelio-node.json` から取り出した運営者情報。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeInfo {
    pub operator: Option<String>,
    pub advertise: Option<String>,
    pub register_pow: Option<u8>,
    pub operator_info: Option<NodeOperatorInfo>,
}

/// ノード個別情報の JSON ファイルを書く(管理 GUI 用)。
#[cfg(not(target_arch = "wasm32"))]
pub fn write_operator_info_file(path: &Path, info: &NodeOperatorInfo) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid node info path".to_string())?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{name}.tmp-{}-{nanos}-{seq}",
        std::process::id()
    ));
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot write node info file: {e}"))?;
        f.write_all(info.to_json().as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("cannot write node info file: {e}"))?;
    }
    if std::fs::rename(&tmp, path).is_err() {
        // Windows では既存ファイルへの rename が失敗するため、一度消してからやり直す。
        let _ = std::fs::remove_file(path);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("cannot replace node info file".into());
        }
    }
    Ok(())
}

/// ノード個別情報の JSON ファイル(トップレベルのオブジェクト)を読む。
pub fn parse_operator_info_json(body: &str) -> Option<NodeOperatorInfo> {
    let v: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    sanitize_operator_info(&v)
}

fn encode_node_info_json(info: &NodeInfo) -> Vec<u8> {
    let mut out = String::from("{\"kamelio\":1");
    if let Some(ref op) = info.operator {
        out.push_str(",\"operator\":\"");
        json_escape_into(&mut out, op);
        out.push('"');
    }
    if let Some(ref adv) = info.advertise {
        out.push_str(",\"advertise\":\"");
        json_escape_into(&mut out, adv);
        out.push('"');
    }
    if let Some(pow) = info.register_pow {
        out.push_str(&format!(",\"registerPow\":{pow}"));
    }
    if let Some(ref oi) = info.operator_info {
        if oi.has_any() {
            out.push_str(",\"operatorInfo\":");
            out.push_str(&oi.to_json());
        }
    }
    out.push('}');
    out.into_bytes()
}

/// `/kamelio-node.json` の JSON 本文から `operator` と `advertise` を取り出す。
/// 形式が JSON オブジェクトでなければ `None`。値の妥当性(64 hex・公開アドレス形式)も検査する。
pub fn parse_node_info_json(body: &str) -> Option<NodeInfo> {
    let trimmed = body.trim();
    let v: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let obj = v.as_object()?;
    let operator = obj
        .get("operator")
        .and_then(|x| x.as_str())
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    let advertise = obj
        .get("advertise")
        .and_then(|x| x.as_str())
        .filter(|v| {
            kamelio_delivery::valid_node_addr(v)
                && !kamelio_delivery::is_onion_addr(v)
                && v.bytes().all(|c| c.is_ascii_graphic() && c != b'"' && c != b'\\')
        })
        .map(str::to_string);
    let register_pow = obj
        .get("registerPow")
        .and_then(|x| x.as_u64())
        .and_then(|n| u8::try_from(n).ok())
        .filter(|n| *n > 0 && *n <= kamelio_delivery::pow::MAX_NODE_POW_BITS);
    let operator_info = obj
        .get("operatorInfo")
        .and_then(sanitize_operator_info)
        .filter(NodeOperatorInfo::has_any);
    Some(NodeInfo {
        operator,
        advertise,
        register_pow,
        operator_info,
    })
}

/// `/kamelio-node.json` の JSON 本文から `"operator":"<64hex>"` を取り出す。
pub fn parse_operator_from_node_json(body: &str) -> Option<String> {
    parse_node_info_json(body)?.operator
}

/// `/kamelio-node.json` の応答を読む最大バイト数。
/// `operatorInfo` は各フィールドの文字数上限の合計が約 3700 文字あり、
/// UTF-8 の日本語などでは 4 KiB を超えるため余裕を持たせる。
const MAX_NODE_INFO_RESPONSE: usize = 64 * 1024;

/// 任意の `Read + Write` ストリーム上で `/kamelio-node.json` を取得する
/// (組み込み Tor クライアント経由の運営者確認用)。
///
/// HTTP/1.0 で Connection: close を送り、応答は `MAX_NODE_INFO_RESPONSE` まで読む。
/// 読み取りループ全体に 2 秒の期限を置き、ストリーム側の 1 回の読み出し期限と
/// 併せて低速応答での無期限ハングを防ぐ。未信頼入力(ノードの応答)なので panic しない。
pub fn fetch_node_info_over_stream<S: Read + Write>(
    mut stream: S,
    host: &str,
) -> Option<NodeInfo> {
    if host.is_empty()
        || host.len() > 320
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\t')
    {
        return None;
    }
    let req = format!("GET /kamelio-node.json HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let deadline = Instant::now() + Duration::from_secs(2);
    stream.write_all(req.as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut header_end: Option<usize> = None;
    let mut expected_total: Option<usize> = None;
    let mut interrupted = 0u8;
    while buf.len() < MAX_NODE_INFO_RESPONSE {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(total) = expected_total {
            if buf.len() >= total {
                break;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let body_start = pos + 4;
                        header_end = Some(body_start);
                        if let Ok(head_str) = std::str::from_utf8(&buf[..pos]) {
                            for line in head_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        if let Ok(len) = v.trim().parse::<usize>() {
                                            expected_total = Some(body_start.saturating_add(len));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                interrupted = interrupted.saturating_add(1);
                if interrupted > 8 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let body_start = header_end?;
    let head = std::str::from_utf8(&buf[..body_start - 4]).ok()?;
    let mut status = head.lines().next()?.split_whitespace();
    let version = status.next()?;
    let code = status.next()?;
    if !version.starts_with("HTTP/1.") || code != "200" {
        return None;
    }
    let end = expected_total.map(|t| t.min(buf.len())).unwrap_or(buf.len());
    if end < body_start {
        return None;
    }
    let text = std::str::from_utf8(&buf[body_start..end]).ok()?;
    parse_node_info_json(text)
}

#[cfg(not(target_arch = "wasm32"))]
fn fetch_node_json_body_from_sock(
    sock: std::net::SocketAddr,
    timeout: Duration,
) -> Option<Vec<u8>> {
    if sock.port() == 0 {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let remaining = || -> Option<Duration> {
        let d = deadline.checked_duration_since(Instant::now())?;
        (!d.is_zero()).then_some(d)
    };
    let mut stream = std::net::TcpStream::connect_timeout(&sock, remaining()?).ok()?;
    let _ = stream.set_write_timeout(Some(remaining()?));
    // HTTP/1.0 を使い chunked 転送や keep-alive による 2 秒待ちを避ける。
    let req = format!(
        "GET /kamelio-node.json HTTP/1.0\r\nHost: {sock}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut header_end: Option<usize> = None;
    let mut expected_total: Option<usize> = None;
    while buf.len() < MAX_NODE_INFO_RESPONSE {
        if let Some(total) = expected_total {
            if buf.len() >= total {
                break;
            }
        }
        let Some(rem) = remaining() else { break };
        if stream.set_read_timeout(Some(rem)).is_err() {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let body_start = pos + 4;
                        header_end = Some(body_start);
                        if let Ok(head_str) = std::str::from_utf8(&buf[..pos]) {
                            for line in head_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        if let Ok(len) = v.trim().parse::<usize>() {
                                            expected_total = Some(body_start.saturating_add(len));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    let body_start = header_end?;
    let head = std::str::from_utf8(&buf[..body_start - 4]).ok()?;
    let mut status = head.lines().next()?.split_whitespace();
    let version = status.next()?;
    let code = status.next()?;
    if !version.starts_with("HTTP/1.") || code != "200" {
        return None;
    }
    let end = expected_total.map(|t| t.min(buf.len())).unwrap_or(buf.len());
    Some(buf[body_start..end].to_vec())
}

/// ゲートウェイ経由で対象ノードの `/kamelio-node.json` を返す(ブラウザ版の運営者確認用)。
/// 対象は `/rpc?to=` と同じ規則(公開 IP リテラル。`--gateway-private` のローカル検証時のみ私有も可)。
fn gateway_node_info(req: &HttpRequest, opts: &HttpOptions) -> HttpResponse {
    if !opts.gateway {
        return HttpResponse::text(403, "Forbidden", "gateway disabled");
    }
    let to = req
        .query
        .as_deref()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("to=")))
        .and_then(percent_decode);
    let Some(to) = to else {
        return HttpResponse::text(400, "Bad Request", "missing to");
    };
    let Some(sa) = forward_target(&to, opts) else {
        return HttpResponse::text(403, "Forbidden", "destination not allowed");
    };
    #[cfg(not(target_arch = "wasm32"))]
    let body = fetch_node_json_body_from_sock(sa, Duration::from_secs(2));
    #[cfg(target_arch = "wasm32")]
    let body: Option<Vec<u8>> = {
        let _ = sa;
        None
    };
    let Some(body) = body else {
        return HttpResponse::text(502, "Bad Gateway", "node unreachable");
    };
    let Some(text) = std::str::from_utf8(&body).ok() else {
        return HttpResponse::text(502, "Bad Gateway", "bad response");
    };
    let Some(info) = parse_node_info_json(text) else {
        return HttpResponse::text(502, "Bad Gateway", "bad response");
    };
    if !text.contains("\"kamelio\"") {
        return HttpResponse::text(502, "Bad Gateway", "bad response");
    }
    // 上流の生の本文をそのまま返さず、検証済みの最小フィールドだけを再構築して返す。
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/json",
        body: encode_node_info_json(&info),
        body_file: None,
        extra: vec![("Cache-Control", "no-store".into())],
    }
}

/// 指定ノードの `GET /kamelio-node.json` から運営者情報を取得する。
/// 接続失敗・タイムアウト・未設定時は `None`。未信頼入力で panic しない。
/// 公開 IP リテラルに限定し、全体の待ち時間(2 秒)を上限にする(任意の IP への SSRF 防止)。
#[cfg(not(target_arch = "wasm32"))]
pub fn fetch_node_info(addr: &str) -> Option<NodeInfo> {
    if !kamelio_delivery::routable_discovered_addr(addr) {
        return None;
    }
    let sock: std::net::SocketAddr = addr.parse().ok()?;
    if sock.port() == 0 {
        return None;
    }
    let body = fetch_node_json_body_from_sock(sock, Duration::from_secs(2))?;
    parse_node_info_json(std::str::from_utf8(&body).ok()?)
}

/// 指定ノードの `operator` フィールド(64 桁 16 進)だけを取得する。
#[cfg(not(target_arch = "wasm32"))]
pub fn fetch_node_operator(addr: &str) -> Option<String> {
    fetch_node_info(addr)?.operator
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
                Err(ForwardError::Busy) => return HttpResponse::text(503, "Service Unavailable", "relay busy"),
                Err(ForwardError::Unreachable) => return HttpResponse::text(502, "Bad Gateway", "node unreachable"),
            }
        }
    };
    frame_response(payload)
}

/// 16 進の文字列をバイト列に戻す(大小どちらも受ける)。
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

fn not_found() -> HttpResponse {
    let mut r = HttpResponse::text(404, "Not Found", "not found");
    // あとから届くことがあるので失敗はキャッシュさせない。
    r.extra.push(("Cache-Control", "no-store".into()));
    r
}

/// 内容がキー(内容の SHA-256)と一致するときだけ本文を返す。
/// 自己証明の照合を配信側でも行うのは、中継先が偽の内容を返して
/// ブラウザのキャッシュが汚れるのを防ぐため(利用側も照合するが、
/// キャッシュは URL 単位なので汚れた応答が残ると後の正しい取得まで失敗する)。
fn object_response(key: &[u8], object: &[u8]) -> HttpResponse {
    if kamelio_crypto::hash::sha256(object)[..] != *key {
        return not_found();
    }
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/octet-stream",
        body: object.to_vec(),
        body_file: None,
        // 内容アドレスなので中身は変わらない。ブラウザに長く持たせる。
        extra: vec![("Cache-Control", "public, max-age=31536000, immutable".into())],
    }
}

/// `GET /obj/<sha256 の hex>`: 暗号化添付のオブジェクト(内容アドレスの不変の暗号文)を
/// そのまま返す。ブラウザ版が並列の通常 HTTP 取得とブラウザキャッシュを使えるようにする
/// ための受け口で、応答は RPC の GetObject と同じ内容(新たに見えるものは無い)。
/// `?to=` を付けると `/rpc` と同じ規則で他のノードに問い合わせて取り寄せる
/// (ゲートウェイが有効なときだけ)。
fn serve_object(req: &HttpRequest, node: &Arc<Mutex<MailboxNode>>, opts: &HttpOptions) -> HttpResponse {
    let hexpart = &req.path["/obj/".len()..];
    let Some(key) = hex_decode(hexpart) else {
        return not_found();
    };
    if key.len() != 32 {
        return not_found();
    }
    let to = req
        .query
        .as_deref()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("to=")))
        .and_then(percent_decode);
    match to {
        None => {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let object = {
                let Ok(mut n) = node.lock() else {
                    return HttpResponse::text(503, "Service Unavailable", "busy");
                };
                if n.is_denied(&key) {
                    None
                } else {
                    n.objects.get(crate::protocol::objkind::ATTACHMENT, &key, t).map(|(_, o)| o)
                }
            };
            match object {
                Some(o) => object_response(&key, &o),
                None => not_found(),
            }
        }
        Some(to) => {
            if !opts.gateway {
                return HttpResponse::text(403, "Forbidden", "gateway disabled");
            }
            // 中継する場合も、このノードが配信を拒否したものは取り寄せて配らない。
            let denied = node.lock().map(|n| n.is_denied(&key)).unwrap_or(false);
            if denied {
                return not_found();
            }
            let request = crate::protocol::Request::GetObject {
                kind: crate::protocol::objkind::ATTACHMENT,
                key: key.clone(),
            };
            let Ok(payload) = request.encode() else {
                return HttpResponse::text(500, "Internal Server Error", "encode");
            };
            let mut frame = Vec::with_capacity(payload.len() + 4);
            frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            frame.extend_from_slice(&payload);
            let payload = match forward(&to, &frame, opts) {
                Ok(p) => p,
                Err(ForwardError::Denied) => return HttpResponse::text(403, "Forbidden", "destination not allowed"),
                Err(ForwardError::Busy) => return HttpResponse::text(503, "Service Unavailable", "relay busy"),
                Err(ForwardError::Unreachable) => return HttpResponse::text(502, "Bad Gateway", "node unreachable"),
            };
            match crate::protocol::Response::decode(&payload) {
                Ok(crate::protocol::Response::Object { object, .. }) => object_response(&key, &object),
                Ok(_) => not_found(),
                Err(_) => HttpResponse::text(502, "Bad Gateway", "bad response"),
            }
        }
    }
}

#[derive(Debug)]
enum ForwardError {
    Denied,
    /// 宛先ごとの同時接続枠が空かなかった(一時的な混雑。HTTP 503 で返す)。
    Busy,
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

static FORWARD_POOLS: OnceLock<Mutex<std::collections::HashMap<SocketAddr, Arc<TargetPool>>>> =
    OnceLock::new();

struct TargetPool {
    addr: SocketAddr,
    mu: Mutex<PoolInner>,
    cv: Condvar,
}

#[derive(Default)]
struct PoolInner {
    idle: Vec<PooledConn>,
    active: usize,
    last_used: Option<Instant>,
}

struct PooledConn {
    stream: TcpStream,
    opened_at: Instant,
    last_used: Instant,
}

struct PoolLease {
    pool: Arc<TargetPool>,
    stream: Option<TcpStream>,
    opened_at: Instant,
    reused: bool,
    finished: bool,
}

impl PoolLease {
    fn exchange(&mut self, frame: &[u8]) -> ForwardAttempt {
        match self.stream.as_mut() {
            Some(s) => forward_exchange(s, frame),
            None => ForwardAttempt::Broken,
        }
    }

    /// 接続を返却する(reusable ならプールのアイドルに戻し、そうでなければ閉じる)。
    fn finish(mut self, reusable: bool) {
        self.recycle(reusable);
    }

    fn recycle(&mut self, reusable: bool) {
        if self.finished {
            return;
        }
        let mut inner = self.pool.mu.lock().unwrap_or_else(|e| e.into_inner());
        if reusable {
            if let Some(s) = self.stream.take() {
                if inner.idle.len() < POOL_MAX_IDLE {
                    inner.idle.push(PooledConn {
                        stream: s,
                        opened_at: self.opened_at,
                        last_used: Instant::now(),
                    });
                }
            }
        } else {
            self.stream.take();
        }
        inner.active = inner.active.saturating_sub(1);
        inner.last_used = Some(Instant::now());
        self.pool.cv.notify_one();
        self.finished = true;
    }
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        self.recycle(false);
    }
}

impl TargetPool {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            mu: Mutex::new(PoolInner::default()),
            cv: Condvar::new(),
        }
    }

    /// 期限切れのアイドル接続を閉じる。
    fn purge_expired(&self) {
        let now = Instant::now();
        let mut inner = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        inner.idle.retain(|c| {
            now.saturating_duration_since(c.last_used) < POOL_IDLE_TTL
                && now.saturating_duration_since(c.opened_at) < POOL_CONN_MAX_AGE
        });
    }

    /// 同時接続枠(または空きアイドル接続)を確保する。枠が満杯なら最大 POOL_SLOT_WAIT だけ待つ。
    /// ロックは TCP connect の間は手放す。
    fn acquire(self: &Arc<Self>) -> Result<PoolLease, ForwardError> {
        self.acquire_timeout(POOL_SLOT_WAIT)
    }

    fn acquire_timeout(self: &Arc<Self>, wait: Duration) -> Result<PoolLease, ForwardError> {
        let deadline = Instant::now() + wait;
        let mut inner = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let now = Instant::now();
            inner.idle.retain(|c| {
                now.saturating_duration_since(c.last_used) < POOL_IDLE_TTL
                    && now.saturating_duration_since(c.opened_at) < POOL_CONN_MAX_AGE
            });
            if let Some(c) = inner.idle.pop() {
                inner.active += 1;
                return Ok(PoolLease {
                    pool: Arc::clone(self),
                    stream: Some(c.stream),
                    opened_at: c.opened_at,
                    reused: true,
                    finished: false,
                });
            }
            if inner.active < POOL_MAX_ACTIVE {
                inner.active += 1;
                inner.last_used = Some(now);
                drop(inner);
                match TcpStream::connect_timeout(&self.addr, FORWARD_CONNECT_TIMEOUT) {
                    Ok(s) => {
                        s.set_nodelay(true).ok();
                        return Ok(PoolLease {
                            pool: Arc::clone(self),
                            stream: Some(s),
                            opened_at: Instant::now(),
                            reused: false,
                            finished: false,
                        });
                    }
                    Err(_) => {
                        let mut inner = self.mu.lock().unwrap_or_else(|e| e.into_inner());
                        inner.active = inner.active.saturating_sub(1);
                        self.cv.notify_one();
                        return Err(ForwardError::Unreachable);
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ForwardError::Busy);
            }
            let (guard, _) = self
                .cv
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|e| e.into_inner());
            inner = guard;
        }
    }
}

fn target_pool(sa: SocketAddr) -> Result<Arc<TargetPool>, ForwardError> {
    let map = FORWARD_POOLS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = guard.get(&sa) {
        return Ok(Arc::clone(p));
    }
    // 使われないまま残った期限切れのアイドル接続をここで解放する。
    for p in guard.values() {
        p.purge_expired();
    }
    if guard.len() >= POOL_MAX_TARGETS {
        // 開放中の接続を抱えないプールから、最後に使ってから時間が経ったものを捨てる。
        // 捨てても使用中のリースがあれば Arc で残り、最後のリース解放時に閉じる。
        let mut oldest: Option<(SocketAddr, Instant)> = None;
        for (k, p) in guard.iter() {
            let mut inner = p.mu.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            inner.idle.retain(|c| {
                now.saturating_duration_since(c.last_used) < POOL_IDLE_TTL
                    && now.saturating_duration_since(c.opened_at) < POOL_CONN_MAX_AGE
            });
            if inner.active != 0 {
                continue;
            }
            let t = inner.last_used.unwrap_or(now);
            if oldest.is_none_or(|(_, ot)| t < ot) {
                oldest = Some((*k, t));
            }
        }
        if let Some((k, _)) = oldest {
            guard.remove(&k);
        } else {
            // 全てのプールが使用中なら新規プールを作らず上限を守る(呼び出し側は Busy)。
            return Err(ForwardError::Busy);
        }
    }
    let pool = Arc::new(TargetPool::new(sa));
    guard.insert(sa, Arc::clone(&pool));
    Ok(pool)
}

enum ForwardAttempt {
    Ok(Vec<u8>),
    /// 書き込み中または応答ヘッダ受領前の切断系失敗(タイムアウトを除く)。アイドルから
    /// 取り出した接続が先方で閉じられていただけの可能性があるので、新規接続で 1 回だけやり直せる。
    ClosedEarly,
    /// ヘッダ受領後の失敗・フレーム上限超過・不正な応答。やり直さない。
    Broken,
}

/// 応答を 1 バイトも受け取る前の切断系失敗かどうか。
/// タイムアウト(TimedOut/WouldBlock)は先方が処理中の可能性があるため含めない。
fn closed_before_response(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::WriteZero
    )
}

fn forward_exchange(stream: &mut TcpStream, frame: &[u8]) -> ForwardAttempt {
    let deadline = Instant::now() + FORWARD_FRAME_DEADLINE;
    if let Err(e) = write_frame_all_tcp(stream, frame, deadline) {
        return if closed_before_response(&e) {
            ForwardAttempt::ClosedEarly
        } else {
            ForwardAttempt::Broken
        };
    }
    // 応答待ちのタイムアウト(TimedOut/WouldBlock)は先方が処理中の可能性があるため
    // 再試行しない。先方からの切断(EOF/リセット)だけを接続再利用の失敗とみなす。
    let hdr = match read_frame_body_tcp(stream, 4, deadline) {
        Ok(h) => h,
        Err(ref e) if closed_before_response(e) => return ForwardAttempt::ClosedEarly,
        Err(_) => return ForwardAttempt::Broken,
    };
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if len > MAX_FRAME_LEN {
        return ForwardAttempt::Broken;
    }
    let Ok(payload) = read_frame_body_tcp(stream, len as usize, deadline) else {
        return ForwardAttempt::Broken;
    };
    if Response::decode(&payload).is_err() {
        return ForwardAttempt::Broken;
    }
    ForwardAttempt::Ok(payload.to_vec())
}

/// フレームを中継先へ送り、応答フレームの本体を返す(応答も形を確かめる)。
/// 中継先は IP リテラルのみ(clearnet)。onion への中継は廃止した。
/// 宛先ごとのコネクションプールで接続を使い回し、先方の 1 送信元あたりの接続数上限を
/// 超えないようにする。
fn forward(to: &str, frame: &[u8], opts: &HttpOptions) -> Result<Vec<u8>, ForwardError> {
    let Some(sa) = forward_target(to, opts) else {
        return Err(ForwardError::Denied);
    };
    let pool = target_pool(sa)?;
    let mut lease = pool.acquire()?;
    match lease.exchange(frame) {
        ForwardAttempt::Ok(p) => {
            lease.finish(true);
            Ok(p)
        }
        ForwardAttempt::ClosedEarly if lease.reused => {
            lease.finish(false);
            let mut lease = pool.acquire()?;
            match lease.exchange(frame) {
                ForwardAttempt::Ok(p) => {
                    lease.finish(true);
                    Ok(p)
                }
                ForwardAttempt::ClosedEarly | ForwardAttempt::Broken => {
                    lease.finish(false);
                    Err(ForwardError::Unreachable)
                }
            }
        }
        ForwardAttempt::ClosedEarly | ForwardAttempt::Broken => {
            lease.finish(false);
            Err(ForwardError::Unreachable)
        }
    }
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

/// `Accept-Encoding` に gzip が含まれ、明示的に拒否(q=0)されていないか。
/// 明示的な gzip 指定をワイルドカードより優先する(`*, gzip;q=0` は拒否)。
fn accepts_gzip(header: &str) -> bool {
    let mut explicit: Option<bool> = None;
    let mut wildcard: Option<bool> = None;
    for part in header.split(',') {
        let mut it = part.trim().split(';');
        let enc = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        for p in it {
            let p = p.trim();
            if let Some(v) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                if let Ok(parsed) = v.trim().parse::<f32>() {
                    q = parsed;
                }
            }
        }
        let ok = q > 0.0;
        if enc == "gzip" || enc == "x-gzip" {
            explicit = Some(explicit.unwrap_or(false) || ok);
        } else if enc == "*" {
            wildcard = Some(wildcard.unwrap_or(false) || ok);
        }
    }
    explicit.or(wildcard).unwrap_or(false)
}

/// 事前圧縮した `.gz` サイドカーがあれば採用する。
/// 配布物はビルドごとに dist-web を作り直して全 `.gz` を再生成するので、
/// ファイル転送で mtime が前後しても圧縮版を使えるよう時刻は比べない。
fn gzip_sidecar(full: &std::path::Path) -> Option<(std::path::PathBuf, u64)> {
    let mut os = full.as_os_str().to_os_string();
    os.push(".gz");
    let gz = std::path::PathBuf::from(os);
    let gm = std::fs::metadata(&gz).ok()?;
    if !gm.is_file() || gm.len() == 0 {
        return None;
    }
    Some((gz, gm.len()))
}

fn is_compressible_content(content_type: &str) -> bool {
    content_type.starts_with("text/")
        || matches!(
            content_type,
            "application/json"
                | "application/wasm"
                | "application/manifest+json"
                | "image/svg+xml"
        )
}

/// 静的ファイル。パスは英数字と `._-/` だけを許し、`..` を含むものは拒否する。
/// 圧縮可能なファイルでは `.gz` サイドカー(ビルド時に生成)を Accept-Encoding に応じて返す。
fn static_file(path: &str, accept_encoding: &str, opts: &HttpOptions) -> HttpResponse {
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
    // ONNX モデルは octet-stream で配るが、ビルド時に .gz サイドカーを作って圧縮配信する。
    let compressible = is_compressible_content(content_type)
        || rel.to_ascii_lowercase().ends_with(".onnx");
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
    let mut body_file = (full.clone(), len);
    if compressible {
        extra.push(("Vary", "Accept-Encoding".to_string()));
        if accepts_gzip(accept_encoding) {
            if let Some((gz, gz_len)) = gzip_sidecar(&full) {
                body_file = (gz, gz_len);
                extra.push(("Content-Encoding", "gzip".to_string()));
            }
        }
    }
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type,
        body: Vec::new(),
        body_file: Some(body_file),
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

    /// テスト用の簡易 TCP 中継先サーバー。`one_per_conn` が true なら 1 応答ごとに接続を閉じる。
    fn spawn_mock_node(one_per_conn: bool) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let reply = Response::NotFound.encode().unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(reply.len() as u32).to_be_bytes());
        frame.extend_from_slice(&reply);
        let accepted_bg = std::sync::Arc::clone(&accepted);
        let stop_bg = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        // Windows では non-blocking リスナーの accept 結果は非ブロッキング属性を
                        // 継承するため、通常のブロッキングノードと同じ挙動に戻す。
                        s.set_nonblocking(false).unwrap();
                        accepted_bg.fetch_add(1, Ordering::Relaxed);
                        let frame = frame.clone();
                        let close_after_one = one_per_conn;
                        std::thread::spawn(move || {
                            let _ = s.set_nodelay(true);
                            loop {
                                let now = Instant::now();
                                let Ok(hdr) = read_frame_body_tcp(&mut s, 4, now + Duration::from_secs(3)) else {
                                    break;
                                };
                                let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                                if len > 1024 * 1024
                                    || read_frame_body_tcp(&mut s, len, now + Duration::from_secs(3)).is_err()
                                {
                                    break;
                                }
                                if write_frame_all_tcp(&mut s, &frame, now + Duration::from_secs(3)).is_err() {
                                    break;
                                }
                                if close_after_one {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, accepted, stop)
    }

    fn test_frame() -> Vec<u8> {
        let payload = Request::ListNodes.encode().unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn forward_pool_reuses_connections() {
        use std::sync::atomic::Ordering;
        let (addr, accepted, stop) = spawn_mock_node(false);
        let opts = HttpOptions { gateway: true, gateway_private: true, ..Default::default() };
        let frame = test_frame();
        for _ in 0..20 {
            let out = forward(&addr, &frame, &opts).unwrap();
            assert_eq!(Response::decode(&out).unwrap(), Response::NotFound);
        }
        assert!(
            accepted.load(Ordering::Relaxed) <= 2,
            "20 回の中継で接続を使い回すはず(accept 数 = {})",
            accepted.load(Ordering::Relaxed)
        );
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn forward_pool_retries_connection_closed_by_peer() {
        use std::sync::atomic::Ordering;
        // 先方が 1 応答ごとに接続を閉じるケース: プールから取り出した接続が既に閉じられて
        // いても、新規接続で 1 回再試行して成功する。
        let (addr, accepted, stop) = spawn_mock_node(true);
        let opts = HttpOptions { gateway: true, gateway_private: true, ..Default::default() };
        let frame = test_frame();
        for _ in 0..5 {
            assert!(forward(&addr, &frame, &opts).is_ok());
        }
        assert!(accepted.load(Ordering::Relaxed) >= 5);
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn forward_pool_limits_active_and_reports_busy() {
        use std::sync::atomic::Ordering;
        let (addr, _accepted, stop) = spawn_mock_node(false);
        let pool = target_pool(addr.parse().unwrap()).unwrap();
        let mut leases = Vec::new();
        for _ in 0..POOL_MAX_ACTIVE {
            leases.push(pool.acquire_timeout(Duration::from_millis(50)).unwrap());
        }
        assert!(matches!(
            pool.acquire_timeout(Duration::from_millis(50)),
            Err(ForwardError::Busy)
        ));
        let lease = leases.pop().unwrap();
        lease.finish(true);
        let again = pool.acquire_timeout(Duration::from_millis(50)).unwrap();
        again.finish(false);
        for l in leases {
            l.finish(false);
        }
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn node_info_operator_field_and_parser() {
        let acct = "AB".repeat(32);
        let opts = HttpOptions { operator: Some(acct.clone()), ..Default::default() };
        let json = node_info_json(&opts);
        assert!(json.contains(&format!("\"operator\":\"{}\"", "ab".repeat(32))), "{json}");
        assert_eq!(
            parse_operator_from_node_json(&format!("{{\"operator\":\"{}\"}}", acct)),
            Some("ab".repeat(32))
        );
        assert_eq!(parse_operator_from_node_json("{\"operator\":\"abc\"}"), None);
        assert_eq!(parse_operator_from_node_json("{\"operator\":\"zz\"}"), None);
        assert_eq!(parse_operator_from_node_json("{}"), None);
        // 不正な値(長さ・文字種)は JSON に出さない。
        for bad in ["ab".repeat(31), "zz".repeat(32), format!("{}g", "a".repeat(63))] {
            let opts = HttpOptions { operator: Some(bad), ..Default::default() };
            assert!(!node_info_json(&opts).contains("operator"));
        }
        // advertise と operator の両方を取り出し、advertise の形式不正は None にする。
        let full = format!(
            "{{\"kamelio\":1,\"gateway\":true,\"objget\":true,\"advertise\":\"168.138.222.165:9393\",\"operator\":\"{}\"}}",
            acct
        );
        let parsed = parse_node_info_json(&full).unwrap();
        assert_eq!(parsed.operator, Some("ab".repeat(32)));
        assert_eq!(parsed.advertise.as_deref(), Some("168.138.222.165:9393"));
        let bad_adv = "{\"kamelio\":1,\"advertise\":\"x\\\"y:1\"}";
        assert_eq!(parse_node_info_json(bad_adv).unwrap().advertise, None);
        assert!(parse_node_info_json("[]").is_none());
        assert!(parse_node_info_json("{} trailing").is_none());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn gateway_node_info_relays_node_json() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = format!(
            "{{\"kamelio\":1,\"gateway\":false,\"advertise\":\"8.8.8.8:9393\",\"operator\":\"{}\"}}",
            "ab".repeat(32)
        );
        let body_thread = body.clone();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_thread.len(),
                body_thread
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        let opts = HttpOptions { gateway: true, gateway_private: true, ..Default::default() };
        let req_line = format!(
            "GET /node-info?to={} HTTP/1.1",
            addr.to_string().replace(':', "%3A")
        );
        let req = parse_head(req_line.as_bytes()).unwrap();
        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();
        let r = route(&req, &[], &node, &opts);
        handle.join().unwrap();
        assert_eq!(r.status, 200);
        let body_str = String::from_utf8(r.body).unwrap();
        assert!(body_str.contains("\"kamelio\":1"));
        assert_eq!(parse_node_info_json(&body_str), parse_node_info_json(&body));
        assert!(r.extra.iter().any(|(k, v)| *k == "Cache-Control" && v == "no-store"));
        let denied = route(
            &req,
            &[],
            &node,
            &HttpOptions { gateway: false, gateway_private: true, ..Default::default() },
        );
        assert_eq!(denied.status, 403);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn fetch_node_operator_rejects_non_public_and_closed_addresses() {
        // ループバックや私有アドレスには接続しない(SSRF 防止)。
        for addr in ["127.0.0.1:9393", "192.168.1.2:9393", "[::1]:9393", "example.com:9393"] {
            assert_eq!(fetch_node_operator(addr), None, "{addr}");
        }
        // 公開 IP リテラルでない宛先には接続自体を行わない(panic もしない)。
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        assert_eq!(fetch_node_operator(&addr), None);
        l.set_nonblocking(true).unwrap();
        assert!(l.accept().is_err(), "拒否したアドレスへ接続しない");
    }

    #[test]
    fn static_paths_are_confined() {
        let dir = std::env::temp_dir().join(format!("kamelio-http-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), b"<html>").unwrap();
        std::fs::write(dir.join("assets/a.js"), b"x").unwrap();
        let opts = HttpOptions { web_root: Some(dir.clone()), ..Default::default() };
        let r = static_file("/", "", &opts);
        assert_eq!(r.status, 200);
        assert!(r.extra.iter().any(|(k, _)| *k == "Content-Security-Policy"));
        assert!(r.extra.iter().any(|(k, v)| *k == "Cache-Control" && v == "no-cache"));
        let asset = static_file("/assets/a.js", "", &opts);
        assert_eq!(asset.content_type, "text/javascript; charset=utf-8");
        assert!(asset.extra.iter().any(|(k, v)| *k == "Cache-Control" && v.contains("immutable")));
        for bad in ["/../x", "/assets/../index.html", "/.git/config", "//etc/passwd", "/a%2e%2e"] {
            assert_eq!(static_file(bad, "", &opts).status, 404, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gzip_sidecar_is_served_when_accepted() {
        let dir = std::env::temp_dir().join(format!("kamelio-http-gz-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        let orig = b"console.log('kamelio');".repeat(100);
        let gz = b"compressed-sidecar-bytes".to_vec();
        std::fs::write(dir.join("assets/app.js"), &orig).unwrap();
        std::fs::write(dir.join("assets/app.js.gz"), &gz).unwrap();
        let opts = HttpOptions { web_root: Some(dir.clone()), ..Default::default() };
        let req = parse_head(
            b"GET /assets/app.js HTTP/1.1\r\nAccept-Encoding: gzip, deflate, br",
        )
        .unwrap();
        assert!(accepts_gzip(&req.accept_encoding));
        let r = static_file("/assets/app.js", &req.accept_encoding, &opts);
        assert_eq!(r.status, 200);
        assert_eq!(r.content_type, "text/javascript; charset=utf-8");
        assert!(r.extra.iter().any(|(k, v)| *k == "Content-Encoding" && v == "gzip"));
        assert!(r.extra.iter().any(|(k, v)| *k == "Vary" && v == "Accept-Encoding"));
        let (path, len) = r.body_file.clone().expect("file-backed body");
        assert_eq!(path.file_name().and_then(|f| f.to_str()), Some("app.js.gz"));
        assert_eq!(len, gz.len() as u64);
        // q=0 や未指定では圧縮版を返さない。
        let plain = static_file("/assets/app.js", "gzip;q=0, br", &opts);
        assert!(!plain.extra.iter().any(|(k, _)| *k == "Content-Encoding"));
        let (path, len) = plain.body_file.clone().expect("file-backed body");
        assert_eq!(path.file_name().and_then(|f| f.to_str()), Some("app.js"));
        assert_eq!(len, orig.len() as u64);
        let none = static_file("/assets/app.js", "", &opts);
        assert!(none.extra.iter().any(|(k, v)| *k == "Vary" && v == "Accept-Encoding"));
        assert!(!accepts_gzip("deflate, br"));
        assert!(accepts_gzip("*"));
        assert!(!accepts_gzip("gzip;q=0.000"));
        assert!(!accepts_gzip("gzip;q=0.0"));
        assert!(accepts_gzip("gzip; Q=0.5"));
        assert!(accepts_gzip("br, *;q=0.5"));
        assert!(!accepts_gzip("*, gzip;q=0"));
        assert!(accepts_gzip("x-gzip"));
        // octet-stream 配信の ONNX モデルもサイドカーがあれば圧縮版を返す。
        std::fs::write(dir.join("assets/model.onnx"), b"model-bytes").unwrap();
        std::fs::write(dir.join("assets/model.onnx.gz"), b"model-gz").unwrap();
        let model = static_file("/assets/model.onnx", "gzip", &opts);
        assert_eq!(model.content_type, "application/octet-stream");
        assert!(model.extra.iter().any(|(k, v)| *k == "Content-Encoding" && v == "gzip"));
        let (_, len) = model.body_file.clone().expect("file-backed body");
        assert_eq!(len, b"model-gz".len() as u64);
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
        let r = static_file("/big.wasm", "", &opts);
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
        assert_eq!(r.body, br#"{"kamelio":1,"gateway":true,"isolated":false,"objget":true}"#);
        let adv = HttpOptions { advertise: Some("1.2.3.4:9393".into()), isolated: true, ..Default::default() };
        assert_eq!(node_info_json(&adv), r#"{"kamelio":1,"gateway":false,"isolated":true,"objget":true,"advertise":"1.2.3.4:9393"}"#);
        let bad = HttpOptions { advertise: Some("x\"y:1".into()), ..Default::default() };
        assert!(!node_info_json(&bad).contains("advertise"));
        let onion = HttpOptions {
            advertise: Some("htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion:9393".into()),
            ..Default::default()
        };
        assert!(!node_info_json(&onion).contains("advertise"), "廃止した onion は告知しない");
        let onion_dot = HttpOptions {
            advertise: Some("htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion.:9393".into()),
            ..Default::default()
        };
        assert!(!node_info_json(&onion_dot).contains("advertise"), "末尾ドット付き onion も告知しない");
        assert!(parse_node_info_json(r#"{"kamelio":1,"advertise":"x.onion.:9393"}"#)
            .unwrap()
            .advertise
            .is_none());
    }

    #[test]
    fn onion_targets_are_rejected_by_the_gateway() {
        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();
        let valid_v3 = "htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion:9393";
        let payload = Request::ListNodes.encode().unwrap();
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let req_line = format!("POST /rpc?to={}%3A9393 HTTP/1.1", valid_v3.strip_suffix(":9393").unwrap());
        let req = parse_head(req_line.as_bytes()).unwrap();

        // onion は廃止済み: ゲートウェイ有効でも 403。
        let gw = HttpOptions { gateway: true, gateway_private: true, ..Default::default() };
        assert_eq!(rpc(&req, &frame, &node, &gw).status, 403);
        assert!(!node_info_json(&gw).contains("onion_gateway"));
    }

    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// ノードに添付オブジェクトを直接保管する(サーバの put 検査を通る正しい内容アドレス)。
    fn store_attachment(node: &Arc<Mutex<MailboxNode>>, object: &[u8]) -> Vec<u8> {
        let key = kamelio_crypto::hash::sha256(object).to_vec();
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        node.lock()
            .unwrap()
            .put_object(
                crate::protocol::objkind::ATTACHMENT,
                &key,
                1,
                object.to_vec(),
                t + 86400 * 30,
                t,
                true,
            )
            .unwrap();
        key
    }

    #[test]
    fn obj_endpoint_serves_content_addressed_objects() {
        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();
        let object = b"encrypted-piece-bytes".to_vec();
        let key = store_attachment(&node, &object);
        let hex = hex_encode(&key);

        let req = parse_head(format!("GET /obj/{hex} HTTP/1.1").as_bytes()).unwrap();
        let r = route(&req, &[], &node, &HttpOptions::default());
        assert_eq!(r.status, 200);
        assert_eq!(r.body, object);
        assert_eq!(r.content_type, "application/octet-stream");
        assert!(
            r.extra.iter().any(|(k, v)| *k == "Cache-Control" && v.contains("immutable")),
            "内容アドレスなので immutable で返る: {:?}",
            r.extra
        );

        // HEAD も同じ経路を通る(本文の送出は write_response 側で省かれる)。
        let req = parse_head(format!("HEAD /obj/{hex} HTTP/1.1").as_bytes()).unwrap();
        assert_eq!(route(&req, &[], &node, &HttpOptions::default()).status, 200);

        // 不在のキー・変な hex・長さの違う hex は 404(キャッシュさせない)。
        let missing = hex_encode(&[7u8; 32]);
        for path in [
            format!("/obj/{missing}"),
            "/obj/xyz".to_string(),
            format!("/obj/{hex}aa"),
            "/obj/".to_string(),
        ] {
            let req = parse_head(format!("GET {path} HTTP/1.1").as_bytes()).unwrap();
            let r = route(&req, &[], &node, &HttpOptions::default());
            assert_eq!(r.status, 404, "{path}");
            assert!(
                r.extra.iter().any(|(k, v)| *k == "Cache-Control" && v == "no-store"),
                "失敗はキャッシュさせない: {path}"
            );
        }

        // 配信拒否したキーは在るとも答えない。
        let denied_object = b"denied-piece".to_vec();
        let denied_key = store_attachment(&node, &denied_object);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = node.lock().unwrap().set_denied_prefixes(vec![denied_key.clone()], t);
        let req = parse_head(format!("GET /obj/{} HTTP/1.1", hex_encode(&denied_key)).as_bytes()).unwrap();
        assert_eq!(route(&req, &[], &node, &HttpOptions::default()).status, 404);
    }

    #[test]
    fn obj_endpoint_relay_verifies_content() {
        use std::io::{Read, Write};
        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();
        let object = b"relay-piece".to_vec();
        let key = kamelio_crypto::hash::sha256(&object).to_vec();
        let hex = hex_encode(&key);

        // 中継先の代わりに手元の TCP モックサーバーを立てる(1 接続ごとに応答を返す)。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let responses = vec![
            Response::Object { version: 1, object: object.clone() }.encode().unwrap().to_vec(),
            Response::Object { version: 1, object: b"forged".to_vec() }.encode().unwrap().to_vec(),
            Response::NotFound.encode().unwrap().to_vec(),
        ];
        let mock = std::thread::spawn(move || {
            for resp in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut hdr = [0u8; 4];
                s.read_exact(&mut hdr).unwrap();
                let len = u32::from_be_bytes(hdr) as usize;
                let mut payload = vec![0u8; len];
                s.read_exact(&mut payload).unwrap();
                // 要求は正しい形の GetObject のはず(自前で組み立てたもの)。
                let req = Request::decode(&payload).unwrap();
                assert!(matches!(req, Request::GetObject { .. }));
                let mut out = (resp.len() as u32).to_be_bytes().to_vec();
                out.extend_from_slice(&resp);
                s.write_all(&out).unwrap();
            }
        });
        let target = format!("127.0.0.1%3A{}", addr.port());

        // ゲートウェイ無効では中継しない。
        let req = parse_head(format!("GET /obj/{hex}?to={target} HTTP/1.1").as_bytes()).unwrap();
        assert_eq!(route(&req, &[], &node, &HttpOptions::default()).status, 403);

        // 中継先が正しい内容を返すときは immutable で配る。
        let gw = HttpOptions { gateway: true, gateway_private: true, ..Default::default() };
        let r = route(&req, &[], &node, &gw);
        assert_eq!(r.status, 200);
        assert_eq!(r.body, object);

        // 中継先がキーに合わない内容を返しても配らない(ブラウザのキャッシュ汚染を防ぐ)。
        let r = route(&req, &[], &node, &gw);
        assert_eq!(r.status, 404, "内容がキーに合わないものは配らない");
        assert!(
            r.extra.iter().any(|(k, v)| *k == "Cache-Control" && v == "no-store"),
            "検証落ちもキャッシュさせない"
        );

        // 中継先が NotFound を返した場合も 404。
        assert_eq!(route(&req, &[], &node, &gw).status, 404);
        mock.join().unwrap();
    }

    #[test]
    fn parse_node_info_json_ignores_spoofed_keys_in_strings() {
        let fake_op = "a".repeat(64);
        let real_op = "b".repeat(64);
        let body = format!(
            r#"{{"kamelio":1,"note":"see \"operator\":\"{fake_op}\"","x":"operator","operator":"{real_op}","advertise":"168.138.222.165:9393"}}"#
        );
        let info = parse_node_info_json(&body).expect("valid json");
        assert_eq!(info.operator.as_deref(), Some(real_op.as_str()));
        assert_eq!(info.advertise.as_deref(), Some("168.138.222.165:9393"));
    }

    #[test]
    fn fetch_node_info_over_stream_parses_http_response() {
        struct MemStream {
            input: std::io::Cursor<Vec<u8>>,
            output: Vec<u8>,
        }
        impl std::io::Read for MemStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.input.read(buf)
            }
        }
        impl std::io::Write for MemStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.output.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let acct = "ab".repeat(32);
        let body = format!(
            "{{\"kamelio\":1,\"operator\":\"{acct}\",\"advertise\":\"168.138.222.165:9393\"}}"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let stream = MemStream {
            input: std::io::Cursor::new(resp.into_bytes()),
            output: Vec::new(),
        };
        let info = fetch_node_info_over_stream(stream, "168.138.222.165:9393").expect("node info");
        assert_eq!(info.operator, Some(acct));
        assert_eq!(info.advertise.as_deref(), Some("168.138.222.165:9393"));

        // 長い日本語の運営者情報(4 KiB 超)も欠けずに読める。
        let long_policy = "あ".repeat(2000);
        let long_body = format!(
            "{{\"kamelio\":1,\"operatorInfo\":{{\"extraPolicy\":\"{long_policy}\"}}}}"
        );
        assert!(long_body.len() > 4096);
        let long_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            long_body.len(),
            long_body
        );
        let stream = MemStream {
            input: std::io::Cursor::new(long_resp.into_bytes()),
            output: Vec::new(),
        };
        let info = fetch_node_info_over_stream(stream, "168.138.222.165:9393").expect("long node info");
        assert_eq!(
            info.operator_info
                .map(|i| i.extra_policy)
                .map(|n| n.chars().count()),
            Some(2000)
        );

        let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let stream = MemStream {
            input: std::io::Cursor::new(not_found.to_vec()),
            output: Vec::new(),
        };
        assert!(fetch_node_info_over_stream(stream, "168.138.222.165:9393").is_none());

        let empty = MemStream {
            input: std::io::Cursor::new(Vec::new()),
            output: Vec::new(),
        };
        assert!(fetch_node_info_over_stream(empty, "168.138.222.165:9393").is_none());
        let stream = MemStream {
            input: std::io::Cursor::new(body.into_bytes()),
            output: Vec::new(),
        };
        assert!(fetch_node_info_over_stream(stream, "1.2.3.4:9393\r\nX: y").is_none());
    }

    #[test]
    fn gateway_node_info_blocks_private_and_sanitizes_response() {
        use std::io::{Read, Write};
        let server = NodeServer::new(MailboxNode::new());
        let node = server.node();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let op = "c".repeat(64);
        let upstream_body = format!(
            r#"{{"kamelio":1,"extra":"<script>alert(1)</script>","operator":"{op}","advertise":"168.138.222.165:9393"}}"#
        );
        let mock = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf);
            let resp = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                upstream_body.len(),
                upstream_body
            );
            s.write_all(resp.as_bytes()).unwrap();
        });

        let target = format!("127.0.0.1%3A{}", addr.port());
        let req = parse_head(format!("GET /node-info?to={target} HTTP/1.1").as_bytes()).unwrap();

        // gateway_private = false では loopback を拒否する。
        let gw_pub = HttpOptions {
            gateway: true,
            gateway_private: false,
            ..Default::default()
        };
        assert_eq!(route(&req, &[], &node, &gw_pub).status, 403);

        // gateway_private = true では検証済みフィールドのみ再構築して返す。
        let gw_priv = HttpOptions {
            gateway: true,
            gateway_private: true,
            ..Default::default()
        };
        let r = route(&req, &[], &node, &gw_priv);
        assert_eq!(r.status, 200);
        let body_str = std::str::from_utf8(&r.body).unwrap();
        assert!(!body_str.contains("<script>"));
        let info = parse_node_info_json(body_str).unwrap();
        assert_eq!(info.operator.as_deref(), Some(op.as_str()));
        assert_eq!(info.advertise.as_deref(), Some("168.138.222.165:9393"));
        mock.join().unwrap();
    }

    #[test]
    fn node_info_operator_info_roundtrip_and_sanitization() {
        let dir =
            std::env::temp_dir().join(format!("kamelio-node-info-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node-info.json");
        let info = NodeOperatorInfo {
            name: "公式ノード".into(),
            operator: "kamelio プロジェクト".into(),
            contact: "https://example.invalid/contact".into(),
            jurisdiction: "日本".into(),
            logging: "アクセスログなし\n監査ログ 30 日".into(),
            extra_policy: "スパム投稿は配信しません".into(),
            policy_url: "https://kamelio.top/node-policy.html".into(),
            transparency_url: String::new(),
            updated_at: "2026-12-20".into(),
        };
        write_operator_info_file(&path, &info).unwrap();
        let opts = HttpOptions {
            advertise: Some("1.2.3.4:9393".into()),
            register_pow: 20,
            node_info_path: Some(path.clone()),
            ..Default::default()
        };
        let json = node_info_json(&opts);
        let parsed = parse_node_info_json(&json).expect("valid node json");
        assert_eq!(parsed.register_pow, Some(20));
        let got = parsed.operator_info.expect("operatorInfo");
        assert_eq!(got.name, "公式ノード");
        assert_eq!(got.logging, "アクセスログなし\n監査ログ 30 日");
        assert_eq!(got.extra_policy, "スパム投稿は配信しません");
        assert_eq!(got.transparency_url, "");

        // JSON 由来の制御文字・未知キー・過長文字列は正規化される。
        let raw = format!(
            r#"{{"name":"a\u0000b","unknown":"ignored","extraPolicy":"{}"}}"#,
            "x".repeat(2500)
        );
        let sanitized = parse_operator_info_json(&raw).unwrap();
        assert_eq!(sanitized.name, "ab");
        assert_eq!(sanitized.extra_policy.chars().count(), 2000);
        assert!(parse_operator_info_json("{").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

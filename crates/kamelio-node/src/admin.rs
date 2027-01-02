//! ノード運用者向けのローカル管理 GUI(モデレーションとノード個別情報)。
//!
//! - ループバックアドレスだけで受ける(遠隔からは SSH ポート転送などで使う)。
//! - `/api/*` は独自ヘッダー `X-Kamelio-Admin: 1` と同一オリジンを要求する
//!   (ブラウザからの CSRF・DNS リバインディング対策。認証の代わりにループバック限定)。
//! - モデレーションは既存の `--deny-list` ファイルを編集して即時反映する。
//! - ノード個別情報は `--node-info` の JSON ファイルを編集し、公開 `/kamelio-node.json` の
//!   `operatorInfo` に反映する。
//! - 管理 API の応答はすべて JSON。画面は埋め込み HTML で、外部資源を読み込まない。

use kamelio_core::hybrid::{key_id_of_bytes, HybridVerifyingKey};
use kamelio_core::keys::device_id_of;
use kamelio_core::objects::{
    is_urgent_mod_category, DeviceList, ModFlag, ModTargetKind, Profile, PublicPost, SignedObject,
    MOD_CATEGORY_CSAM, MOD_CATEGORY_HARASSMENT, MOD_CATEGORY_ILLEGAL, MOD_CATEGORY_NCII,
    MOD_CATEGORY_OTHER, MOD_CATEGORY_RETRACT, MOD_CATEGORY_SENSITIVE, MOD_CATEGORY_SPAM,
};
use kamelio_delivery::MailboxNode;
use kamelio_net::http::{
    read_operator_info_file, sanitize_operator_info, write_operator_info_file, NodeOperatorInfo,
};
use kamelio_net::protocol::objkind;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ADMIN_HTML: &str = include_str!("admin.html");
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 128 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// 1 接続のヘッダー読み取り全体の期限(読み取りごとのタイムアウトのリセットによる
/// スロー読み取りで接続を占有し続けられないようにする)。
const HEAD_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// 管理サーバーの同時接続上限(ループバックからの接続でもスレッドを枯渇させない)。
const MAX_ADMIN_CONNS: usize = 16;
const MAX_POSTS_RETURNED: usize = 200;
/// 管理画面 1 回の読み込みで署名検証する通報オブジェクトの上限。
/// 通常のモデレーション用途では遥かに届かない値で、無認証 put による大量の
/// 通報オブジェクトで管理画面の応答が長時間止まらないようにする。
const MAX_MOD_FLAGS_SCANNED: usize = 4096;
/// 管理画面 1 回の読み込みで署名検証する投稿数の上限。
/// 管理 API はローカル限定だが、無認証 put で大量の投稿を置かれたノードでも
/// 一覧のたびに全件の署名検証(ML-DSA を含む)を走らせない。
const MAX_ADMIN_POST_VERIFICATIONS: usize = 256;
/// 一時ファイル名を一意にするための連番。
static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
/// 拒否リストの読み込み→書き換え→反映を直列化する(管理 API は複数接続で並行に走る)。
static DENY_FILE_LOCK: Mutex<()> = Mutex::new(());
/// 投稿 1 件あたりに返す通報詳細の上限(件数は全件を返す)。
const MAX_REPORT_DETAILS_PER_POST: usize = 40;
const REPORT_TARGET_POST: u8 = 1;
const REPORT_TARGET_ACCOUNT: u8 = 2;

#[derive(Clone)]
pub(crate) struct AdminState {
    pub deny_path: Option<PathBuf>,
    pub info_path: Option<PathBuf>,
    pub advertise: Option<String>,
    pub operator: Option<String>,
    pub register_pow: u8,
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    extra: Vec<(&'static str, String)>,
}

impl Response {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        Response {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body: value.to_string().into_bytes(),
            extra: vec![("Cache-Control", "no-store".into())],
        }
    }

    fn error(status: u16, reason: &'static str, message: &str) -> Self {
        Response::json(status, reason, &json!({ "error": message }))
    }
}

/// 管理 HTTP サーバーを動かす(呼び出し側で bind 済みのリスナーを渡す)。
pub(crate) fn serve_listener(
    listener: TcpListener,
    node: Arc<Mutex<MailboxNode>>,
    state: AdminState,
) {
    struct Slot(Arc<AtomicUsize>);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(s) = stream else { continue };
        if active.load(Ordering::SeqCst) >= MAX_ADMIN_CONNS {
            // 同時接続上限を超えたら受け付けない(スレッド・メモリの枯渇防止)。
            drop(s);
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(&active));
        let node = Arc::clone(&node);
        let state = state.clone();
        let _ = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            let _ = handle_conn(s, &node, &state);
        });
    }
}

fn host_is_loopback(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.split(':').next().unwrap_or("")
    };
    if name == "localhost" {
        return true;
    }
    name.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn origin_allowed(origin: Option<&str>, host: &str) -> bool {
    match origin {
        None => true,
        Some(o) => {
            let o = o.trim().to_ascii_lowercase();
            let expected = format!("http://{}", host.trim().to_ascii_lowercase());
            o == expected
        }
    }
}

fn parse_request(stream: &mut TcpStream) -> Result<Option<Request>, String> {
    let started = Instant::now();
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if buf.len() > MAX_HEAD {
            return Err("request header too large".into());
        }
        if started.elapsed() > HEAD_TOTAL_TIMEOUT {
            return Err("request timeout".into());
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|_| "read failed".to_string())?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..head_end - 4]).map_err(|_| "bad request".to_string())?;
    let mut lines = head.lines();
    let first = lines.next().ok_or_else(|| "bad request".to_string())?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    if !matches!(method.as_str(), "GET" | "POST") || !target.starts_with('/') {
        return Err("unsupported request".into());
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = match headers.get("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| "bad content-length".to_string())?,
        None => 0,
    };
    if content_length > MAX_BODY {
        return Err("request body too large".into());
    }
    let mut body = buf[head_end..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        if started.elapsed() > HEAD_TOTAL_TIMEOUT {
            return Err("request timeout".into());
        }
        let need = (content_length - body.len()).min(8192);
        let start = body.len();
        body.resize(start + need, 0);
        let n = stream
            .read(&mut body[start..])
            .map_err(|_| "read failed".to_string())?;
        if n == 0 {
            return Err("truncated body".into());
        }
        body.truncate(start + n);
    }
    Ok(Some(Request {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn write_response(stream: &mut TcpStream, resp: &Response) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn handle_conn(
    mut stream: TcpStream,
    node: &Arc<Mutex<MailboxNode>>,
    state: &AdminState,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(HEAD_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEAD_TIMEOUT));
    let req = match parse_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(e) => {
            let resp = Response::error(400, "Bad Request", &e);
            return write_response(&mut stream, &resp);
        }
    };
    let host = req.headers.get("host").cloned().unwrap_or_default();
    let resp = if !host_is_loopback(&host) {
        Response::error(403, "Forbidden", "loopback Host required")
    } else if req.path.starts_with("/api/") {
        if req.headers.get("x-kamelio-admin").map(String::as_str) != Some("1") {
            Response::error(403, "Forbidden", "missing X-Kamelio-Admin header")
        } else if !origin_allowed(req.headers.get("origin").map(String::as_str), &host) {
            Response::error(403, "Forbidden", "cross-origin request denied")
        } else {
            route(&req, node, state)
        }
    } else {
        route(&req, node, state)
    };
    write_response(&mut stream, &resp)
}

fn route(req: &Request, node: &Arc<Mutex<MailboxNode>>, state: &AdminState) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/admin") | ("GET", "/admin/") => Response {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: ADMIN_HTML.as_bytes().to_vec(),
            extra: vec![
                ("Cache-Control", "no-store".into()),
                (
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'"
                        .into(),
                ),
            ],
        },
        ("GET", "/api/state") => match state_payload(state) {
            Ok(v) => Response::json(200, "OK", &v),
            Err(e) => Response::error(500, "Internal Server Error", &e),
        },
        ("GET", "/api/posts") => {
            let q = query_param(&req.query, "q").unwrap_or_default();
            let limit = query_param(&req.query, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, MAX_POSTS_RETURNED);
            let reported_only = matches!(
                query_param(&req.query, "reported").as_deref(),
                Some("1") | Some("true")
            );
            Response::json(
                200,
                "OK",
                &posts_payload(node, &q, limit, reported_only),
            )
        }
        ("POST", "/api/deny/add") => deny_add(req, node, state),
        ("POST", "/api/deny/remove") => deny_remove(req, node, state),
        ("POST", "/api/info") => save_info(req, state),
        _ => Response::error(404, "Not Found", "not found"),
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if k == key {
            Some(percent_decode(v))
        } else {
            None
        }
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // UTF-8 文字境界に依存せず、バイト列から 16 進 2 桁を直接解釈する
            // (多バイト文字の途中を &str でスライスして panic しない)。
            let nib = |c: u8| -> Option<u8> {
                match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (nib(b[i + 1]), nib(b[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

use super::{parse_deny_target, DenyTarget};

#[derive(Clone)]
struct DenyLine {
    raw: String,
    target: Option<DenyTarget>,
    comment: String,
}

fn parse_deny_line(line: &str) -> DenyLine {
    let (entry, comment) = match line.split_once('#') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (line.trim(), ""),
    };
    let target = parse_deny_target(entry);
    DenyLine {
        raw: line.to_string(),
        target,
        comment: comment.to_string(),
    }
}

fn target_kind(t: &DenyTarget) -> &'static str {
    t.kind.as_str()
}

fn read_deny_lines(path: &Path) -> Result<Vec<DenyLine>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("拒否リストを読めません: {e}")),
    };
    Ok(text.lines().map(parse_deny_line).collect())
}

fn write_deny_lines(path: &Path, lines: &[DenyLine]) -> Result<(), String> {
    let mut body = String::new();
    for l in lines {
        if !l.raw.trim().is_empty() {
            body.push_str(&l.raw);
            body.push('\n');
        }
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "拒否リストのパスが不正です".to_string())?;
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
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("拒否リストを書けません: {e}"))?;
        f.write_all(body.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("拒否リストを書けません: {e}"))?;
    }
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(path);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("拒否リストを置き換えられません".into());
        }
    }
    Ok(())
}

fn parse_json_body(req: &Request) -> Result<Value, Response> {
    serde_json::from_slice::<Value>(&req.body)
        .map_err(|_| Response::error(400, "Bad Request", "invalid JSON body"))
}

fn clean_comment(v: &str) -> String {
    let mut out = String::new();
    for ch in v.trim().chars().take(140) {
        if ch == '\r' || ch == '\n' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn deny_add(req: &Request, node: &Arc<Mutex<MailboxNode>>, state: &AdminState) -> Response {
    let Some(path) = state.deny_path.as_deref() else {
        return Response::error(
            409,
            "Conflict",
            "このノードは --deny-list なしで起動されているため、拒否リストを編集できません",
        );
    };
    let _deny_guard = DENY_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(body) = parse_json_body(req) else {
        return Response::error(400, "Bad Request", "invalid JSON body");
    };
    let Some(target) = body
        .get("target")
        .and_then(Value::as_str)
        .and_then(parse_deny_target)
    else {
        return Response::error(
            400,
            "Bad Request",
            "対象は account:<64桁hex>、post_id:<64桁hex>、post_key:<112桁hex> のいずれか（後方互換で 64 桁は account、112 桁は post_key）で指定してください",
        );
    };
    let canonical = target.canonical();
    let comment = body
        .get("comment")
        .and_then(Value::as_str)
        .map(clean_comment)
        .unwrap_or_default();
    let mut lines = match read_deny_lines(path) {
        Ok(l) => l,
        Err(e) => return Response::error(500, "Internal Server Error", &e),
    };
    let line = if comment.is_empty() {
        canonical.clone()
    } else {
        format!("{canonical} # {comment}")
    };
    if let Some(existing) = lines
        .iter_mut()
        .find(|l| l.target.as_ref() == Some(&target))
    {
        existing.raw = line.clone();
        existing.comment = comment;
        existing.target = Some(target.clone());
    } else {
        lines.push(DenyLine {
            raw: line,
            target: Some(target.clone()),
            comment,
        });
    }
    if let Err(e) = write_deny_lines(path, &lines) {
        return Response::error(500, "Internal Server Error", &e);
    }
    if super::apply_deny_list(node, path).is_none() {
        return Response::error(
            500,
            "Internal Server Error",
            "拒否リストをノードに反映できませんでした",
        );
    }
    Response::json(
        200,
        "OK",
        &json!({ "ok": true, "target": canonical, "kind": target_kind(&target) }),
    )
}

fn deny_remove(req: &Request, node: &Arc<Mutex<MailboxNode>>, state: &AdminState) -> Response {
    let Some(path) = state.deny_path.as_deref() else {
        return Response::error(
            409,
            "Conflict",
            "このノードは --deny-list なしで起動されているため、拒否リストを編集できません",
        );
    };
    let _deny_guard = DENY_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(body) = parse_json_body(req) else {
        return Response::error(400, "Bad Request", "invalid JSON body");
    };
    let Some(target) = body
        .get("target")
        .and_then(Value::as_str)
        .and_then(parse_deny_target)
    else {
        return Response::error(
            400,
            "Bad Request",
            "対象は account:<64桁hex>、post_id:<64桁hex>、post_key:<112桁hex> のいずれか（後方互換で 64 桁は account、112 桁は post_key）で指定してください",
        );
    };
    let lines = match read_deny_lines(path) {
        Ok(l) => l,
        Err(e) => return Response::error(500, "Internal Server Error", &e),
    };
    let mut removed = false;
    let kept: Vec<DenyLine> = lines
        .into_iter()
        .filter(|l| {
            if l.target.as_ref() == Some(&target) {
                removed = true;
                false
            } else {
                true
            }
        })
        .collect();
    if !removed {
        return Response::error(
            404,
            "Not Found",
            "指定された拒否対象は拒否リストにありません",
        );
    }
    if let Err(e) = write_deny_lines(path, &kept) {
        return Response::error(500, "Internal Server Error", &e);
    }
    if super::apply_deny_list(node, path).is_none() {
        return Response::error(
            500,
            "Internal Server Error",
            "拒否リストをノードに反映できませんでした",
        );
    }
    let canonical = target.canonical();
    Response::json(
        200,
        "OK",
        &json!({ "ok": true, "target": canonical, "kind": target_kind(&target) }),
    )
}

fn info_to_json(info: &NodeOperatorInfo) -> Value {
    json!({
        "name": info.name.clone(),
        "operator": info.operator.clone(),
        "contact": info.contact.clone(),
        "jurisdiction": info.jurisdiction.clone(),
        "logging": info.logging.clone(),
        "extraPolicy": info.extra_policy.clone(),
        "policyUrl": info.policy_url.clone(),
        "transparencyUrl": info.transparency_url.clone(),
        "updatedAt": info.updated_at.clone(),
    })
}

fn state_payload(state: &AdminState) -> Result<Value, String> {
    let (info, info_error) = match state.info_path.as_deref() {
        Some(p) => match read_operator_info_file(p) {
            Ok(Some(i)) => (Some(info_to_json(&i)), None),
            Ok(None) => (None, None),
            Err(e) => (None, Some(e)),
        },
        None => (None, None),
    };
    let (entries, invalid_lines, deny_error) = match state.deny_path.as_deref() {
        Some(p) => match read_deny_lines(p) {
            Ok(lines) => {
                let invalid = lines
                    .iter()
                    .filter(|l| {
                        l.target.is_none()
                            && !l.raw.trim().is_empty()
                            && !l.raw.trim_start().starts_with('#')
                    })
                    .count();
                let entries: Vec<Value> = lines
                    .iter()
                    .filter_map(|l| {
                        l.target.as_ref().map(|t| {
                            json!({
                                "target": t.canonical(),
                                "kind": target_kind(t),
                                "comment": l.comment,
                            })
                        })
                    })
                    .collect();
                (entries, invalid, None)
            }
            Err(e) => (Vec::new(), 0, Some(e)),
        },
        None => (Vec::new(), 0, None),
    };
    Ok(json!({
        "node": {
            "advertise": state.advertise.clone(),
            "operator": state.operator.clone(),
            "registerPow": state.register_pow,
            "denyConfigured": state.deny_path.is_some(),
            "infoConfigured": state.info_path.is_some(),
        },
        "info": info,
        "infoError": info_error,
        "deny": {
            "configured": state.deny_path.is_some(),
            "entries": entries,
            "invalidLines": invalid_lines,
            "error": deny_error,
        },
    }))
}

fn save_info(req: &Request, state: &AdminState) -> Response {
    let Some(path) = state.info_path.as_deref() else {
        return Response::error(
            409,
            "Conflict",
            "このノードは --node-info なしで起動されているため、ノード個別情報を保存できません",
        );
    };
    let Ok(body) = parse_json_body(req) else {
        return Response::error(400, "Bad Request", "invalid JSON body");
    };
    if body.as_object().is_none() {
        return Response::error(400, "Bad Request", "JSON object required");
    }
    // 長すぎる入力は切り詰めずに拒否する(保存したつもりで欠けるのを防ぐ)。
    const LIMITS: [(&str, usize); 9] = [
        ("name", 100),
        ("operator", 100),
        ("contact", 300),
        ("jurisdiction", 100),
        ("logging", 500),
        ("extraPolicy", 2000),
        ("policyUrl", 300),
        ("transparencyUrl", 300),
        ("updatedAt", 40),
    ];
    for (key, max) in LIMITS {
        if let Some(s) = body.get(key).and_then(Value::as_str) {
            if s.chars().count() > max {
                return Response::error(
                    400,
                    "Bad Request",
                    &format!("{key} が長すぎます（最大 {max} 文字）"),
                );
            }
        }
    }
    let Some(info) = sanitize_operator_info(&body) else {
        return Response::error(400, "Bad Request", "invalid node info");
    };
    if let Err(e) = write_operator_info_file(path, &info) {
        return Response::error(500, "Internal Server Error", &e);
    }
    Response::json(
        200,
        "OK",
        &json!({ "ok": true, "info": info_to_json(&info) }),
    )
}

fn mod_category_label(category: u64) -> &'static str {
    match category {
        MOD_CATEGORY_RETRACT => "撤回",
        MOD_CATEGORY_SPAM => "スパム",
        MOD_CATEGORY_ILLEGAL => "違法",
        MOD_CATEGORY_SENSITIVE => "センシティブ",
        MOD_CATEGORY_HARASSMENT => "ハラスメント",
        MOD_CATEGORY_OTHER => "その他",
        MOD_CATEGORY_CSAM => "児童の性的虐待・搾取",
        MOD_CATEGORY_NCII => "同意のない性的画像",
        _ => "不明",
    }
}

struct RawReportFlag {
    reporter: [u8; 32],
    key: Vec<u8>,
    object: Vec<u8>,
}

struct ReporterIdentityRaw {
    root: Option<Vec<u8>>,
    devices: Option<Vec<u8>>,
}

struct LatestReportFlag {
    key: Vec<u8>,
    category: u64,
    comment: String,
    created_at: u64,
}

#[derive(Default)]
struct ReporterTargetState {
    retract_at: u64,
    latest: Option<LatestReportFlag>,
}

struct ActiveReport {
    reporter: [u8; 32],
    category: u64,
    comment: String,
    created_at: u64,
}

/// ノードに保管されたルート鍵と端末リストから、通報者アカウントの端末リストを
/// 検証して返す。保管物だけで自己証明できる経路(ルート鍵の key_id = アカウント ID、
/// 端末リストのルート鍵署名)だけを信用する。
fn decode_reporter_devices(
    root_obj: &[u8],
    list_obj: &[u8],
    reporter: &[u8; 32],
    now: u64,
) -> Option<DeviceList> {
    let root_vk = HybridVerifyingKey::from_bytes(root_obj).ok()?;
    if root_vk.key_id() != *reporter {
        return None;
    }
    let list = SignedObject::<DeviceList>::decode_envelope(list_obj).ok()?;
    if list.payload.account != *reporter || now >= list.payload.expires_at {
        return None;
    }
    list.verify(&root_vk).ok()?;
    Some(list.payload)
}

/// 通報フラグの署名を端末リストで検証する(クライアントの
/// `verify_mod_flag_with_device_list` と同じ規則。現役端末かつ期限内のみ)。
fn verify_report_flag(
    obj: &SignedObject<ModFlag>,
    reporter: &[u8; 32],
    devices: &DeviceList,
    now: u64,
) -> bool {
    if devices.account != *reporter {
        return false;
    }
    let Some(entry) = devices
        .devices
        .iter()
        .find(|d| key_id_of_bytes(&d.verify_key) == obj.signer)
    else {
        return false;
    };
    if devices.device_valid(&entry.device_id, now).is_err() {
        return false;
    }
    let Ok(vk) = HybridVerifyingKey::from_bytes(&entry.verify_key) else {
        return false;
    };
    if device_id_of(&vk) != entry.device_id {
        return false;
    }
    obj.verify(&vk).is_ok()
}

struct VerifiedAccount {
    devices: Option<kamelio_delivery::recent::VerifiedDevices>,
    name: Option<String>,
}

/// ノードに保管されたルート鍵・端末リスト・プロフィールで、アカウントの身元を
/// 検証する。ルート鍵の自己証明(key_id = アカウント ID)と、その鍵による署名検証が
/// 通ったものだけを採用する。
fn verified_account(
    node: &Arc<Mutex<MailboxNode>>,
    account: &[u8; 32],
    now: u64,
) -> VerifiedAccount {
    let (root, devices_raw, profile_raw) = match node.lock() {
        Ok(mut n) => (
            n.objects
                .get_including_quarantined(objkind::ROOT_KEY, account, now)
                .map(|(_, b)| b),
            n.objects
                .get_including_quarantined(objkind::DEVICE_LIST, account, now)
                .map(|(_, b)| b),
            n.objects
                .get_including_quarantined(objkind::PROFILE, account, now)
                .map(|(_, b)| b),
        ),
        Err(_) => (None, None, None),
    };
    let root_vk = root
        .as_deref()
        .and_then(|b| HybridVerifyingKey::from_bytes(b).ok())
        .filter(|vk| vk.key_id() == *account);
    let devices = match (root.as_deref(), devices_raw.as_deref()) {
        (Some(r), Some(d)) => kamelio_delivery::recent::verify_devices(r, d, now),
        _ => None,
    };
    let name = match (root_vk.as_ref(), profile_raw.as_deref()) {
        (Some(vk), Some(bytes)) => SignedObject::<Profile>::decode_envelope(bytes)
            .ok()
            .filter(|p| p.payload.account == *account && p.verify(vk).is_ok())
            .map(|p| p.payload.display_name),
        _ => None,
    };
    VerifiedAccount { devices, name }
}

fn post_is_verified(
    node: &Arc<Mutex<MailboxNode>>,
    key: &[u8],
    accounts: &mut HashMap<[u8; 32], VerifiedAccount>,
    now: u64,
) -> bool {
    if key.len() != 56 {
        return false;
    }
    let Ok(author) = <[u8; 32]>::try_from(&key[..32]) else {
        return false;
    };
    let acct = accounts
        .entry(author)
        .or_insert_with(|| verified_account(node, &author, now));
    let Some(devices) = acct.devices.as_ref() else {
        return false;
    };
    let bytes = match node.lock() {
        Ok(mut n) => n
            .objects
            .get_including_quarantined(objkind::POST, key, now)
            .map(|(_, b)| b),
        Err(_) => None,
    };
    let Some(bytes) = bytes else {
        return false;
    };
    kamelio_delivery::recent::verify_post_with(key, &bytes, devices, now).is_some()
}

fn posts_payload(
    node: &Arc<Mutex<MailboxNode>>,
    query: &str,
    limit: usize,
    reported_only: bool,
) -> Value {
    posts_payload_at(node, query, limit, reported_only, super::now())
}

/// 通報詳細の検索用文字列に 1 件ぶんを追加する。
fn append_report_hay(
    out: &mut String,
    tag: u8,
    r: &ActiveReport,
    reporter_names: &HashMap<[u8; 32], String>,
) {
    out.push_str(&hex_lower(&r.reporter));
    out.push(' ');
    if let Some(name) = reporter_names.get(&r.reporter) {
        out.push_str(&name.to_lowercase());
        out.push(' ');
    }
    out.push_str(mod_category_label(r.category));
    out.push(' ');
    out.push_str(&r.comment.to_lowercase());
    out.push(' ');
    if tag == REPORT_TARGET_ACCOUNT {
        out.push_str("account ");
    } else {
        out.push_str("post ");
    }
}

fn posts_payload_at(
    node: &Arc<Mutex<MailboxNode>>,
    query: &str,
    limit: usize,
    reported_only: bool,
    now: u64,
) -> Value {
    let q = query.trim().to_lowercase();
    struct Snap {
        key: Vec<u8>,
        post: PublicPost,
        expires_at: u64,
        quarantined: bool,
        denied_account: bool,
        denied_post: bool,
        denied_post_target: String,
        denied_post_kind: &'static str,
    }
    let (
        snaps,
        total_posts,
        total_bytes,
        raw_flags,
        flag_identities,
        flag_scan_truncated,
    ) = {
        let Ok(mut n) = node.lock() else {
            return json!({ "posts": [], "total": 0, "postsStored": 0, "bytesStored": 0, "error": "node busy" });
        };
        let denied: Vec<Vec<u8>> = n.denied_prefixes().to_vec();
        let denied_post_ids: HashSet<[u8; 32]> = n.denied_post_ids().copied().collect();
        let mut snaps = Vec::new();
        let mut count = 0usize;
        n.objects.for_each_kind(objkind::POST, |key, o| {
            if o.expires_at <= now {
                return;
            }
            count += 1;
            // デコードは署名検証を伴わない軽いパースなのでロック内で行い、
            // オブジェクト本体のバイト列は複製しない(大きなノードでストア全体ぶんの
            // 一時メモリを確保してしまうのを避ける)。
            let Ok(obj) = SignedObject::<PublicPost>::decode_envelope(&o.object) else {
                return;
            };
            let post_key_denied =
                denied.iter().any(|p| p.len() == 56 && p.as_slice() == key);
            let post_id_denied = denied_post_ids.contains(&obj.payload.post_id);
            let denied_post = post_key_denied || post_id_denied;
            // 拒否の解除に使う正確な対象。post_id 拒否なら post_id、キー拒否なら
            // 保存位置キーの post_key を返す(UI が保存位置キーで解除して空振りしないように)。
            let (denied_post_target, denied_post_kind) = if post_id_denied {
                (
                    format!("post_id:{}", hex_lower(&obj.payload.post_id)),
                    "post_id",
                )
            } else if post_key_denied {
                (format!("post_key:{}", hex_lower(key)), "post_key")
            } else {
                (String::new(), "")
            };
            snaps.push(Snap {
                key: key.to_vec(),
                post: obj.payload,
                expires_at: o.expires_at,
                quarantined: o.quarantined,
                denied_account: denied
                    .iter()
                    .any(|p| p.len() == 32 && key.len() >= 32 && p.as_slice() == &key[..32]),
                denied_post,
                denied_post_target,
                denied_post_kind,
            });
        });
        // 通報(ModFlag)は期限切れ・隔離中を除いて複製し、署名検証はロックの外で行う
        // (ML-DSA 検証をノード全体のロック下に置かない)。キー先頭 32 バイトが
        // 通報者のアカウント ID(実際の帰属は署名検証で確かめる)。
        let mut raw_flags = Vec::new();
        let mut flag_scan_truncated = false;
        n.objects.for_each_kind(objkind::MOD_FLAG, |key, o| {
            if o.expires_at <= now || o.quarantined || key.len() != 64 {
                return;
            }
            if raw_flags.len() >= MAX_MOD_FLAGS_SCANNED {
                flag_scan_truncated = true;
                return;
            }
            let mut reporter = [0u8; 32];
            reporter.copy_from_slice(&key[..32]);
            raw_flags.push(RawReportFlag {
                reporter,
                key: key.to_vec(),
                object: o.object.clone(),
            });
        });
        let mut flag_identities: HashMap<[u8; 32], ReporterIdentityRaw> = HashMap::new();
        for flag in &raw_flags {
            flag_identities.entry(flag.reporter).or_insert_with(|| {
                ReporterIdentityRaw {
                    root: n
                        .objects
                        .get(objkind::ROOT_KEY, &flag.reporter, now)
                        .map(|(_, b)| b),
                    devices: n
                        .objects
                        .get(objkind::DEVICE_LIST, &flag.reporter, now)
                        .map(|(_, b)| b),
                }
            });
        }
        (
            snaps,
            count,
            n.objects.total_bytes(),
            raw_flags,
            flag_identities,
            flag_scan_truncated,
        )
    };
    // 端末リスト検証は通報者ごとに 1 回、フラグ署名検証はフラグごとに行う。
    let mut verified_devices: HashMap<[u8; 32], Option<DeviceList>> = HashMap::new();
    let mut states: HashMap<([u8; 32], u8, [u8; 32]), ReporterTargetState> = HashMap::new();
    for raw in raw_flags {
        let RawReportFlag {
            reporter,
            key,
            object,
        } = raw;
        let devices = verified_devices.entry(reporter).or_insert_with(|| {
            let id = flag_identities.get(&reporter)?;
            let root = id.root.as_deref()?;
            let list = id.devices.as_deref()?;
            decode_reporter_devices(root, list, &reporter, now)
        });
        let Some(devices) = devices.as_ref() else {
            continue;
        };
        let Ok(obj) = SignedObject::<ModFlag>::decode_envelope(&object) else {
            continue;
        };
        if !verify_report_flag(&obj, &reporter, devices, now) {
            continue;
        }
        let flag = obj.payload;
        let kind_tag = match flag.target_kind {
            ModTargetKind::Post => REPORT_TARGET_POST,
            ModTargetKind::Account => REPORT_TARGET_ACCOUNT,
            _ => continue,
        };
        match flag.category {
            MOD_CATEGORY_RETRACT => {
                let st = states
                    .entry((reporter, kind_tag, flag.target))
                    .or_default();
                if flag.created_at > st.retract_at {
                    st.retract_at = flag.created_at;
                }
            }
            MOD_CATEGORY_SPAM
            | MOD_CATEGORY_ILLEGAL
            | MOD_CATEGORY_SENSITIVE
            | MOD_CATEGORY_HARASSMENT
            | MOD_CATEGORY_OTHER
            | MOD_CATEGORY_CSAM
            | MOD_CATEGORY_NCII => {
                let st = states
                    .entry((reporter, kind_tag, flag.target))
                    .or_default();
                let replace = match &st.latest {
                    None => true,
                    Some(cur) => {
                        (flag.created_at, key.as_slice()) > (cur.created_at, cur.key.as_slice())
                    }
                };
                if replace {
                    st.latest = Some(LatestReportFlag {
                        key,
                        category: flag.category,
                        comment: flag.comment,
                        created_at: flag.created_at,
                    });
                }
            }
            _ => {}
        }
    }
    // 同じ通報者・対象の最新の撤回時刻以下の通報は取り消し済みとして除く
    // (クライアントの apply_moderation と同じ: 同時刻は撤回を優先)。
    let mut active: HashMap<(u8, [u8; 32]), Vec<ActiveReport>> = HashMap::new();
    let mut report_total = 0usize;
    let mut urgent_report_total = 0usize;
    for ((reporter, kind_tag, target), st) in states {
        let Some(latest) = st.latest else {
            continue;
        };
        if latest.created_at <= st.retract_at {
            continue;
        }
        if is_urgent_mod_category(latest.category) {
            urgent_report_total += 1;
        }
        active
            .entry((kind_tag, target))
            .or_default()
            .push(ActiveReport {
                reporter,
                category: latest.category,
                comment: latest.comment,
                created_at: latest.created_at,
            });
        report_total += 1;
    }
    for reports in active.values_mut() {
        reports.sort_by(|a, b| {
            is_urgent_mod_category(b.category)
                .cmp(&is_urgent_mod_category(a.category))
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| a.reporter.cmp(&b.reporter))
        });
    }
    // 投稿者・通報者の表示名も、保存されたプロフィールが正しい鍵で署名されているときだけ使う。
    let mut verified_accounts: HashMap<[u8; 32], VerifiedAccount> = HashMap::new();
    let mut reporter_names: HashMap<[u8; 32], String> = HashMap::new();
    for reports in active.values() {
        for r in reports {
            if reporter_names.contains_key(&r.reporter) {
                continue;
            }
            let acct = verified_accounts
                .entry(r.reporter)
                .or_insert_with(|| verified_account(node, &r.reporter, now));
            if let Some(name) = acct.name.as_ref().filter(|n| !n.is_empty()) {
                reporter_names.insert(r.reporter, name.clone());
            }
        }
    }
    let mut snaps = snaps;
    snaps.sort_by(|a, b| {
        b.post
            .created_at
            .cmp(&a.post.created_at)
            .then_with(|| a.key.cmp(&b.key))
    });
    // アカウント通報の検索用文字列は対象アカウントごとに 1 回だけ作る。
    let mut account_report_hay: HashMap<[u8; 32], String> = HashMap::new();
    for ((tag, target), reports) in &active {
        if *tag != REPORT_TARGET_ACCOUNT {
            continue;
        }
        let entry = account_report_hay.entry(*target).or_default();
        for r in reports {
            append_report_hay(entry, REPORT_TARGET_ACCOUNT, r, &reporter_names);
        }
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut total = 0usize;
    let mut reported_posts = 0usize;
    let mut verified_count = 0usize;
    let mut verification_truncated = false;
    for snap in snaps {
        let p = snap.post;
        let post_hex = hex_lower(&p.post_id);
        let key_hex = hex_lower(&snap.key);
        let post_reports = active
            .get(&(REPORT_TARGET_POST, p.post_id))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let account_reports_possible =
            active.contains_key(&(REPORT_TARGET_ACCOUNT, p.author_id));
        if reported_only && post_reports.is_empty() && !account_reports_possible {
            continue;
        }
        let mut unverified_report_hay = String::new();
        for r in post_reports {
            append_report_hay(
                &mut unverified_report_hay,
                REPORT_TARGET_POST,
                r,
                &reporter_names,
            );
        }
        let unverified_match = q.is_empty()
            || p.content.to_lowercase().contains(&q)
            || post_hex.contains(&q)
            || key_hex.contains(&q)
            || unverified_report_hay.contains(&q);
        // 未検証の内容で検索に当たらない投稿は、著者名・著者 ID・アカウント通報の
        // 有無を確かめるために検証が必要。reported_only でアカウント通報の可能性
        // だけがある投稿も同様に検証して判定する。
        let must_verify_before_include =
            !unverified_match || (reported_only && post_reports.is_empty());
        if must_verify_before_include && verified_count >= MAX_ADMIN_POST_VERIFICATIONS {
            verification_truncated = true;
            continue;
        }
        let within_limit = rows.len() < limit;
        let verify_now = must_verify_before_include || within_limit;
        let mut verified = false;
        let mut author_hex = String::new();
        let mut author_name = String::new();
        if verify_now {
            if verified_count >= MAX_ADMIN_POST_VERIFICATIONS {
                verification_truncated = true;
            } else {
                verified_count += 1;
                if post_is_verified(node, &snap.key, &mut verified_accounts, now) {
                    verified = true;
                    author_hex = hex_lower(&p.author_id);
                    author_name = verified_accounts
                        .get(&p.author_id)
                        .and_then(|a| a.name.clone())
                        .unwrap_or_default();
                }
            }
        }
        let account_reports: &[ActiveReport] = if verified {
            active
                .get(&(REPORT_TARGET_ACCOUNT, p.author_id))
                .map(Vec::as_slice)
                .unwrap_or(&[])
        } else {
            &[]
        };
        let post_report_count = post_reports.len();
        let account_report_count = account_reports.len();
        let report_count = post_report_count + account_report_count;
        let reported = report_count > 0;
        if reported_only && !reported {
            continue;
        }
        if reported {
            reported_posts += 1;
        }
        let mut all_reports: Vec<(u8, &ActiveReport)> = Vec::with_capacity(report_count);
        all_reports.extend(post_reports.iter().map(|r| (REPORT_TARGET_POST, r)));
        all_reports.extend(account_reports.iter().map(|r| (REPORT_TARGET_ACCOUNT, r)));
        all_reports.sort_by(|(_, a), (_, b)| {
            is_urgent_mod_category(b.category)
                .cmp(&is_urgent_mod_category(a.category))
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| a.reporter.cmp(&b.reporter))
        });
        let urgent_report_count = all_reports
            .iter()
            .filter(|(_, r)| is_urgent_mod_category(r.category))
            .count();
        if !q.is_empty() {
            let mut report_hay = String::new();
            for (tag, r) in &all_reports {
                append_report_hay(&mut report_hay, *tag, r, &reporter_names);
            }
            let account_hay = account_report_hay
                .get(&p.author_id)
                .map(String::as_str)
                .unwrap_or("");
            let hay = format!(
                "{} {} {} {} {} {}{}",
                p.content.to_lowercase(),
                author_hex,
                post_hex,
                key_hex,
                author_name.to_lowercase(),
                report_hay,
                if verified { account_hay } else { "" }
            );
            if !hay.contains(&q) {
                continue;
            }
        }
        total += 1;
        if rows.len() >= limit {
            continue;
        }
        let reports: Vec<Value> = all_reports
            .iter()
            .take(MAX_REPORT_DETAILS_PER_POST)
            .map(|(tag, r)| {
                let reporter_hex = hex_lower(&r.reporter);
                let reporter_name = reporter_names.get(&r.reporter).cloned().unwrap_or_default();
                json!({
                    "target": if *tag == REPORT_TARGET_POST { "post" } else { "account" },
                    "reporter": reporter_hex,
                    "reporterName": reporter_name,
                    "category": r.category,
                    "categoryLabel": mod_category_label(r.category),
                    "urgent": is_urgent_mod_category(r.category),
                    "comment": r.comment,
                    "createdAt": r.created_at,
                })
            })
            .collect();
        let reports_truncated = all_reports.len() > reports.len();
        rows.push(json!({
            "key": key_hex,
            "postId": post_hex,
            "verified": verified,
            "author": author_hex,
            "authorName": author_name,
            "createdAt": p.created_at,
            "visibility": p.visibility,
            "body": p.content,
            "cw": p.cw,
            "attachments": p.attachment_refs.len(),
            "expiresAt": snap.expires_at,
            "quarantined": snap.quarantined,
            "deniedAccount": snap.denied_account,
            "deniedPost": snap.denied_post,
            "deniedPostTarget": snap.denied_post_target,
            "deniedPostKind": snap.denied_post_kind,
            "reported": reported,
            "reportCount": report_count,
            "postReportCount": post_report_count,
            "accountReportCount": account_report_count,
            "urgentReportCount": urgent_report_count,
            "reports": reports,
            "reportsTruncated": reports_truncated,
        }));
    }
    let truncated = total > limit;
    json!({
        "posts": rows,
        "total": total,
        "truncated": truncated,
        "postsStored": total_posts,
        "bytesStored": total_bytes,
        "reportedPosts": reported_posts,
        "reportTotal": report_total,
        "urgentReportTotal": urgent_report_total,
        "flagScanTruncated": flag_scan_truncated,
        "verificationTruncated": verification_truncated,
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::DenyKind;
    use kamelio_core::account::Account;

    fn make_account(now: u64) -> Account {
        Account::create(now).unwrap().account
    }

    fn put_identity(node: &mut MailboxNode, account: &Account, now: u64, expires: u64) {
        let account_id = account.account_id();
        node.objects
            .put(
                objkind::ROOT_KEY,
                &account_id,
                1,
                account.root().verifying_key().to_bytes(),
                expires,
                now,
            )
            .unwrap();
        let list = account.initial_device_list(now, expires - now);
        let bytes = SignedObject::sign(list, account.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        node.objects
            .put(objkind::DEVICE_LIST, &account_id, 1, bytes, expires, now)
            .unwrap();
    }

    fn put_profile(
        node: &mut MailboxNode,
        account: &Account,
        name: &str,
        now: u64,
        expires: u64,
    ) {
        let profile = Profile {
            account: account.account_id(),
            version: 1,
            created_at: now,
            display_name: name.to_string(),
            bio: String::new(),
            avatar_ref: None,
            destinations: Vec::new(),
        };
        let bytes = SignedObject::sign(profile, account.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        node.objects
            .put(
                objkind::PROFILE,
                &account.account_id(),
                1,
                bytes,
                expires,
                now,
            )
            .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn put_post(
        node: &mut MailboxNode,
        account: &Account,
        seq: u64,
        post_id: [u8; 32],
        content: &str,
        created_at: u64,
        now: u64,
        expires: u64,
    ) {
        let post = PublicPost {
            post_id,
            author_id: account.account_id(),
            device_id: account.device().device_id(),
            device_sequence: seq,
            previous_hash: [0u8; 32],
            created_at,
            visibility: "public".into(),
            content: content.to_string(),
            attachment_refs: Vec::new(),
            revision: 1,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let bytes = SignedObject::sign(post, account.device().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut key = account.account_id().to_vec();
        key.extend_from_slice(&account.device().device_id());
        key.extend_from_slice(&seq.to_be_bytes());
        node.objects
            .put(objkind::POST, &key, 1, bytes, expires, now)
            .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn put_flag(
        node: &mut MailboxNode,
        signer: &Account,
        reporter_account: &[u8; 32],
        target_kind: ModTargetKind,
        target: [u8; 32],
        category: u64,
        comment: &str,
        created_at: u64,
        now: u64,
        expires: u64,
    ) {
        let flag = ModFlag {
            target_kind,
            target,
            category,
            created_at,
            comment: comment.to_string(),
        };
        let bytes = SignedObject::sign(flag, signer.device().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut key = reporter_account.to_vec();
        key.extend_from_slice(&key_id_of_bytes(&bytes));
        node.objects
            .put(objkind::MOD_FLAG, &key, 1, bytes, expires, now)
            .unwrap();
    }

    #[test]
    fn reported_posts_verify_retract_and_filter() {
        let setup_now = 1_800_000_000u64;
        let now = setup_now + 100;
        let expires = setup_now + 100_000;
        let author = make_account(setup_now);
        let other = make_account(setup_now);
        let reporter1 = make_account(setup_now);
        let reporter2 = make_account(setup_now);
        let reporter3 = make_account(setup_now);
        let p1_id = [0x11u8; 32];
        let p3_id = [0x33u8; 32];

        let mut node = MailboxNode::new();
        put_identity(&mut node, &author, setup_now, expires);
        put_identity(&mut node, &other, setup_now, expires);
        put_identity(&mut node, &reporter1, setup_now, expires);
        put_identity(&mut node, &reporter2, setup_now, expires);
        put_identity(&mut node, &reporter3, setup_now, expires);
        put_profile(&mut node, &author, "投稿者", setup_now, expires);
        put_profile(&mut node, &other, "静かな人", setup_now, expires);
        put_profile(&mut node, &reporter1, "通報者1", setup_now, expires);
        put_profile(&mut node, &reporter2, "通報者2", setup_now, expires);
        put_profile(&mut node, &reporter3, "通報者3", setup_now, expires);
        put_post(
            &mut node,
            &author,
            1,
            p1_id,
            "hello reported post",
            setup_now + 50,
            setup_now,
            expires,
        );
        put_post(
            &mut node,
            &other,
            1,
            p3_id,
            "quiet post",
            setup_now + 40,
            setup_now,
            expires,
        );

        // reporter1: 投稿への通報 → 撤回 → 再通報(最新の再通報だけが有効)
        put_flag(
            &mut node,
            &reporter1,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p1_id,
            MOD_CATEGORY_SPAM,
            "初回スパム",
            setup_now + 10,
            setup_now,
            expires,
        );
        put_flag(
            &mut node,
            &reporter1,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p1_id,
            MOD_CATEGORY_RETRACT,
            "",
            setup_now + 20,
            setup_now,
            expires,
        );
        put_flag(
            &mut node,
            &reporter1,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p1_id,
            MOD_CATEGORY_HARASSMENT,
            "再通報コメント",
            setup_now + 30,
            setup_now,
            expires,
        );
        // 偽の撤回(署名が reporter1 の端末リストに無い)は受理されない。
        put_flag(
            &mut node,
            &other,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p1_id,
            MOD_CATEGORY_RETRACT,
            "",
            setup_now + 95,
            setup_now,
            expires,
        );
        // reporter2: 投稿者アカウントへの通報(投稿者 author の投稿に紐づく)
        put_flag(
            &mut node,
            &reporter2,
            &reporter2.account_id(),
            ModTargetKind::Account,
            author.account_id(),
            MOD_CATEGORY_ILLEGAL,
            "規約違反アカウント",
            setup_now + 40,
            setup_now,
            expires,
        );
        // reporter3: 緊急カテゴリ(児童の性的虐待・搾取)。古い通報でも先頭に表示する。
        put_flag(
            &mut node,
            &reporter3,
            &reporter3.account_id(),
            ModTargetKind::Post,
            p1_id,
            MOD_CATEGORY_CSAM,
            "緊急の通報",
            setup_now + 25,
            setup_now,
            expires,
        );
        // other の投稿 P3: 通常通報 → 撤回、期限切れ通報、偽の通報はいずれも表示しない。
        put_flag(
            &mut node,
            &reporter1,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p3_id,
            MOD_CATEGORY_SENSITIVE,
            "撤回される通報",
            setup_now + 45,
            setup_now,
            expires,
        );
        put_flag(
            &mut node,
            &reporter1,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p3_id,
            MOD_CATEGORY_RETRACT,
            "",
            setup_now + 55,
            setup_now,
            expires,
        );
        put_flag(
            &mut node,
            &reporter1,
            &reporter1.account_id(),
            ModTargetKind::Post,
            p3_id,
            MOD_CATEGORY_SPAM,
            "期限切れ",
            setup_now + 5,
            setup_now,
            setup_now + 10,
        );
        put_flag(
            &mut node,
            &other,
            &reporter2.account_id(),
            ModTargetKind::Post,
            p3_id,
            MOD_CATEGORY_SPAM,
            "偽の通報",
            setup_now + 60,
            setup_now,
            expires,
        );

        let node = Arc::new(Mutex::new(node));
        let data = posts_payload_at(&node, "", 100, false, now);
        assert_eq!(data["reportedPosts"], 1);
        assert_eq!(data["reportTotal"], 3);
        assert_eq!(data["urgentReportTotal"], 1);
        assert_eq!(data["flagScanTruncated"], false);
        assert_eq!(data["posts"].as_array().unwrap().len(), 2);
        let posts = data["posts"].as_array().unwrap();
        let p1 = posts
            .iter()
            .find(|p| p["postId"].as_str() == Some(&hex_lower(&p1_id)))
            .unwrap();
        assert_eq!(p1["reported"], true);
        assert_eq!(p1["reportCount"], 3);
        assert_eq!(p1["postReportCount"], 2);
        assert_eq!(p1["accountReportCount"], 1);
        assert_eq!(p1["urgentReportCount"], 1);
        let reports = p1["reports"].as_array().unwrap();
        assert_eq!(reports.len(), 3);
        // 緊急カテゴリは作成時刻が古くても先頭に表示する。
        assert_eq!(reports[0]["target"], "post");
        assert_eq!(reports[0]["reporter"], hex_lower(&reporter3.account_id()));
        assert_eq!(reports[0]["reporterName"], "通報者3");
        assert_eq!(reports[0]["category"], MOD_CATEGORY_CSAM);
        assert_eq!(reports[0]["categoryLabel"], "児童の性的虐待・搾取");
        assert_eq!(reports[0]["urgent"], true);
        assert_eq!(reports[0]["comment"], "緊急の通報");
        assert_eq!(reports[1]["target"], "account");
        assert_eq!(reports[1]["reporter"], hex_lower(&reporter2.account_id()));
        assert_eq!(reports[1]["reporterName"], "通報者2");
        assert_eq!(reports[1]["category"], MOD_CATEGORY_ILLEGAL);
        assert_eq!(reports[1]["categoryLabel"], "違法");
        assert_eq!(reports[1]["urgent"], false);
        assert_eq!(reports[1]["comment"], "規約違反アカウント");
        assert_eq!(reports[2]["target"], "post");
        assert_eq!(reports[2]["reporter"], hex_lower(&reporter1.account_id()));
        assert_eq!(reports[2]["reporterName"], "通報者1");
        assert_eq!(reports[2]["category"], MOD_CATEGORY_HARASSMENT);
        assert_eq!(reports[2]["categoryLabel"], "ハラスメント");
        assert_eq!(reports[2]["urgent"], false);
        assert_eq!(reports[2]["comment"], "再通報コメント");
        let p3 = posts
            .iter()
            .find(|p| p["postId"].as_str() == Some(&hex_lower(&p3_id)))
            .unwrap();
        assert_eq!(p3["reported"], false);
        assert_eq!(p3["reportCount"], 0);
        assert_eq!(p3["reports"].as_array().unwrap().len(), 0);

        let filtered = posts_payload_at(&node, "", 100, true, now);
        assert_eq!(filtered["reportedPosts"], 1);
        assert_eq!(filtered["urgentReportTotal"], 1);
        assert_eq!(filtered["total"], 1);
        assert_eq!(filtered["posts"][0]["postId"], hex_lower(&p1_id));

        let quiet = posts_payload_at(&node, "quiet", 100, false, now);
        assert_eq!(quiet["total"], 1);
        assert_eq!(quiet["posts"][0]["postId"], hex_lower(&p3_id));

        // 検索は通報者名・通報コメントにも当たる。
        let by_reporter = posts_payload_at(&node, "通報者2", 100, false, now);
        assert_eq!(by_reporter["total"], 1);
        assert_eq!(by_reporter["posts"][0]["postId"], hex_lower(&p1_id));
        let by_comment = posts_payload_at(&node, "再通報コメント", 100, false, now);
        assert_eq!(by_comment["total"], 1);
        assert_eq!(by_comment["posts"][0]["postId"], hex_lower(&p1_id));

        let none = posts_payload_at(&node, "quiet", 100, true, now);
        assert_eq!(none["total"], 0);
        assert_eq!(none["reportedPosts"], 1);
    }

    #[test]
    fn loopback_host_check_rejects_rebinding_shapes() {
        assert!(host_is_loopback("127.0.0.1:9494"));
        assert!(host_is_loopback("localhost:9494"));
        assert!(host_is_loopback("[::1]:9494"));
        assert!(!host_is_loopback("127.evil.example:9494"));
        assert!(!host_is_loopback("192.168.1.2:9494"));
        assert!(origin_allowed(
            Some("http://127.0.0.1:9494"),
            "127.0.0.1:9494"
        ));
        assert!(!origin_allowed(
            Some("http://evil.example"),
            "127.0.0.1:9494"
        ));
    }

    #[test]
    fn deny_lines_are_parsed_and_validated() {
        let account = "a".repeat(64);
        let post_id = "b".repeat(64);
        let post = "c".repeat(112);
        // 後方互換の bare 記法。
        let t = parse_deny_target(&account).unwrap();
        assert_eq!(t.kind, DenyKind::Account);
        assert_eq!(t.canonical(), format!("account:{account}"));
        assert_eq!(
            parse_deny_target(&account.to_uppercase()).unwrap(),
            t
        );
        let t = parse_deny_target(&post).unwrap();
        assert_eq!(t.kind, DenyKind::PostKey);
        assert_eq!(t.canonical(), format!("post_key:{post}"));
        // 明示的な post_id(ミラーにも効く別名空間)。
        let pid = parse_deny_target(&format!("post_id:{post_id}")).unwrap();
        assert_eq!(pid.kind, DenyKind::PostId);
        assert_eq!(target_kind(&pid), "post_id");
        assert_eq!(target_kind(&parse_deny_target(&format!("post_key:{post}")).unwrap()), "post_key");
        assert!(parse_deny_target("abc").is_none());
        assert!(parse_deny_target(&"g".repeat(64)).is_none());
        let parsed = parse_deny_line(&format!("{account} # スパム"));
        assert_eq!(parsed.target, Some(t_account(&account)));
        assert_eq!(parsed.comment, "スパム");
        let parsed = parse_deny_line(&format!("post_id:{post_id} # スパム投稿"));
        assert_eq!(parsed.target.unwrap().kind, DenyKind::PostId);
        let parsed = parse_deny_line(&format!("post_key:{post}"));
        assert_eq!(parsed.target.unwrap().kind, DenyKind::PostKey);
    }

    fn t_account(account: &str) -> DenyTarget {
        parse_deny_target(account).unwrap()
    }

    #[test]
    fn state_payload_reads_info_and_deny_files() {
        let dir =
            std::env::temp_dir().join(format!("kamelio-admin-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let deny_path = dir.join("deny.txt");
        let info_path = dir.join("info.json");
        std::fs::write(
            &deny_path,
            format!("# comment\n{} # メモ\nnot-a-key\n", "c".repeat(64)),
        )
        .unwrap();
        write_operator_info_file(
            &info_path,
            &NodeOperatorInfo {
                name: "テストノード".into(),
                updated_at: "2026-12-20".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let state = AdminState {
            deny_path: Some(deny_path.clone()),
            info_path: Some(info_path.clone()),
            advertise: Some("1.2.3.4:9393".into()),
            operator: None,
            register_pow: 20,
        };
        let v = state_payload(&state).unwrap();
        assert_eq!(v["node"]["registerPow"], 20);
        assert_eq!(v["node"]["denyConfigured"], true);
        assert_eq!(v["info"]["name"], "テストノード");
        assert_eq!(v["deny"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(v["deny"]["entries"][0]["kind"], "account");
        assert_eq!(v["deny"]["entries"][0]["comment"], "メモ");
        assert_eq!(v["deny"]["invalidLines"], 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_post_is_unverified_and_not_attributed() {
        let setup_now = 1_800_000_000u64;
        let now = setup_now + 100;
        let expires = setup_now + 100_000;
        let victim = make_account(setup_now);
        let attacker = make_account(setup_now);
        let reporter = make_account(setup_now);
        let mut node = MailboxNode::new();
        put_identity(&mut node, &victim, setup_now, expires);
        put_identity(&mut node, &attacker, setup_now, expires);
        put_identity(&mut node, &reporter, setup_now, expires);
        put_profile(&mut node, &victim, "victim", setup_now, expires);
        put_profile(&mut node, &reporter, "reporter", setup_now, expires);
        // 被害者のキー位置に、別の端末鍵で署名した捏造投稿を置く。
        let post = PublicPost {
            post_id: [0x44; 32],
            author_id: victim.account_id(),
            device_id: attacker.device().device_id(),
            device_sequence: 1,
            previous_hash: [0u8; 32],
            created_at: setup_now + 50,
            visibility: "public".into(),
            content: "forged".into(),
            attachment_refs: Vec::new(),
            revision: 1,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let bytes = SignedObject::sign(post, attacker.device().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut key = victim.account_id().to_vec();
        key.extend_from_slice(&victim.device().device_id());
        key.extend_from_slice(&1u64.to_be_bytes());
        node.objects
            .put(objkind::POST, &key, 1, bytes, expires, setup_now)
            .unwrap();
        // 被害者アカウントへの有効な通報があっても、未検証投稿には紐づけない。
        put_flag(
            &mut node,
            &reporter,
            &reporter.account_id(),
            ModTargetKind::Account,
            victim.account_id(),
            MOD_CATEGORY_SPAM,
            "spam",
            setup_now + 10,
            setup_now,
            expires,
        );
        // 投稿を通報対象にする(未検証でも通報対象の post_id と一致すれば表示される)。
        put_flag(
            &mut node,
            &reporter,
            &reporter.account_id(),
            ModTargetKind::Post,
            [0x44; 32],
            MOD_CATEGORY_SPAM,
            "spam",
            setup_now + 11,
            setup_now,
            expires,
        );
        let node = Arc::new(Mutex::new(node));
        let data = posts_payload_at(&node, "", 100, true, now);
        let posts = data["posts"].as_array().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0]["verified"], false);
        assert_eq!(posts[0]["author"], "");
        assert_eq!(posts[0]["authorName"], "");
        assert_eq!(posts[0]["accountReportCount"], 0);
        assert_eq!(posts[0]["postReportCount"], 1);
    }

    #[test]
    fn posts_payload_reports_exact_denied_post_target() {
        let setup_now = 1_800_000_000u64;
        let now = setup_now + 100;
        let expires = setup_now + 100_000;
        let acc = make_account(setup_now);
        let mut node = MailboxNode::new();
        put_identity(&mut node, &acc, setup_now, expires);
        let post_id = [0x66; 32];
        let seq = 1u64;
        put_post(
            &mut node,
            &acc,
            seq,
            post_id,
            "target",
            setup_now + 50,
            setup_now,
            expires,
        );
        let mut key = acc.account_id().to_vec();
        key.extend_from_slice(&acc.device().device_id());
        key.extend_from_slice(&seq.to_be_bytes());
        let key_hex = hex_lower(&key);
        let post_hex = hex_lower(&post_id);
        let node = Arc::new(Mutex::new(node));

        // post_id 拒否: 解除に使う正確な対象(ミラーにも効く post_id)を返す。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), vec![post_id], now);
        let data = posts_payload_at(&node, "", 100, false, now);
        let row = data["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["postId"] == json!(post_hex))
            .expect("post row");
        assert_eq!(row["deniedPost"], true);
        assert_eq!(row["deniedPostTarget"], json!(format!("post_id:{post_hex}")));
        assert_eq!(row["deniedPostKind"], "post_id");

        // キー接頭辞(post_key)拒否: 保存位置キーの正規化対象を返す。
        let _ = node
            .lock()
            .unwrap()
            .set_denied_objects(Vec::new(), Vec::new(), now);
        let _ = node
            .lock()
            .unwrap()
            .set_denied_prefixes(vec![key.clone()], now);
        let data = posts_payload_at(&node, "", 100, false, now);
        let row = data["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["postId"] == json!(post_hex))
            .expect("post row");
        assert_eq!(row["deniedPost"], true);
        assert_eq!(
            row["deniedPostTarget"],
            json!(format!("post_key:{key_hex}"))
        );
        assert_eq!(row["deniedPostKind"], "post_key");
    }

    #[test]
    fn deny_remove_returns_404_when_target_missing() {
        let dir =
            std::env::temp_dir().join(format!("kamelio-admin-remove-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let deny_path = dir.join("deny.txt");
        let account = "a".repeat(64);
        std::fs::write(&deny_path, format!("account:{account}\n")).unwrap();
        let node = Arc::new(Mutex::new(MailboxNode::new()));
        let state = AdminState {
            deny_path: Some(deny_path.clone()),
            info_path: None,
            advertise: None,
            operator: None,
            register_pow: 0,
        };
        let request = |target: &str| Request {
            method: "POST".into(),
            path: "/api/deny/remove".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({ "target": target })).unwrap(),
        };
        // 存在しない post_id の解除は成功扱いにせず 404。
        let missing = format!("post_id:{}", "b".repeat(64));
        let resp = deny_remove(&request(&missing), &node, &state);
        assert_eq!(resp.status, 404);
        assert!(std::fs::read_to_string(&deny_path)
            .unwrap()
            .contains(&format!("account:{account}")));
        // 存在する対象は正規化済みの指定で解除できる。
        let resp = deny_remove(&request(&format!("account:{account}")), &node, &state);
        assert_eq!(resp.status, 200);
        assert!(!std::fs::read_to_string(&deny_path)
            .unwrap()
            .contains(&account));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

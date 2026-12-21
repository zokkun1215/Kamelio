//! ノード運用者向けのローカル管理 GUI(モデレーションとノード個別情報)。
//!
//! - ループバックアドレスだけで受ける(遠隔からは SSH ポート転送などで使う)。
//! - `/api/*` は独自ヘッダー `X-Kamelio-Admin: 1` と同一オリジンを要求する
//!   (ブラウザからの CSRF・DNS リバインディング対策。認証の代わりにループバック限定)。
//! - モデレーションは既存の `--deny-list` ファイルを編集して即時反映する。
//! - ノード個別情報は `--node-info` の JSON ファイルを編集し、公開 `/kamelio-node.json` の
//!   `operatorInfo` に反映する。
//! - 管理 API の応答はすべて JSON。画面は埋め込み HTML で、外部資源を読み込まない。

use kamelio_core::objects::{Profile, PublicPost, SignedObject};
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
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ADMIN_HTML: &str = include_str!("admin.html");
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 128 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_POSTS_RETURNED: usize = 200;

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
    for stream in listener.incoming() {
        let Ok(s) = stream else { continue };
        let node = Arc::clone(&node);
        let state = state.clone();
        let _ = std::thread::Builder::new().spawn(move || {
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
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if buf.len() > MAX_HEAD {
            return Err("request header too large".into());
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
            Response::json(200, "OK", &posts_payload(node, &q, limit))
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
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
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

fn valid_deny_target(target: &str) -> Option<String> {
    let t = target.trim().to_ascii_lowercase();
    let valid = (t.len() == 64 || t.len() == 112) && t.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then_some(t)
}

#[derive(Clone)]
struct DenyLine {
    raw: String,
    target: Option<String>,
    comment: String,
}

fn parse_deny_line(line: &str) -> DenyLine {
    let (entry, comment) = match line.split_once('#') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (line.trim(), ""),
    };
    let target = valid_deny_target(entry);
    DenyLine {
        raw: line.to_string(),
        target,
        comment: comment.to_string(),
    }
}

fn target_kind(target: &str) -> &'static str {
    if target.len() == 64 {
        "account"
    } else {
        "post"
    }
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
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    {
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| format!("拒否リストを書けません: {e}"))?;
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
    let Ok(body) = parse_json_body(req) else {
        return Response::error(400, "Bad Request", "invalid JSON body");
    };
    let Some(target) = body
        .get("target")
        .and_then(Value::as_str)
        .and_then(valid_deny_target)
    else {
        return Response::error(
            400,
            "Bad Request",
            "対象は 64 桁（アカウント ID）または 112 桁（投稿キー）の 16 進数で指定してください",
        );
    };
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
        target.clone()
    } else {
        format!("{target} # {comment}")
    };
    if let Some(existing) = lines
        .iter_mut()
        .find(|l| l.target.as_deref() == Some(target.as_str()))
    {
        existing.raw = line.clone();
        existing.comment = comment;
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
    Response::json(200, "OK", &json!({ "ok": true, "target": target }))
}

fn deny_remove(req: &Request, node: &Arc<Mutex<MailboxNode>>, state: &AdminState) -> Response {
    let Some(path) = state.deny_path.as_deref() else {
        return Response::error(
            409,
            "Conflict",
            "このノードは --deny-list なしで起動されているため、拒否リストを編集できません",
        );
    };
    let Ok(body) = parse_json_body(req) else {
        return Response::error(400, "Bad Request", "invalid JSON body");
    };
    let Some(target) = body
        .get("target")
        .and_then(Value::as_str)
        .and_then(valid_deny_target)
    else {
        return Response::error(400, "Bad Request", "対象の形式が不正です");
    };
    let lines = match read_deny_lines(path) {
        Ok(l) => l,
        Err(e) => return Response::error(500, "Internal Server Error", &e),
    };
    let kept: Vec<DenyLine> = lines
        .into_iter()
        .filter(|l| l.target.as_deref() != Some(target.as_str()))
        .collect();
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
    Response::json(200, "OK", &json!({ "ok": true, "target": target }))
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
                                "target": t,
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

fn posts_payload(node: &Arc<Mutex<MailboxNode>>, query: &str, limit: usize) -> Value {
    let now = super::now();
    let q = query.trim().to_lowercase();
    struct Snap {
        key: Vec<u8>,
        post: PublicPost,
        expires_at: u64,
        quarantined: bool,
        denied_account: bool,
        denied_post: bool,
    }
    let (snaps, profiles, denied_post_ids, total_posts, total_bytes) = {
        let Ok(n) = node.lock() else {
            return json!({ "posts": [], "total": 0, "postsStored": 0, "bytesStored": 0, "error": "node busy" });
        };
        let mut profiles: HashMap<[u8; 32], String> = HashMap::new();
        n.objects.for_each_kind(objkind::PROFILE, |key, o| {
            if o.expires_at > now && key.len() == 32 {
                if let Ok(obj) = SignedObject::<Profile>::decode_envelope(&o.object) {
                    if obj.payload.account.as_slice() == key {
                        profiles.insert(obj.payload.account, obj.payload.display_name.clone());
                    }
                }
            }
        });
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
            snaps.push(Snap {
                key: key.to_vec(),
                post: obj.payload,
                expires_at: o.expires_at,
                quarantined: o.quarantined,
                denied_account: denied
                    .iter()
                    .any(|p| p.len() == 32 && key.len() >= 32 && p.as_slice() == &key[..32]),
                denied_post: denied.iter().any(|p| p.len() == 56 && p.as_slice() == key),
            });
        });
        (
            snaps,
            profiles,
            denied_post_ids,
            count,
            n.objects.total_bytes(),
        )
    };
    let mut rows: Vec<(u64, String, Value)> = Vec::new();
    for snap in snaps {
        let p = snap.post;
        let author_hex = hex_lower(&p.author_id);
        let post_hex = hex_lower(&p.post_id);
        let key_hex = hex_lower(&snap.key);
        let author_name = profiles.get(&p.author_id).cloned().unwrap_or_default();
        if !q.is_empty() {
            let hay = format!(
                "{} {} {} {} {}",
                p.content.to_lowercase(),
                author_hex,
                post_hex,
                key_hex,
                author_name.to_lowercase()
            );
            if !hay.contains(&q) {
                continue;
            }
        }
        let row = json!({
            "key": key_hex,
            "postId": post_hex,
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
            "deniedPost": snap.denied_post || denied_post_ids.contains(&p.post_id),
        });
        rows.push((p.created_at, key_hex, row));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let total = rows.len();
    let truncated = total > limit;
    let posts: Vec<Value> = rows.into_iter().take(limit).map(|(_, _, v)| v).collect();
    json!({
        "posts": posts,
        "total": total,
        "truncated": truncated,
        "postsStored": total_posts,
        "bytesStored": total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let post = "b".repeat(112);
        assert_eq!(valid_deny_target(&account), Some(account.clone()));
        assert_eq!(
            valid_deny_target(&account.to_uppercase()),
            Some(account.clone())
        );
        assert_eq!(valid_deny_target(&post), Some(post.clone()));
        assert_eq!(valid_deny_target("abc"), None);
        assert_eq!(valid_deny_target(&"g".repeat(64)), None);
        let parsed = parse_deny_line(&format!("{account} # スパム"));
        assert_eq!(parsed.target.as_deref(), Some(account.as_str()));
        assert_eq!(parsed.comment, "スパム");
        assert_eq!(target_kind(&account), "account");
        assert_eq!(target_kind(&post), "post");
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
}

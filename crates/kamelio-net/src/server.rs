//! メールボックスノードサーバー。TCP でリクエストを処理する。
//!
//! スレッドモデル: 接続ごとに 1 スレッド。ノード状態は共有ミューテックスで
//! 保護する。小規模ノードには十分で、非同期ランタイムへの依存を避けられる。

use crate::protocol::{RemoveOp, Request, Response, MAX_FRAME_LEN};
use kamelio_delivery::{Caps, MailboxNode};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// メールボックスノードのサーバー。
pub struct NodeServer {
    node: Arc<Mutex<MailboxNode>>,
}

impl NodeServer {
    pub fn new(node: MailboxNode) -> Self {
        NodeServer {
            node: Arc::new(Mutex::new(node)),
        }
    }

    /// 内部ノードへの参照(テスト・登録用)。
    pub fn node(&self) -> Arc<Mutex<MailboxNode>> {
        Arc::clone(&self.node)
    }

    /// リッスンしてリクエストを処理し続ける。戻らない。
    pub fn serve(&self, addr: &str) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr)?;
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let node = Arc::clone(&self.node);
                    std::thread::spawn(move || {
                        let _ = handle_conn(s, node);
                    });
                }
                Err(_) => continue,
            }
        }
        Ok(())
    }

    /// リクエスト 1 件を処理する(トランスポート非依存)。
    pub fn handle(node: &Arc<Mutex<MailboxNode>>, req: &Request) -> Response {
        let mut node = match node.lock() {
            Ok(n) => n,
            Err(_) => return Response::Error("internal".into()),
        };
        let t = now();
        match req {
            Request::Challenge => {
                let (ch, exp) = node.issue_challenge(t);
                Response::Challenge {
                    challenge: ch,
                    expiry: exp,
                }
            }
            Request::Register {
                mailbox_id,
                read,
                ack,
                delete,
            } => {
                node.register(
                    mailbox_id,
                    Caps {
                        read: *read,
                        ack: *ack,
                        delete: *delete,
                    },
                );
                Response::Ok
            }
            Request::Deposit {
                mailbox_id,
                blob,
                expires_at,
            } => match node.deposit(mailbox_id, blob.clone(), t, *expires_at) {
                Ok(id) => Response::Deposited { id },
                Err(e) => Response::Error(format!("{e:?}")),
            },
            Request::Fetch {
                mailbox_id,
                challenge,
                expiry,
                proof,
            } => match node.fetch(mailbox_id, challenge, *expiry, proof, t) {
                Ok(envs) => Response::Envelopes {
                    envs: envs.into_iter().map(|e| (e.id.to_vec(), e.blob)).collect(),
                },
                Err(e) => Response::Error(format!("{e:?}")),
            },
            Request::Remove {
                op,
                mailbox_id,
                ids,
                challenge,
                expiry,
                proof,
            } => {
                let result = match op {
                    RemoveOp::Ack => node.ack(mailbox_id, ids, challenge, *expiry, proof, t),
                    RemoveOp::Delete => node.delete(mailbox_id, ids, challenge, *expiry, proof, t),
                };
                match result {
                    Ok(count) => Response::Removed { count: count as u64 },
                    Err(e) => Response::Error(format!("{e:?}")),
                }
            }
            Request::PutObject {
                kind,
                key,
                version,
                object,
                expires_at,
            } => match node
                .objects
                .put(*kind, key, *version, object.clone(), *expires_at, t)
            {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(format!("{e:?}")),
            },
            Request::GetObject { kind, key } => match node.objects.get(*kind, key, t) {
                Some((version, object)) => Response::Object { version, object },
                None => Response::NotFound,
            },
            Request::ListObjects { kind, prefix } => Response::Keys {
                keys: node.objects.list(*kind, prefix, t),
            },
        }
    }
}

/// 接続 1 本を処理する。フレームを読み、レスポンスを返すループ。
fn handle_conn(mut stream: TcpStream, node: Arc<Mutex<MailboxNode>>) -> std::io::Result<()> {
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            return Ok(()); // 切断
        }
        let len = u32::from_be_bytes(len_buf);
        if len > MAX_FRAME_LEN {
            return Ok(()); // 過大フレームは接続を閉じる
        }
        let mut buf = vec![0u8; len as usize];
        stream.read_exact(&mut buf)?;
        let response = match Request::decode(&buf) {
            Ok(req) => NodeServer::handle(&node, &req),
            Err(_) => Response::Error("malformed-request".into()),
        };
        let payload = match response.encode() {
            Ok(p) => p,
            Err(_) => return Ok(()),
        };
        stream.write_all(&(payload.len() as u32).to_be_bytes())?;
        stream.write_all(&payload)?;
    }
}

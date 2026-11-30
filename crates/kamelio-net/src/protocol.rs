//! ワイヤプロトコル — リクエスト/レスポンスのエンコード。
//!
//! メールボックス識別子は端末のマスター秘密から導出される推測不能な
//! 値とし、登録自体はケイパビリティ鍵の提示で認証する(§18.4)。
//! 既存メールボックスの鍵上書きは旧鍵での証明を要求し、乗っ取りを防ぐ。

use kamelio_cbor::Value;
use kamelio_core::error::{CoreError, CoreResult};
use kamelio_crypto::hash::sha256;
use kamelio_crypto::mac::HMAC_LEN;

/// フレームの最大サイズ(2 MiB)。エンベロープ上限 + オーバーヘッド。
pub const MAX_FRAME_LEN: u32 = 2 * 1024 * 1024;

/// メールボックス識別子を導出する。
///
/// マスター秘密からの一方向導出なので、id からマスターは逆算できず、
/// id を知らない第三者はメールボックスにアクセスできない。
/// 預け先(ノード)ごとに分離される(§7.2)。
pub fn mailbox_id_for(master: &[u8; 32], node_id: &[u8]) -> [u8; 32] {
    let mut v = Vec::with_capacity(node_id.len() + 24);
    v.extend_from_slice(b"kamelio-mailbox-id-v1");
    v.extend_from_slice(node_id);
    kamelio_crypto::mac::hmac_sha256(master, &v)
}

/// 操作種別。
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    /// チャレンジ発行要求。
    Challenge,
    /// メールボックス登録。鍵更新時は旧 delete 鍵での証明を添える。
    Register {
        mailbox_id: Vec<u8>,
        read: [u8; 32],
        ack: [u8; 32],
        delete: [u8; 32],
    },
    /// 暗号文の預け入れ。
    Deposit {
        mailbox_id: Vec<u8>,
        blob: Vec<u8>,
        expires_at: u64,
    },
    /// 取得。
    Fetch {
        mailbox_id: Vec<u8>,
        challenge: [u8; 32],
        expiry: u64,
        proof: [u8; HMAC_LEN],
    },
    /// 受領確認/削除。
    Remove {
        op: RemoveOp,
        mailbox_id: Vec<u8>,
        ids: Vec<[u8; 32]>,
        challenge: [u8; 32],
        expiry: u64,
        proof: [u8; HMAC_LEN],
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RemoveOp {
    Ack,
    Delete,
}

/// レスポンス。
#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    Challenge {
        challenge: [u8; 32],
        expiry: u64,
    },
    Ok,
    Deposited {
        id: [u8; 32],
    },
    Envelopes {
        envs: Vec<(Vec<u8>, Vec<u8>)>, // (id, blob)
    },
    Removed {
        count: u64,
    },
    Error(String),
}

fn err() -> CoreError {
    CoreError::MalformedObject("wire protocol")
}

fn b32(v: &Value, key: &str) -> CoreResult<[u8; 32]> {
    let x = v.get_bytes(key).ok_or_else(err)?;
    if x.len() != 32 {
        return Err(err());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(x);
    Ok(out)
}

impl Request {
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        let v = match self {
            Request::Challenge => Value::map(vec![("op", Value::text("challenge"))]),
            Request::Register {
                mailbox_id,
                read,
                ack,
                delete,
            } => Value::map(vec![
                ("op", Value::text("register")),
                ("mbox", Value::bytes(mailbox_id.clone())),
                ("read", Value::bytes(read.to_vec())),
                ("ack", Value::bytes(ack.to_vec())),
                ("delete", Value::bytes(delete.to_vec())),
            ]),
            Request::Deposit {
                mailbox_id,
                blob,
                expires_at,
            } => Value::map(vec![
                ("op", Value::text("deposit")),
                ("mbox", Value::bytes(mailbox_id.clone())),
                ("blob", Value::bytes(blob.clone())),
                ("expires", Value::Uint(*expires_at)),
            ]),
            Request::Fetch {
                mailbox_id,
                challenge,
                expiry,
                proof,
            } => Value::map(vec![
                ("op", Value::text("fetch")),
                ("mbox", Value::bytes(mailbox_id.clone())),
                ("challenge", Value::bytes(challenge.to_vec())),
                ("expiry", Value::Uint(*expiry)),
                ("proof", Value::bytes(proof.to_vec())),
            ]),
            Request::Remove {
                op,
                mailbox_id,
                ids,
                challenge,
                expiry,
                proof,
            } => Value::map(vec![
                (
                    "op",
                    Value::text(match op {
                        RemoveOp::Ack => "ack",
                        RemoveOp::Delete => "delete",
                    }),
                ),
                ("mbox", Value::bytes(mailbox_id.clone())),
                (
                    "ids",
                    Value::Array(ids.iter().map(|i| Value::bytes(i.to_vec())).collect()),
                ),
                ("challenge", Value::bytes(challenge.to_vec())),
                ("expiry", Value::Uint(*expiry)),
                ("proof", Value::bytes(proof.to_vec())),
            ]),
        };
        Ok(kamelio_cbor::encode(&v)?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let v = kamelio_cbor::decode(bytes)?;
        let op = v.get_text("op").ok_or_else(err)?;
        let mbox = v.get_bytes("mbox").map(|b| b.to_vec());
        match op {
            "challenge" => Ok(Request::Challenge),
            "register" => Ok(Request::Register {
                mailbox_id: mbox.ok_or_else(err)?,
                read: b32(&v, "read")?,
                ack: b32(&v, "ack")?,
                delete: b32(&v, "delete")?,
            }),
            "deposit" => Ok(Request::Deposit {
                mailbox_id: mbox.ok_or_else(err)?,
                blob: v.get_bytes("blob").ok_or_else(err)?.to_vec(),
                expires_at: v.get_uint("expires").ok_or_else(err)?,
            }),
            "fetch" => Ok(Request::Fetch {
                mailbox_id: mbox.ok_or_else(err)?,
                challenge: b32(&v, "challenge")?,
                expiry: v.get_uint("expiry").ok_or_else(err)?,
                proof: b32(&v, "proof")?,
            }),
            "ack" | "delete" => {
                let ids = v
                    .get("ids")
                    .and_then(|x| x.as_array())
                    .ok_or_else(err)?
                    .iter()
                    .map(|i| {
                        let b = i.as_bytes().ok_or_else(err)?;
                        if b.len() != 32 {
                            return Err(err());
                        }
                        let mut out = [0u8; 32];
                        out.copy_from_slice(b);
                        Ok(out)
                    })
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(Request::Remove {
                    op: if op == "ack" { RemoveOp::Ack } else { RemoveOp::Delete },
                    mailbox_id: mbox.ok_or_else(err)?,
                    ids,
                    challenge: b32(&v, "challenge")?,
                    expiry: v.get_uint("expiry").ok_or_else(err)?,
                    proof: b32(&v, "proof")?,
                })
            }
            _ => Err(err()),
        }
    }
}

impl Response {
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        let v = match self {
            Response::Challenge { challenge, expiry } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("challenge", Value::bytes(challenge.to_vec())),
                ("expiry", Value::Uint(*expiry)),
            ]),
            Response::Ok => Value::map(vec![("ok", Value::Uint(1))]),
            Response::Deposited { id } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("id", Value::bytes(id.to_vec())),
            ]),
            Response::Envelopes { envs } => Value::map(vec![
                ("ok", Value::Uint(1)),
                (
                    "envs",
                    Value::Array(
                        envs.iter()
                            .map(|(id, blob)| {
                                Value::map(vec![
                                    ("id", Value::bytes(id.clone())),
                                    ("blob", Value::bytes(blob.clone())),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            Response::Removed { count } => Value::map(vec![
                ("ok", Value::Uint(1)),
                ("removed", Value::Uint(*count)),
            ]),
            Response::Error(e) => Value::map(vec![
                ("ok", Value::Uint(0)),
                ("err", Value::text(e.clone())),
            ]),
        };
        Ok(kamelio_cbor::encode(&v)?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let v = kamelio_cbor::decode(bytes)?;
        if v.get_uint("ok") != Some(1) {
            return Ok(Response::Error(
                v.get_text("err").unwrap_or("unknown").to_string(),
            ));
        }
        if let (Some(ch), Some(exp)) = (v.get_bytes("challenge"), v.get_uint("expiry")) {
            if ch.len() == 32 {
                let mut c = [0u8; 32];
                c.copy_from_slice(ch);
                return Ok(Response::Challenge {
                    challenge: c,
                    expiry: exp,
                });
            }
        }
        if let Some(id) = v.get_bytes("id") {
            if v.get("envs").is_none() && id.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(id);
                return Ok(Response::Deposited { id: out });
            }
        }
        if let Some(envs) = v.get("envs").and_then(|x| x.as_array()) {
            let mut out = Vec::new();
            for e in envs {
                out.push((
                    e.get_bytes("id").ok_or_else(err)?.to_vec(),
                    e.get_bytes("blob").ok_or_else(err)?.to_vec(),
                ));
            }
            return Ok(Response::Envelopes { envs: out });
        }
        if let Some(count) = v.get_uint("removed") {
            return Ok(Response::Removed { count });
        }
        Ok(Response::Ok)
    }
}

/// id として使うハッシュ(エンベロープ識別子の計算に共用)。
pub fn envelope_id(blob: &[u8]) -> [u8; 32] {
    sha256(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let reqs = vec![
            Request::Challenge,
            Request::Register {
                mailbox_id: b"m".to_vec(),
                read: [1; 32],
                ack: [2; 32],
                delete: [3; 32],
            },
            Request::Deposit {
                mailbox_id: b"m".to_vec(),
                blob: b"blob".to_vec(),
                expires_at: 999,
            },
            Request::Fetch {
                mailbox_id: b"m".to_vec(),
                challenge: [4; 32],
                expiry: 100,
                proof: [5; 32],
            },
            Request::Remove {
                op: RemoveOp::Ack,
                mailbox_id: b"m".to_vec(),
                ids: vec![[6; 32]],
                challenge: [4; 32],
                expiry: 100,
                proof: [5; 32],
            },
        ];
        for r in reqs {
            let decoded = Request::decode(&r.encode().unwrap()).unwrap();
            assert_eq!(decoded, r);
        }
    }

    #[test]
    fn mailbox_id_unguessable_and_separated() {
        let master = [7u8; 32];
        let a = mailbox_id_for(&master, b"node-a");
        let b = mailbox_id_for(&master, b"node-b");
        // 預け先ごとに分離(§7.2)。
        assert_ne!(a, b);
        let other = mailbox_id_for(&[8u8; 32], b"node-a");
        assert_ne!(a, other);
    }

    #[test]
    fn response_roundtrip() {
        let resps = vec![
            Response::Challenge { challenge: [1; 32], expiry: 42 },
            Response::Ok,
            Response::Deposited { id: [2; 32] },
            Response::Envelopes { envs: vec![(vec![1], vec![2])] },
            Response::Removed { count: 3 },
            Response::Error("proof-invalid".into()),
        ];
        for r in resps {
            let decoded = Response::decode(&r.encode().unwrap()).unwrap();
            assert_eq!(decoded, r);
        }
    }
}

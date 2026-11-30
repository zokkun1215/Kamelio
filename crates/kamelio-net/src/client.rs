//! ノードへのクライアント接続。ブロッキング TCP。

use crate::protocol::{RemoveOp, Request, Response, MAX_FRAME_LEN};
use kamelio_crypto::mac::HMAC_LEN;
use std::io::{Read, Write};
use std::net::TcpStream;

#[derive(Debug)]
pub enum NetError {
    Io(std::io::Error),
    Core(kamelio_core::error::CoreError),
    /// ノード側で拒否された。
    NodeError(String),
    /// レスポンスの形式が不正。
    BadResponse,
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for NetError {}
impl From<std::io::Error> for NetError {
    fn from(e: std::io::Error) -> Self {
        NetError::Io(e)
    }
}
impl From<kamelio_core::error::CoreError> for NetError {
    fn from(e: kamelio_core::error::CoreError) -> Self {
        NetError::Core(e)
    }
}

pub type NetResult<T> = Result<T, NetError>;

/// ノードへの接続。
pub struct NodeClient {
    stream: TcpStream,
}

impl NodeClient {
    pub fn connect(addr: &str) -> NetResult<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true).ok();
        Ok(NodeClient { stream })
    }

    fn roundtrip(&mut self, req: &Request) -> NetResult<Response> {
        let payload = req.encode()?;
        self.stream
            .write_all(&(payload.len() as u32).to_be_bytes())?;
        self.stream.write_all(&payload)?;
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf);
        if len > MAX_FRAME_LEN {
            return Err(NetError::BadResponse);
        }
        let mut buf = vec![0u8; len as usize];
        self.stream.read_exact(&mut buf)?;
        let resp = Response::decode(&buf)?;
        if let Response::Error(e) = resp {
            return Err(NetError::NodeError(e));
        }
        Ok(resp)
    }

    /// チャレンジを発行してもらう。
    pub fn challenge(&mut self) -> NetResult<([u8; 32], u64)> {
        match self.roundtrip(&Request::Challenge)? {
            Response::Challenge { challenge, expiry } => Ok((challenge, expiry)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// メールボックスを登録する。
    pub fn register(
        &mut self,
        mailbox_id: &[u8],
        read: &[u8; 32],
        ack: &[u8; 32],
        delete: &[u8; 32],
    ) -> NetResult<()> {
        self.roundtrip(&Request::Register {
            mailbox_id: mailbox_id.to_vec(),
            read: *read,
            ack: *ack,
            delete: *delete,
        })?;
        Ok(())
    }

    /// 暗号文を預ける。エンベロープ id を返す。
    pub fn deposit(&mut self, mailbox_id: &[u8], blob: &[u8], expires_at: u64) -> NetResult<[u8; 32]> {
        match self.roundtrip(&Request::Deposit {
            mailbox_id: mailbox_id.to_vec(),
            blob: blob.to_vec(),
            expires_at,
        })? {
            Response::Deposited { id } => Ok(id),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 暗号文を取得する。(id, blob) のリストを返す。
    pub fn fetch(
        &mut self,
        mailbox_id: &[u8],
        proof: &[u8; HMAC_LEN],
        challenge: &[u8; 32],
        expiry: u64,
    ) -> NetResult<Vec<(Vec<u8>, Vec<u8>)>> {
        match self.roundtrip(&Request::Fetch {
            mailbox_id: mailbox_id.to_vec(),
            challenge: *challenge,
            expiry,
            proof: *proof,
        })? {
            Response::Envelopes { envs } => Ok(envs),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 受領確認。
    pub fn ack(
        &mut self,
        mailbox_id: &[u8],
        ids: &[[u8; 32]],
        proof: &[u8; HMAC_LEN],
        challenge: &[u8; 32],
        expiry: u64,
    ) -> NetResult<u64> {
        self.remove(RemoveOp::Ack, mailbox_id, ids, proof, challenge, expiry)
    }

    /// 削除(撤回など)。
    pub fn delete(
        &mut self,
        mailbox_id: &[u8],
        ids: &[[u8; 32]],
        proof: &[u8; HMAC_LEN],
        challenge: &[u8; 32],
        expiry: u64,
    ) -> NetResult<u64> {
        self.remove(RemoveOp::Delete, mailbox_id, ids, proof, challenge, expiry)
    }

    fn remove(
        &mut self,
        op: RemoveOp,
        mailbox_id: &[u8],
        ids: &[[u8; 32]],
        proof: &[u8; HMAC_LEN],
        challenge: &[u8; 32],
        expiry: u64,
    ) -> NetResult<u64> {
        match self.roundtrip(&Request::Remove {
            op,
            mailbox_id: mailbox_id.to_vec(),
            ids: ids.to_vec(),
            challenge: *challenge,
            expiry,
            proof: *proof,
        })? {
            Response::Removed { count } => Ok(count),
            _ => Err(NetError::BadResponse),
        }
    }
}

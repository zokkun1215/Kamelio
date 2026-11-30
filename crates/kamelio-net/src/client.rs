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

/// `Read + Write` をトレイトオブジェクト化するためのトレイト。
///
/// TCP 直通と Tor 経由でストリーム型が異なるため、ポリシー判定後の
/// 接続を統一的に扱う(§6.2 通信の一元管理)。
pub trait IoStream: Read + Write {}
impl<T: Read + Write> IoStream for T {}

/// 型消去されたストリーム上のノードクライアント。
pub type BoxedNodeClient = NodeClient<Box<dyn IoStream>>;

/// ノードへの接続。
///
/// ストリームに対してジェネリック。TCP 直通(`connect`)のほか、
/// Tor 経由など任意の `Read + Write` ストリーム上で動作する
/// (`over_stream`、§5/§6 の通信モード対応)。
pub struct NodeClient<S: Read + Write = TcpStream> {
    stream: S,
}

impl NodeClient<TcpStream> {
    /// TCP で直接接続する(clearnet。スタンダード/リレーモード用)。
    pub fn connect(addr: &str) -> NetResult<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true).ok();
        Ok(NodeClient { stream })
    }
}

impl<S: Read + Write> NodeClient<S> {
    /// 任意の確立済みストリーム上でノードプロトコルを話す。
    ///
    /// Tor 経由の場合は TorTransport が作ったストリームを渡す。
    /// ポリシー判定(kamelio-tor)は接続前に済ませること。
    pub fn over_stream(stream: S) -> Self {
        NodeClient { stream }
    }

    /// ストリームを型消去して返す。
    pub fn boxed(self) -> BoxedNodeClient
    where
        S: 'static,
    {
        NodeClient {
            stream: Box::new(self.stream),
        }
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

    /// 公開オブジェクトを保管する(§7.2/§19.1)。
    ///
    /// オブジェクトは署名済みで自己検証可能。ノードは版の単調増加を
    /// 強制するので、version は前回より大きい値にする。
    pub fn put_object(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        object: &[u8],
        expires_at: u64,
    ) -> NetResult<()> {
        match self.roundtrip(&crate::protocol::Request::PutObject {
            kind,
            key: key.to_vec(),
            version,
            object: object.to_vec(),
            expires_at,
        })? {
            Response::Ok => Ok(()),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 公開オブジェクトを取得する。無ければ None。
    pub fn get_object(&mut self, kind: u64, key: &[u8]) -> NetResult<Option<(u64, Vec<u8>)>> {
        match self.roundtrip(&crate::protocol::Request::GetObject {
            kind,
            key: key.to_vec(),
        })? {
            Response::Object { version, object } => Ok(Some((version, object))),
            Response::NotFound => Ok(None),
            _ => Err(NetError::BadResponse),
        }
    }

    /// キーをプレフィックスで列挙する(タイムライン収集用)。
    pub fn list_objects(&mut self, kind: u64, prefix: &[u8]) -> NetResult<Vec<(Vec<u8>, u64)>> {
        match self.roundtrip(&crate::protocol::Request::ListObjects {
            kind,
            prefix: prefix.to_vec(),
        })? {
            Response::Keys { keys } => Ok(keys),
            _ => Err(NetError::BadResponse),
        }
    }
}

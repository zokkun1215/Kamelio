//! ノードへのクライアント接続。ブロッキング TCP。

use crate::protocol::{RemoveOp, Request, Response, MAX_FRAME_LEN};
use kamelio_crypto::mac::HMAC_LEN;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use web_time::Instant;

const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_FRAME_DEADLINE: Duration = Duration::from_secs(60);
const READ_CHUNK: usize = 16 * 1024;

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

/// GetObjects の応答 1 件分(キー・版・本文)。
pub type BatchObject = (Vec<u8>, u64, Vec<u8>);
/// 列挙の応答 1 件分(キー・版)。
pub type KeyVersion = (Vec<u8>, u64);

/// `Read + Write` をトレイトオブジェクト化するためのトレイト。
///
/// TCP 直通と Tor 経由でストリーム型が異なるため、ポリシー判定後の
/// 接続を統一的に扱う(§6.2 通信の一元管理)。
pub trait IoStream: Read + Write {}
impl<T: Read + Write> IoStream for T {}

/// 計算証明の 1 回の探索に使う時間の上限(ノードの無通信切断 30 秒より短く)。
const POW_ATTEMPT_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

/// ノードの "PowRequired(<bits>)" 応答から要求ビット数を取り出す。
fn parse_pow_required(e: &str) -> Option<u8> {
    e.strip_prefix("PowRequired(")?.strip_suffix(')')?.parse().ok()
}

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
    /// 悪意あるノードによる無期限ハングを防ぐため接続・読み書きタイムアウトを設定する。
    pub fn connect(addr: &str) -> NetResult<Self> {
        Self::connect_timeout(addr, CLIENT_CONNECT_TIMEOUT)
    }

    /// 接続の待ち時間を指定して接続する(アプリは短くして、落ちたノードで長く待たない)。
    pub fn connect_timeout(addr: &str, timeout: Duration) -> NetResult<Self> {
        let mut last_err = None;
        let mut stream = None;
        for sa in addr.to_socket_addrs()? {
            match TcpStream::connect_timeout(&sa, timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = match stream {
            Some(s) => s,
            None => {
                return Err(NetError::Io(last_err.unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "no socket addresses")
                })));
            }
        };
        stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT))?;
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

    /// 内側のストリームを取り出す(別の型のクライアントに包み直す用)。
    pub fn into_stream(self) -> S {
        self.stream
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

    fn write_all_deadline(&mut self, data: &[u8], deadline: Instant) -> std::io::Result<()> {
        let mut sent = 0usize;
        while sent < data.len() {
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "client write deadline exceeded",
                ));
            }
            match self.stream.write(&data[sent..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write frame",
                    ));
                }
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_chunked_deadline(&mut self, len: usize, deadline: Instant) -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(len.min(READ_CHUNK));
        let mut chunk = [0u8; READ_CHUNK];
        while buf.len() < len {
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "client read deadline exceeded",
                ));
            }
            let want = (len - buf.len()).min(READ_CHUNK);
            let n = match self.stream.read(&mut chunk[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed mid-frame",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(buf)
    }

    fn roundtrip(&mut self, req: &Request) -> NetResult<Response> {
        let payload = req.encode()?;
        let frame_len = u32::try_from(payload.len())
            .ok()
            .filter(|&n| n <= MAX_FRAME_LEN)
            .ok_or(NetError::BadResponse)?;
        let deadline = Instant::now() + CLIENT_FRAME_DEADLINE;
        self.write_all_deadline(&frame_len.to_be_bytes(), deadline)?;
        self.write_all_deadline(&payload, deadline)?;
        let len_buf = self.read_chunked_deadline(4, deadline)?;
        let len = u32::from_be_bytes([len_buf[0], len_buf[1], len_buf[2], len_buf[3]]);
        if len > MAX_FRAME_LEN {
            return Err(NetError::BadResponse);
        }
        let buf = self.read_chunked_deadline(len as usize, deadline)?;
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
        let first = self.roundtrip(&Request::Register {
            overwrite_proof: None,
            mailbox_id: mailbox_id.to_vec(),
            read: *read,
            ack: *ack,
            delete: *delete,
            pow: None,
        });
        // ノードが計算証明を求めたら(§23.5)、チャレンジを取って解き、付け直す。
        let bits = match first {
            Ok(Response::Ok) => return Ok(()),
            Ok(_) => return Err(NetError::BadResponse),
            Err(NetError::NodeError(e)) => match parse_pow_required(&e) {
                Some(b) => b,
                None => return Err(NetError::NodeError(e)),
            },
            Err(e) => return Err(e),
        };
        if bits > kamelio_delivery::pow::MAX_CLIENT_POW_BITS {
            return Err(NetError::NodeError(format!("PowRequired({bits})")));
        }
        // 1 回の探索はノードの無通信切断(30 秒)より十分短い時間で打ち切り、見つから
        // なければ新しいチャレンジで探し直す(接続を切られないように)。
        let mut last_err = NetError::NodeError(format!("PowRequired({bits})"));
        for _ in 0..4 {
            let (challenge, expiry) = self.challenge()?;
            let deadline = Instant::now() + POW_ATTEMPT_BUDGET;
            let Some(nonce) =
                kamelio_delivery::pow::solve_until(mailbox_id, &challenge, expiry, bits, deadline)
            else {
                continue;
            };
            match self.roundtrip(&Request::Register {
                overwrite_proof: None,
                mailbox_id: mailbox_id.to_vec(),
                read: *read,
                ack: *ack,
                delete: *delete,
                pow: Some((challenge, expiry, nonce)),
            }) {
                Ok(Response::Ok) => return Ok(()),
                Ok(_) => return Err(NetError::BadResponse),
                Err(NetError::NodeError(e)) if e.contains("ChallengeInvalid") || e.contains("ProofExpired") => {
                    last_err = NetError::NodeError(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }

    /// 既存メールボックスの鍵を上書き登録する。
    ///
    /// ノードは旧 delete ケイパビリティでの証明を要求する。
    /// `old_delete_cap` は登録済みメールボックスの現行 delete 鍵。
    /// 証明はノード発行のチャレンジに束縛され、使い捨てとなる。
    pub fn register_overwrite(
        &mut self,
        mailbox_id: &[u8],
        read: &[u8; 32],
        ack: &[u8; 32],
        delete: &[u8; 32],
        old_delete_cap: &[u8; 32],
    ) -> NetResult<()> {
        let (challenge, expiry) = self.challenge()?;
        // 証明は新しいケイパビリティに束縛する(差し替え・流用による乗っ取り防止)。
        let proof = kamelio_core::mailbox::prove(
            old_delete_cap,
            mailbox_id,
            &kamelio_core::mailbox::ProofRequest::RegisterOverwrite { read, ack, delete },
            &challenge,
            expiry,
        );
        match self.roundtrip(&Request::Register {
            overwrite_proof: Some((challenge, expiry, proof)),
            mailbox_id: mailbox_id.to_vec(),
            read: *read,
            ack: *ack,
            delete: *delete,
            pow: None,
        })? {
            Response::Ok => Ok(()),
            _ => Err(NetError::BadResponse),
        }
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
        self.list_objects_from(kind, prefix, None)
    }

    /// `start` 以上のキーから列挙する。古いノードは `start` を無視して先頭から
    /// 返すので、呼び出し側は `start` 未満のキーを捨てること。
    pub fn list_objects_from(
        &mut self,
        kind: u64,
        prefix: &[u8],
        start: Option<&[u8]>,
    ) -> NetResult<Vec<(Vec<u8>, u64)>> {
        match self.roundtrip(&crate::protocol::Request::ListObjects {
            kind,
            prefix: prefix.to_vec(),
            start: start.map(|s| s.to_vec()),
        })? {
            Response::Keys { keys } => Ok(keys),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 「みんなの投稿」の 1 ページ((キー, 投稿時刻)、新しい順)。対応していない
    /// 古いノードは `NodeError` を返す。
    pub fn list_recent(&mut self, before: Option<(u64, Vec<u8>)>) -> NetResult<Vec<(Vec<u8>, u64)>> {
        match self.roundtrip(&crate::protocol::Request::ListRecent { before })? {
            Response::Keys { keys } => Ok(keys),
            Response::Error(e) => Err(NetError::NodeError(e)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 「みんなの投稿」の検索(本文に `query` を含むもの。形は `list_recent` と同じ)。
    pub fn search_recent(&mut self, query: &str, before: Option<(u64, Vec<u8>)>) -> NetResult<Vec<(Vec<u8>, u64)>> {
        match self.roundtrip(&crate::protocol::Request::SearchRecent {
            query: query.to_string(),
            before,
        })? {
            Response::Keys { keys } => Ok(keys),
            Response::Error(e) => Err(NetError::NodeError(e)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 投稿への反応の数((キー, 詰めた数))。対応していない古いノードは `NodeError`。
    pub fn reaction_counts(&mut self, keys: &[Vec<u8>]) -> NetResult<Vec<(Vec<u8>, u64)>> {
        match self.roundtrip(&crate::protocol::Request::ReactionCounts { keys: keys.to_vec() })? {
            Response::Keys { keys } => Ok(keys),
            Response::Error(e) => Err(NetError::NodeError(e)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 公開オブジェクトの一括取得((キー, 版, 本文)。在ったものだけ、要求の順)。
    /// 対応していない古いノードは `NodeError` — 呼び出し側は 1 件ずつの取得に落とす。
    /// ノードの応答バジェットで省略された分は返らない(無いのと同じ扱いで取り直す)。
    pub fn get_objects(&mut self, kind: u64, keys: &[Vec<u8>]) -> NetResult<Vec<BatchObject>> {
        match self.roundtrip(&crate::protocol::Request::GetObjects {
            kind,
            keys: keys.to_vec(),
        })? {
            Response::Objects { items } => Ok(items),
            Response::Error(e) => Err(NetError::NodeError(e)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// キーのプレフィックス列挙の一括版(要求と同じ順の配列の配列)。
    /// 対応していない古いノードは `NodeError`。プレフィックスごとの返りは
    /// `MAX_MULTI_PER_PREFIX` 件まで — ちょうどその件数なら続きがあるかもしれない。
    pub fn list_objects_multi(
        &mut self,
        kind: u64,
        items: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> NetResult<Vec<Vec<KeyVersion>>> {
        match self.roundtrip(&crate::protocol::Request::ListObjectsMulti {
            kind,
            items: items.to_vec(),
        })? {
            Response::MultiKeys { results } => Ok(results),
            Response::Error(e) => Err(NetError::NodeError(e)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// 既知のノードアドレスを告知する(ピア交換)。
    pub fn announce_nodes(&mut self, addrs: &[String]) -> NetResult<()> {
        match self.roundtrip(&crate::protocol::Request::AnnounceNodes {
            addrs: addrs.to_vec(),
        })? {
            Response::Ok => Ok(()),
            Response::Error(e) => Err(NetError::NodeError(e)),
            _ => Err(NetError::BadResponse),
        }
    }

    /// ノードが知っているピアアドレスの一覧を取得する。
    pub fn list_nodes(&mut self) -> NetResult<Vec<String>> {
        match self.roundtrip(&crate::protocol::Request::ListNodes)? {
            Response::Nodes { addrs } => Ok(addrs),
            _ => Err(NetError::BadResponse),
        }
    }
}

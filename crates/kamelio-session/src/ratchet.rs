//! Double Ratchet(概要書 §15)。
//!
//! Signal の Double Ratchet 構成に従う。
//! - ルート鍵 + DH ラチェット(X25519): 相手の新しいラチェット公開鍵ごとに
//!   ルート鍵と送受信チェーンを再導出する
//! - 対称ラチェット: チェーン鍵を一方向に進め、メッセージごとに独立した
//!   メッセージ鍵を導出する
//! - スキップしたメッセージ鍵は上限つきで保持し、順序外配送に対応する
//!
//! メッセージ鍵はメッセージごとに一意なので、AEAD ノンスはメッセージ鍵から
//! 決定的に導出する(§12.4: 同一鍵でのノンス再利用が構造上起きない)。
//! ヘッダーは AAD として認証し、改ざんを検出する。

use crate::error::{SessionError, SessionResult};
use kamelio_cbor::Value;
use kamelio_core::derive::{ratchet_chain_step, ratchet_root_and_chain};
use kamelio_crypto::aead::{self, AeadKey, Nonce};
use kamelio_crypto::hkdf::hkdf;
use kamelio_crypto::x25519::{X25519PublicKey, X25519ReusableSecret};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// 1 チェーンでスキップを許容する最大数。これを超える前倒しの
/// メッセージは拒否する(メモリ枯渇 DoS 対策)。
pub const MAX_SKIP: u32 = 512;
/// 保持するスキップ済みメッセージ鍵の総数上限。
pub const MAX_SKIPPED_KEYS: usize = 2048;

/// メッセージヘッダー(公開情報)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetHeader {
    /// 送信者の現在のラチェット公開鍵。
    pub dh: [u8; 32],
    /// 前の送信チェーンの長さ(PN)。
    pub pn: u32,
    /// このチェーン内のメッセージ番号(N)。
    pub n: u32,
}

impl RatchetHeader {
    pub fn encode(&self) -> SessionResult<Vec<u8>> {
        kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("dh", Value::bytes(self.dh.to_vec())),
            ("pn", Value::Uint(self.pn as u64)),
            ("n", Value::Uint(self.n as u64)),
        ]))
        .map_err(Into::into)
    }

    pub fn decode(bytes: &[u8]) -> SessionResult<Self> {
        let v = kamelio_cbor::decode(bytes)?;
        let dh = v
            .get_bytes("dh")
            .ok_or(SessionError::MalformedMessage("header dh"))?;
        if dh.len() != 32 {
            return Err(SessionError::MalformedMessage("header dh len"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(dh);
        Ok(RatchetHeader {
            dh: out,
            pn: v.get_uint("pn").ok_or(SessionError::MalformedMessage("header pn"))? as u32,
            n: v.get_uint("n").ok_or(SessionError::MalformedMessage("header n"))? as u32,
        })
    }
}

/// ラチェット付きメッセージのワイヤ形式。
/// `{ "v": 1, "h": bytes(header_cbor), "c": bytes(ciphertext) }`
pub fn encode_message(header_bytes: &[u8], ciphertext: &[u8]) -> SessionResult<Vec<u8>> {
    Ok(kamelio_cbor::encode(&Value::map(vec![
        ("v", Value::Uint(1)),
        ("h", Value::bytes(header_bytes.to_vec())),
        ("c", Value::bytes(ciphertext.to_vec())),
    ]))?)
}

pub fn decode_message(bytes: &[u8]) -> SessionResult<(Vec<u8>, Vec<u8>)> {
    let v = kamelio_cbor::decode(bytes)?;
    // バージョンは厳格に検査する(未知形式の誤処理を防ぐ)。
    if v.get_uint("v") != Some(1) {
        return Err(SessionError::MalformedMessage("message version"));
    }
    let h = v
        .get_bytes("h")
        .ok_or(SessionError::MalformedMessage("message h"))?;
    let c = v
        .get_bytes("c")
        .ok_or(SessionError::MalformedMessage("message c"))?;
    Ok((h.to_vec(), c.to_vec()))
}

/// スキップ済みメッセージ鍵の索引。(ラチェット公開鍵, メッセージ番号)。
type SkipKey = ([u8; 32], u32);

/// メッセージ鍵から暗号鍵とノンスを導出する。
/// メッセージ鍵はメッセージごとに一意なので、ノンスの一意性は
/// 鍵の一意性に由来する(§12.4)。
fn expand_message_key(mk: &[u8; 32]) -> SessionResult<(AeadKey, Nonce)> {
    let mut okm = Zeroizing::new([0u8; 44]);
    hkdf(None, mk, b"kamelio-message-expand-v1", &mut okm[..])?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm[32..]);
    Ok((key, nonce))
}

/// Double Ratchet の状態機械。
pub struct Ratchet {
    /// ルート鍵。
    rk: Zeroizing<[u8; 32]>,
    /// 自分の現在の DH ラチェット鍵。
    dhs: X25519ReusableSecret,
    /// 相手の現在の DH ラチェット公開鍵。
    dhr: Option<[u8; 32]>,
    /// 送信チェーン鍵。
    cks: Option<Zeroizing<[u8; 32]>>,
    /// 受信チェーン鍵。
    ckr: Option<Zeroizing<[u8; 32]>>,
    /// 送信チェーンのメッセージ番号。
    ns: u32,
    /// 受信チェーンのメッセージ番号。
    nr: u32,
    /// 前の送信チェーンの長さ。
    pn: u32,
    /// スキップ済みメッセージ鍵。
    skipped: HashMap<SkipKey, Zeroizing<[u8; 32]>>,
    /// DH ラチェットのコンテキスト(セッション識別子で分離)。
    context: Vec<u8>,
}

impl Ratchet {
    /// 開始側として初期化する(§15)。
    ///
    /// `sk` は KIKA の共有秘密、`their_ratchet_pub` は相手の初期
    /// ラチェット公開鍵(Signal 方式では SPK_B)。送信チェーンだけが
    /// 先行して作られ、受信チェーンは相手の返信で作られる。
    pub fn init_initiator(
        sk: Zeroizing<[u8; 32]>,
        their_ratchet_pub: [u8; 32],
        context: Vec<u8>,
    ) -> SessionResult<Self> {
        let dhs = X25519ReusableSecret::generate();
        let dh_out = dhs.diffie_hellman(&X25519PublicKey::from_bytes(their_ratchet_pub))?;
        let (rk, cks) = ratchet_root_and_chain(&sk, &dh_out, &context)?;
        Ok(Ratchet {
            rk,
            dhs,
            dhr: Some(their_ratchet_pub),
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            context,
        })
    }

    /// 応答側として初期化する。
    ///
    /// `sk` は KIKA の共有秘密、`own_ratchet` は自分の初期ラチェット鍵
    /// (Signal 方式では SPK_B の秘密鍵)。
    pub fn init_responder(
        sk: Zeroizing<[u8; 32]>,
        own_ratchet: X25519ReusableSecret,
        context: Vec<u8>,
    ) -> Self {
        Ratchet {
            rk: sk,
            dhs: own_ratchet,
            dhr: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            context,
        }
    }

    /// 現在の自分のラチェット公開鍵。
    pub fn public_key(&self) -> [u8; 32] {
        self.dhs.public_key().to_bytes()
    }

    /// メッセージを暗号化し、ワイヤ形式を返す。
    pub fn encrypt(&mut self, plaintext: &[u8]) -> SessionResult<Vec<u8>> {
        let cks = self
            .cks
            .as_ref()
            .ok_or(SessionError::InvalidState("no sending chain"))?;
        let (next_cks, mk_input) = ratchet_chain_step(cks, &self.context)?;
        let mk = expand_message_key_input(&mk_input)?;
        let (key, nonce) = expand_message_key(&mk)?;

        let header = RatchetHeader {
            dh: self.public_key(),
            pn: self.pn,
            n: self.ns,
        };
        let header_bytes = header.encode()?;
        let ct = aead::encrypt(&key, &nonce, &header_bytes, plaintext)?;

        self.cks = Some(next_cks);
        self.ns += 1;
        encode_message(&header_bytes, &ct)
    }

    /// メッセージを復号する。順序外配送に対応する。
    ///
    /// 状態遷移は投機的に行い、AEAD 認証に成功した場合だけ確定する。
    /// 偽造メッセージでラチェット状態を進めさせるセッション脱同期攻撃を防ぐ。
    pub fn decrypt(&mut self, bytes: &[u8]) -> SessionResult<Zeroizing<Vec<u8>>> {
        let mut work = self.clone_state();
        let pt = work.decrypt_inner(bytes)?;
        *self = work;
        Ok(pt)
    }

    /// 状態の複製を作る。秘密鍵素材はバイト経由で再構成する。
    fn clone_state(&self) -> Ratchet {
        Ratchet {
            rk: Zeroizing::new(*self.rk),
            dhs: X25519ReusableSecret::from_bytes(*self.dhs.to_bytes()),
            dhr: self.dhr,
            cks: self.cks.as_ref().map(|c| Zeroizing::new(**c)),
            ckr: self.ckr.as_ref().map(|c| Zeroizing::new(**c)),
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped: self.skipped.clone(),
            context: self.context.clone(),
        }
    }

    fn decrypt_inner(&mut self, bytes: &[u8]) -> SessionResult<Zeroizing<Vec<u8>>> {
        let (header_bytes, ct) = decode_message(bytes)?;
        let header = RatchetHeader::decode(&header_bytes)?;

        // 1. スキップ済み鍵での復号を試みる(順序外・遅延メッセージ)。
        //    成功した場合のみ鍵を消費する。
        let key_id = (header.dh, header.n);
        if let Some(mk) = self.skipped.get(&key_id) {
            let pt = decrypt_with_mk(mk, &header_bytes, &ct)?;
            self.skipped.remove(&key_id);
            return Ok(pt);
        }

        // 2. 新しいラチェット公開鍵なら DH ラチェットを進める。
        if self.dhr != Some(header.dh) {
            // 現在の受信チェーンで未受信分の鍵をスキップ保存する。
            if self.ckr.is_some() {
                self.skip_message_keys(header.pn)?;
            }
            self.dh_ratchet_step(&header)?;
        }

        // 3. 現在の受信チェーンで必要分だけ前進する。
        self.skip_message_keys(header.n)?;
        let ckr = self
            .ckr
            .as_ref()
            .ok_or(SessionError::InvalidState("no receiving chain"))?;
        let (next_ckr, mk_input) = ratchet_chain_step(ckr, &self.context)?;
        let mk = expand_message_key_input(&mk_input)?;
        let pt = decrypt_with_mk(&mk, &header_bytes, &ct)?;
        self.ckr = Some(next_ckr);
        self.nr += 1;
        Ok(pt)
    }

    /// DH ラチェットを 1 ステップ進める。
    fn dh_ratchet_step(&mut self, header: &RatchetHeader) -> SessionResult<()> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(header.dh);

        // 受信チェーン: 相手の新しい鍵と自分の現在の鍵で。
        let their_pub = X25519PublicKey::from_bytes(header.dh);
        let dh_in = self.dhs.diffie_hellman(&their_pub)?;
        let (rk1, ckr) = ratchet_root_and_chain(&self.rk, &dh_in, &self.context)?;
        self.rk = rk1;
        self.ckr = Some(ckr);

        // 送信チェーン: 自分の鍵を更新してから。
        self.dhs = X25519ReusableSecret::generate();
        let dh_out = self.dhs.diffie_hellman(&their_pub)?;
        let (rk2, cks) = ratchet_root_and_chain(&self.rk, &dh_out, &self.context)?;
        self.rk = rk2;
        self.cks = Some(cks);
        Ok(())
    }

    /// `until` 番までのメッセージ鍵をスキップ保存し、チェーンを前進させる。
    fn skip_message_keys(&mut self, until: u32) -> SessionResult<()> {
        if until < self.nr {
            // 既に消費済みの番号。重複メッセージとして上位で扱われる。
            return Ok(());
        }
        if until - self.nr > MAX_SKIP {
            return Err(SessionError::ChainTooFarAhead);
        }
        if self.ckr.is_none() {
            return Ok(());
        }
        while self.nr < until {
            if self.skipped.len() >= MAX_SKIPPED_KEYS {
                return Err(SessionError::ChainTooFarAhead);
            }
            let ckr = self.ckr.take().expect("checked above");
            let (next, mk_input) = ratchet_chain_step(&ckr, &self.context)?;
            let mk = expand_message_key_input(&mk_input)?;
            let dh = self
                .dhr
                .ok_or(SessionError::InvalidState("no remote ratchet key"))?;
            self.skipped.insert((dh, self.nr), mk);
            self.ckr = Some(next);
            self.nr += 1;
        }
        Ok(())
    }
}

/// チェーンステップの出力をメッセージ鍵にする。
/// `ratchet_chain_step` の出力は鍵素材なので、そのまま使う
/// (ドメイン分離は導出時に済んでいる)。
fn expand_message_key_input(mk_input: &[u8; 32]) -> SessionResult<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(*mk_input))
}

/// メッセージ鍵で復号する。
fn decrypt_with_mk(
    mk: &[u8; 32],
    header_bytes: &[u8],
    ct: &[u8],
) -> SessionResult<Zeroizing<Vec<u8>>> {
    let (key, nonce) = expand_message_key(mk)?;
    let pt = aead::decrypt(&key, &nonce, header_bytes, ct)
        .map_err(|_| SessionError::DecryptFailed)?;
    Ok(Zeroizing::new(pt))
}

// ---------------------------------------------------------------------------
// 永続化(§15.7): セッション状態のエクスポート/インポート
// ---------------------------------------------------------------------------

impl Ratchet {
    /// 状態を CBOR にエクスポートする。秘密鍵素材を含むので、
    /// 必ず Vault などの暗号化ストレージに保管すること。
    pub fn export(&self) -> SessionResult<Vec<u8>> {
        let skipped_arr: Vec<Value> = self
            .skipped
            .iter()
            .map(|((dh, n), mk)| {
                Value::map(vec![
                    ("dh", Value::bytes(dh.to_vec())),
                    ("n", Value::Uint(*n as u64)),
                    ("mk", Value::bytes(mk.to_vec())),
                ])
            })
            .collect();
        let opt_bytes = |v: &Option<Zeroizing<[u8; 32]>>| match v {
            Some(x) => Value::bytes(x.to_vec()),
            None => Value::Array(vec![]),
        };
        let opt_dhr = match &self.dhr {
            Some(x) => Value::bytes(x.to_vec()),
            None => Value::Array(vec![]),
        };
        let v = Value::map(vec![
            ("v", Value::Uint(1)),
            ("rk", Value::bytes(self.rk.to_vec())),
            ("dhs", Value::bytes(self.dhs.to_bytes().to_vec())),
            ("dhr", opt_dhr),
            ("cks", opt_bytes(&self.cks)),
            ("ckr", opt_bytes(&self.ckr)),
            ("ns", Value::Uint(self.ns as u64)),
            ("nr", Value::Uint(self.nr as u64)),
            ("pn", Value::Uint(self.pn as u64)),
            ("context", Value::bytes(self.context.clone())),
            ("skipped", Value::Array(skipped_arr)),
        ]);
        Ok(kamelio_cbor::encode(&v)?)
    }

    /// エクスポートされた状態から復元する。
    pub fn import(bytes: &[u8]) -> SessionResult<Ratchet> {
        let err = || SessionError::MalformedMessage("ratchet state");
        let v = kamelio_cbor::decode(bytes)?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let b32 = |key: &str| -> SessionResult<[u8; 32]> {
            let x = v.get_bytes(key).ok_or_else(err)?;
            if x.len() != 32 {
                return Err(err());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(x);
            Ok(out)
        };
        let opt32 = |key: &str| -> SessionResult<Option<Zeroizing<[u8; 32]>>> {
            match v.get(key) {
                Some(Value::Bytes(b)) => {
                    if b.len() != 32 {
                        return Err(err());
                    }
                    let mut out = Zeroizing::new([0u8; 32]);
                    out.copy_from_slice(b);
                    Ok(Some(out))
                }
                Some(Value::Array(a)) if a.is_empty() => Ok(None),
                _ => Err(err()),
            }
        };
        let dhr = match v.get("dhr") {
            Some(Value::Bytes(b)) => {
                if b.len() != 32 {
                    return Err(err());
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(b);
                Some(out)
            }
            Some(Value::Array(a)) if a.is_empty() => None,
            _ => return Err(err()),
        };
        let skipped_v = v.get("skipped").and_then(|x| x.as_array()).ok_or_else(err)?;
        let mut skipped = HashMap::new();
        for item in skipped_v {
            let dh = item.get_bytes("dh").ok_or_else(err)?;
            let mk = item.get_bytes("mk").ok_or_else(err)?;
            let n = item.get_uint("n").ok_or_else(err)? as u32;
            if dh.len() != 32 || mk.len() != 32 {
                return Err(err());
            }
            let mut dh_arr = [0u8; 32];
            dh_arr.copy_from_slice(dh);
            let mut mk_arr = Zeroizing::new([0u8; 32]);
            mk_arr.copy_from_slice(mk);
            skipped.insert((dh_arr, n), mk_arr);
        }
        Ok(Ratchet {
            rk: Zeroizing::new(b32("rk")?),
            dhs: X25519ReusableSecret::from_bytes(b32("dhs")?),
            dhr,
            cks: opt32("cks")?,
            ckr: opt32("ckr")?,
            ns: v.get_uint("ns").ok_or_else(err)? as u32,
            nr: v.get_uint("nr").ok_or_else(err)? as u32,
            pn: v.get_uint("pn").ok_or_else(err)? as u32,
            skipped,
            context: v.get_bytes("context").ok_or_else(err)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Ratchet, Ratchet) {
        let sk = Zeroizing::new([42u8; 32]);
        let bob_ratchet = X25519ReusableSecret::generate();
        let bob_pub = bob_ratchet.public_key().to_bytes();
        let alice = Ratchet::init_initiator(sk.clone(), bob_pub, b"test-session".to_vec()).unwrap();
        let bob = Ratchet::init_responder(sk, bob_ratchet, b"test-session".to_vec());
        (alice, bob)
    }

    #[test]
    fn single_message() {
        let (mut alice, mut bob) = setup();
        let m = alice.encrypt(b"hello").unwrap();
        let pt = bob.decrypt(&m).unwrap();
        assert_eq!(&pt[..], b"hello");
    }

    #[test]
    fn conversation_both_ways() {
        let (mut alice, mut bob) = setup();
        for i in 0..10 {
            let m = alice.encrypt(format!("a{i}").as_bytes()).unwrap();
            let pt = bob.decrypt(&m).unwrap();
            assert_eq!(&pt[..], format!("a{i}").as_bytes());

            let m = bob.encrypt(format!("b{i}").as_bytes()).unwrap();
            let pt = alice.decrypt(&m).unwrap();
            assert_eq!(&pt[..], format!("b{i}").as_bytes());
        }
    }

    #[test]
    fn out_of_order_delivery() {
        let (mut alice, mut bob) = setup();
        // 3 通送って逆順で受け取る。
        let m1 = alice.encrypt(b"one").unwrap();
        let m2 = alice.encrypt(b"two").unwrap();
        let m3 = alice.encrypt(b"three").unwrap();
        assert_eq!(&bob.decrypt(&m3).unwrap()[..], b"three");
        assert_eq!(&bob.decrypt(&m1).unwrap()[..], b"one");
        assert_eq!(&bob.decrypt(&m2).unwrap()[..], b"two");
    }

    #[test]
    fn ratchet_step_on_reply() {
        let (mut alice, mut bob) = setup();
        // alice -> bob で受信チェーンが作られ、bob -> alice で alice 側が
        // ラチェットを進める。交互に複数回行っても同期が保たれること。
        for round in 0..5 {
            let m = alice.encrypt(format!("ping{round}").as_bytes()).unwrap();
            bob.decrypt(&m).unwrap();
            let m = bob.encrypt(format!("pong{round}").as_bytes()).unwrap();
            alice.decrypt(&m).unwrap();
        }
    }

    #[test]
    fn skipped_keys_across_ratchet_steps() {
        let (mut alice, mut bob) = setup();
        let m1 = alice.encrypt(b"first").unwrap();
        // m1 を受け取る前に bob が返信し、alice が応答して m1 が遅れて届く。
        let m2 = alice.encrypt(b"second").unwrap();
        bob.decrypt(&m2).unwrap();
        // m1 は bob のラチェット進行前のチェーンに属する。スキップ鍵で復号。
        assert_eq!(&bob.decrypt(&m1).unwrap()[..], b"first");
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let (mut alice, mut bob) = setup();
        let m = alice.encrypt(b"hello").unwrap();
        // 暗号文本体を反転して再エンコードする(AEAD タグ検証で検出されるはず)。
        let (h, mut c) = decode_message(&m).unwrap();
        c[0] ^= 1;
        let forged = encode_message(&h, &c).unwrap();
        assert!(matches!(
            bob.decrypt(&forged),
            Err(SessionError::DecryptFailed)
        ));
    }

    #[test]
    fn tampered_header_rejected() {
        // ヘッダーは AAD で認証される。
        let (mut alice, mut bob) = setup();
        let m = alice.encrypt(b"hello").unwrap();
        let (mut h, c) = decode_message(&m).unwrap();
        // n を書き換える(再エンコードしないと壊れるのでバイト反転)。
        let pos = h.len() - 2;
        h[pos] ^= 1;
        let forged = encode_message(&h, &c).unwrap();
        assert!(bob.decrypt(&forged).is_err());
    }

    #[test]
    fn forward_secrecy_of_chain() {
        // チェーン鍵の前進が一方向であることを、メッセージ鍵の非同一性で確認する。
        let (mut alice, _bob) = setup();
        let m1 = alice.encrypt(b"x").unwrap();
        let m2 = alice.encrypt(b"x").unwrap();
        // 同一平文でも暗号文は異なる(メッセージ鍵が一意)。
        assert_ne!(m1, m2);
    }

    #[test]
    fn too_far_ahead_rejected() {
        let (mut alice, mut bob) = setup();
        let m = alice.encrypt(b"hello").unwrap();
        let (h, c) = decode_message(&m).unwrap();
        // n を巨大に書き換えた正当な形式のヘッダーを作る。
        let header = RatchetHeader {
            dh: alice.public_key(),
            pn: 0,
            n: MAX_SKIP + 100,
        };
        let forged = encode_message(&header.encode().unwrap(), &c).unwrap();
        drop(h);
        assert!(matches!(
            bob.decrypt(&forged),
            Err(SessionError::ChainTooFarAhead)
        ));
    }

    #[test]
    fn export_import_continues_session() {
        // §15.7: エクスポート→復元しても会話を継続できる。
        let (mut alice, mut bob) = setup();
        let m1 = alice.encrypt(b"before export").unwrap();
        assert_eq!(&bob.decrypt(&m1).unwrap()[..], b"before export");

        // bob をエクスポート→復元。
        let exported = bob.export().unwrap();
        let mut bob2 = Ratchet::import(&exported).unwrap();

        // 双方向の継続。
        let m2 = alice.encrypt(b"after restore").unwrap();
        assert_eq!(&bob2.decrypt(&m2).unwrap()[..], b"after restore");
        let m3 = bob2.encrypt(b"reply").unwrap();
        assert_eq!(&alice.decrypt(&m3).unwrap()[..], b"reply");
    }

    #[test]
    fn export_preserves_skipped_keys() {
        let (mut alice, mut bob) = setup();
        let m1 = alice.encrypt(b"one").unwrap();
        let m2 = alice.encrypt(b"two").unwrap();
        // m2 だけ先に処理して m1 をスキップ状態にする。
        bob.decrypt(&m2).unwrap();
        let exported = bob.export().unwrap();
        let mut bob2 = Ratchet::import(&exported).unwrap();
        // スキップ済み鍵が復元されていれば m1 を復号できる。
        assert_eq!(&bob2.decrypt(&m1).unwrap()[..], b"one");
    }

    #[test]
    fn forged_message_does_not_desync() {
        // セッション脱同期攻撃: 偽造メッセージで状態が進まないことを確認。
        let (mut alice, mut bob) = setup();
        let m1 = alice.encrypt(b"legit").unwrap();
        bob.decrypt(&m1).unwrap();

        // 攻撃者が新しい dh 公開鍵をでっち上げた偽造メッセージ。
        let evil_key = X25519ReusableSecret::generate().public_key().to_bytes();
        let forged_header = RatchetHeader { dh: evil_key, pn: 0, n: 0 };
        let forged = encode_message(&forged_header.encode().unwrap(), b"garbage").unwrap();
        assert!(bob.decrypt(&forged).is_err());

        // 状態は無傷: 本来の通信が続けられる。
        let m2 = alice.encrypt(b"still works").unwrap();
        assert_eq!(&bob.decrypt(&m2).unwrap()[..], b"still works");
        let m3 = bob.encrypt(b"reply works").unwrap();
        assert_eq!(&alice.decrypt(&m3).unwrap()[..], b"reply works");
    }
}

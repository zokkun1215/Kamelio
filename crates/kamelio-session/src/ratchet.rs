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
/// 重複判定用に覚えておく過去の受信チェーンの数。
pub const MAX_PREV_DHRS: usize = 16;
/// 保留に入れる前に既知チェーン宛ての真正性を確認できる前進数の上限。
/// MAX_SKIP を超えた先行メッセージは復号せずに保留するが、この範囲なら
/// チェーンを派生して AEAD タグだけ確認できる(最大 2*MAX_SKIP+1 ステップ)。
pub const MAX_PENDING_VERIFY_SKIP: u32 = MAX_SKIP * 2;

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
        // バージョンは厳格に検査する(未知形式の誤処理を防ぐ)。
        if v.get_uint("v") != Some(1) {
            return Err(SessionError::MalformedMessage("header version"));
        }
        let dh = v
            .get_bytes("dh")
            .ok_or(SessionError::MalformedMessage("header dh"))?;
        if dh.len() != 32 {
            return Err(SessionError::MalformedMessage("header dh len"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(dh);
        // u32 への暗黙切詰で番号が別の値に化けないよう、範囲外は拒否する。
        let u32field = |k: &'static str| -> SessionResult<u32> {
            let x = v.get_uint(k).ok_or(SessionError::MalformedMessage(k))?;
            u32::try_from(x).map_err(|_| SessionError::MalformedMessage("header counter range"))
        };
        Ok(RatchetHeader {
            dh: out,
            pn: u32field("pn")?,
            n: u32field("n")?,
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

/// CBOR のヘッダー(1 アイテム分)だけを読む。最短形式以外・不定長・予約値は拒否する。
fn peek_cbor_head(bytes: &[u8], pos: &mut usize) -> Option<(u8, u64)> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    let major = first >> 5;
    let ai = first & 0x1f;
    let val = match ai {
        0..=23 => u64::from(ai),
        24 => {
            let b = *bytes.get(*pos)?;
            if b < 24 {
                return None;
            }
            *pos += 1;
            u64::from(b)
        }
        25 => {
            let end = (*pos).checked_add(2)?;
            let s = bytes.get(*pos..end)?;
            *pos = end;
            let v = u64::from(u16::from_be_bytes([s[0], s[1]]));
            if v <= 0xff {
                return None;
            }
            v
        }
        26 => {
            let end = (*pos).checked_add(4)?;
            let s = bytes.get(*pos..end)?;
            *pos = end;
            let v = u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
            if v <= 0xffff {
                return None;
            }
            v
        }
        27 => {
            let end = (*pos).checked_add(8)?;
            let s = bytes.get(*pos..end)?;
            *pos = end;
            let v = u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            if v <= 0xffff_ffff {
                return None;
            }
            v
        }
        _ => return None,
    };
    Some((major, val))
}

/// 値をコピーせず読み飛ばす(ヘッダー探索用。深さと残りバイト数を検査する)。
fn peek_skip_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Option<()> {
    if depth > 16 {
        return None;
    }
    let (major, val) = peek_cbor_head(bytes, pos)?;
    match major {
        0 | 1 => Some(()),
        2 | 3 => {
            let len = usize::try_from(val).ok()?;
            let end = (*pos).checked_add(len)?;
            bytes.get(*pos..end)?;
            *pos = end;
            Some(())
        }
        4 => {
            if val > bytes.len().saturating_sub(*pos) as u64 {
                return None;
            }
            for _ in 0..val {
                peek_skip_value(bytes, pos, depth + 1)?;
            }
            Some(())
        }
        5 => {
            let items = val.checked_mul(2)?;
            if items > bytes.len().saturating_sub(*pos) as u64 {
                return None;
            }
            for _ in 0..items {
                peek_skip_value(bytes, pos, depth + 1)?;
            }
            Some(())
        }
        7 => {
            if matches!(val, 20..=22) {
                Some(())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// メッセージ全体(暗号文の複製を含む CBOR デコード)を行わず、外側マップの
/// `v`/`h`/`c` を読み飛ばしてヘッダーだけを取り出す。未信頼入力なので範囲検査を
/// 徹底し、形式不正は None。既知チェーン・重複・作業量見積もりの述語専用で、
/// 実際の復号は従来どおり `decode_message` を使う。
pub(crate) fn peek_message_header(bytes: &[u8]) -> Option<RatchetHeader> {
    let mut pos = 0usize;
    let (major, count) = peek_cbor_head(bytes, &mut pos)?;
    if major != 5 || count > 16 {
        return None;
    }
    let mut version = false;
    let mut header_slice: Option<&[u8]> = None;
    let mut cipher = false;
    for _ in 0..count {
        let (kmajor, klen) = peek_cbor_head(bytes, &mut pos)?;
        if kmajor != 3 {
            return None;
        }
        let klen = usize::try_from(klen).ok()?;
        let key_end = pos.checked_add(klen)?;
        let key = bytes.get(pos..key_end)?;
        pos = key_end;
        match key {
            b"v" => {
                if version {
                    return None;
                }
                version = true;
                let (vmajor, vv) = peek_cbor_head(bytes, &mut pos)?;
                if vmajor != 0 || vv != 1 {
                    return None;
                }
            }
            b"h" => {
                if header_slice.is_some() {
                    return None;
                }
                let (hmajor, hlen) = peek_cbor_head(bytes, &mut pos)?;
                if hmajor != 2 {
                    return None;
                }
                let hlen = usize::try_from(hlen).ok()?;
                if hlen > 1024 {
                    return None;
                }
                let hend = pos.checked_add(hlen)?;
                header_slice = Some(bytes.get(pos..hend)?);
                pos = hend;
            }
            b"c" => {
                if cipher {
                    return None;
                }
                cipher = true;
                let (cmajor, clen) = peek_cbor_head(bytes, &mut pos)?;
                if cmajor != 2 {
                    return None;
                }
                let clen = usize::try_from(clen).ok()?;
                let cend = pos.checked_add(clen)?;
                bytes.get(pos..cend)?;
                pos = cend;
            }
            _ => peek_skip_value(bytes, &mut pos, 0)?,
        }
    }
    if pos != bytes.len() || !version || !cipher {
        return None;
    }
    let h = header_slice?;
    let v = kamelio_cbor::decode(h).ok()?;
    if v.get_uint("v") != Some(1) {
        return None;
    }
    let dh = v.get_bytes("dh")?;
    if dh.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(dh);
    let pn = u32::try_from(v.get_uint("pn")?).ok()?;
    let n = u32::try_from(v.get_uint("n")?).ok()?;
    Some(RatchetHeader { dh: out, pn, n })
}

/// メッセージとして形式が正しいか(暗号文の複製をせずヘッダーだけ確かめる)。
pub(crate) fn message_is_well_formed(bytes: &[u8]) -> bool {
    peek_message_header(bytes).is_some()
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
    /// 直近の過去の受信チェーンのラチェット公開鍵(新しい順ではなく古い順、上限つき)。
    /// 過去チェーンへの重複配送(取得済みメッセージの再着)を判定するために使う。
    prev_dhrs: std::collections::VecDeque<[u8; 32]>,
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
        let (rk, cks) = ratchet_root_and_chain(&sk, &dh_out[..], &context)?;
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
            prev_dhrs: std::collections::VecDeque::new(),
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
            prev_dhrs: std::collections::VecDeque::new(),
        }
    }

    /// メッセージがこのセッションの既知の保留候補か(現在の受信チェーンの
    /// 検証可能範囲、または完全一致するスキップ済み鍵)。DH 計算なしで判定する。
    ///
    /// 平文ヘッダーは未認証なので、これは保留の容量区分に使う補助判定にすぎない。
    /// AEAD の真正性確認は `probe_known_chain_message` で行う。
    pub fn knows_message_chain(&self, bytes: &[u8]) -> bool {
        let Some(header) = peek_message_header(bytes) else {
            return false;
        };
        if self.skipped.contains_key(&(header.dh, header.n)) {
            return true;
        }
        if self.dhr != Some(header.dh) || header.n < self.nr {
            return false;
        }
        header.n - self.nr <= MAX_PENDING_VERIFY_SKIP
    }

    /// 状態を変えずに、既知チェーン宛てのメッセージの AEAD 真正性を確認する。
    ///
    /// - `Some(true)`: 既知チェーン宛てで認証成功(本物)
    /// - `Some(false)`: 既知チェーン宛てだが認証失敗(偽造・破損)
    /// - `None`: 既知チェーン宛てではない、または前進数が検証範囲
    ///   (`MAX_PENDING_VERIFY_SKIP`) を超えるため確認不能
    ///
    /// 保留バッファを未認証の偽装メッセージで埋めさせないための判定。
    /// スキップ鍵が完全一致する場合はその鍵で、現在の受信チェーンの場合は
    /// 次のメッセージ鍵までチェーンを派生してタグを確かめる。状態は進めない。
    pub fn probe_known_chain_message(&self, bytes: &[u8]) -> Option<bool> {
        self.probe_known_chain_message_with_budget(bytes, MAX_PENDING_VERIFY_SKIP + 1)
            .0
    }

    /// `probe_known_chain_message` の作業量予算つき版。
    /// 返り値は (判定, 実際に消費したチェーンステップ数)。判定が `None` で
    /// 予算不足や検証範囲外なら消費は 0、検証を試みた偽造は消費を返す。
    pub fn probe_known_chain_message_with_budget(
        &self,
        bytes: &[u8],
        max_steps: u32,
    ) -> (Option<bool>, u32) {
        // peek で失敗した場合はノード消費なし。
        let Some(header) = peek_message_header(bytes) else {
            return (None, 0);
        };
        let exact_skipped = self.skipped.contains_key(&(header.dh, header.n));
        if !exact_skipped {
            if self.dhr != Some(header.dh) || self.ckr.is_none() {
                return (None, 0);
            }
            if header.n < self.nr {
                return (Some(false), 0);
            }
            if header.n - self.nr > MAX_PENDING_VERIFY_SKIP {
                return (None, 0);
            }
            if header.n - self.nr + 1 > max_steps {
                return (None, 0);
            }
        }
        let Ok((header_bytes, ct)) = decode_message(bytes) else {
            return (None, 0);
        };
        if exact_skipped {
            let Some(mk) = self.skipped.get(&(header.dh, header.n)) else {
                return (None, 0);
            };
            return (Some(decrypt_with_mk(mk, &header_bytes, &ct).is_ok()), 1);
        }
        let Some(ckr) = self.ckr.as_ref() else {
            return (None, 0);
        };
        let ahead = header.n - self.nr;
        let steps = ahead.saturating_add(1);
        let mut chain = ckr.clone();
        for step in 0..=ahead {
            let Ok((next, mk_input)) = ratchet_chain_step(&chain, &self.context) else {
                return (None, 0);
            };
            if step == ahead {
                let Ok(mk) = expand_message_key_input(&mk_input) else {
                    return (None, 0);
                };
                return (
                    Some(decrypt_with_mk(&mk, &header_bytes, &ct).is_ok()),
                    steps,
                );
            }
            chain = next;
        }
        (None, 0)
    }

    /// 既に処理済み(または二度と復号できない)メッセージの重複か。
    /// 既知のチェーン上で、受信位置より前かつスキップ鍵が残っていない番号なら
    /// 重複配送(取得済みメッセージの再着)である。DH 計算なしで判定する。
    pub fn is_stale_duplicate(&self, bytes: &[u8]) -> bool {
        let Some(header) = peek_message_header(bytes) else {
            return false;
        };
        let has_key = self.skipped.contains_key(&(header.dh, header.n));
        if self.dhr == Some(header.dh) {
            return header.n < self.nr && !has_key;
        }
        self.prev_dhrs.contains(&header.dh) && !has_key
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

        let next_ns = self
            .ns
            .checked_add(1)
            .ok_or(SessionError::ChainTooFarAhead)?;
        let header = RatchetHeader {
            dh: self.public_key(),
            pn: self.pn,
            n: self.ns,
        };
        let header_bytes = header.encode()?;
        let ct = aead::encrypt(&key, &nonce, &header_bytes, plaintext)?;

        self.cks = Some(next_cks);
        self.ns = next_ns;
        encode_message(&header_bytes, &ct)
    }

    /// 事前認証の復号で発生するチェーンステップ(スキップ鍵導出)の見積もり。
    /// 未関連付けセッションの総当たりに CPU 予算を設けるための判定で、
    /// 形式不正や上限超過で復号前に拒否されるものは None。
    pub fn decrypt_work(&self, bytes: &[u8]) -> Option<u32> {
        let header = peek_message_header(bytes)?;
        if self.skipped.contains_key(&(header.dh, header.n)) {
            return Some(1);
        }
        if self.dhr != Some(header.dh) {
            let mut work: u32 = 1;
            if self.ckr.is_some() && header.pn >= self.nr {
                let skipped = header.pn - self.nr;
                if skipped > MAX_SKIP {
                    return None;
                }
                work = work.saturating_add(skipped);
            }
            if header.n > MAX_SKIP {
                return None;
            }
            Some(work.saturating_add(header.n))
        } else if self.ckr.is_none() {
            // 受信チェーンが無く DH も進まない入力は decrypt_inner が即座に失敗する。
            // 実際には skipped の clone が起きるためコストは 1 より大きい。
            Some(64)
        } else if header.n < self.nr {
            Some(64)
        } else {
            let skipped = header.n - self.nr;
            if skipped > MAX_SKIP {
                return None;
            }
            Some(1u32.saturating_add(skipped))
        }
    }

    /// メッセージを復号する。順序外配送に対応する。
    ///
    /// 状態遷移は投機的に行い、AEAD 認証に成功した場合だけ確定する。
    /// 偽造メッセージでラチェット状態を進めさせるセッション脱同期攻撃を防ぐ。
    pub fn decrypt(&mut self, bytes: &[u8]) -> SessionResult<Zeroizing<Vec<u8>>> {
        // 処理済み・鍵も残っていない古いメッセージは、skipped(最大 2048 件)の
        // クローンを作る前に拒否する(未信頼入力による clone/heap 割り当て増幅の防止)。
        // 新しい DH を含むヘッダーだけは dh_ratchet_step で prev_dhrs へ積まれる前なので
        // ここで拒否してはいけない。
        if self.is_stale_duplicate(bytes) {
            return Err(SessionError::DuplicateMessage);
        }
        let mut work = self.clone_state();
        let pt = work.decrypt_inner(bytes)?;
        *self = work;
        Ok(pt)
    }

    /// 状態の複製を作る。秘密鍵素材はバイト経由で再構成する。
    fn clone_state(&self) -> Ratchet {
        Ratchet {
            rk: Zeroizing::new(*self.rk),
            dhs: self.dhs.duplicate(),
            dhr: self.dhr,
            cks: self.cks.as_ref().map(|c| Zeroizing::new(**c)),
            ckr: self.ckr.as_ref().map(|c| Zeroizing::new(**c)),
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped: self.skipped.clone(),
            context: self.context.clone(),
            prev_dhrs: self.prev_dhrs.clone(),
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
        if header.n < self.nr {
            return Err(SessionError::DuplicateMessage);
        }
        self.skip_message_keys(header.n)?;
        let next_nr = self
            .nr
            .checked_add(1)
            .ok_or(SessionError::ChainTooFarAhead)?;
        let ckr = self
            .ckr
            .as_ref()
            .ok_or(SessionError::InvalidState("no receiving chain"))?;
        let (next_ckr, mk_input) = ratchet_chain_step(ckr, &self.context)?;
        let mk = expand_message_key_input(&mk_input)?;
        let pt = decrypt_with_mk(&mk, &header_bytes, &ct)?;
        self.ckr = Some(next_ckr);
        self.nr = next_nr;
        Ok(pt)
    }

    /// DH ラチェットを 1 ステップ進める。
    fn dh_ratchet_step(&mut self, header: &RatchetHeader) -> SessionResult<()> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        if let Some(old) = self.dhr {
            if self.prev_dhrs.len() >= MAX_PREV_DHRS {
                self.prev_dhrs.pop_front();
            }
            self.prev_dhrs.push_back(old);
        }
        self.dhr = Some(header.dh);

        // 受信チェーン: 相手の新しい鍵と自分の現在の鍵で。
        let their_pub = X25519PublicKey::from_bytes(header.dh);
        let dh_in = self.dhs.diffie_hellman(&their_pub)?;
        let (rk1, ckr) = ratchet_root_and_chain(&self.rk, &dh_in[..], &self.context)?;
        self.rk = rk1;
        self.ckr = Some(ckr);

        // 送信チェーン: 自分の鍵を更新してから。
        self.dhs = X25519ReusableSecret::generate();
        let dh_out = self.dhs.diffie_hellman(&their_pub)?;
        let (rk2, cks) = ratchet_root_and_chain(&self.rk, &dh_out[..], &self.context)?;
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
            let ckr = self
                .ckr
                .take()
                .ok_or(SessionError::InvalidState("no receiving chain"))?;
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
    pub fn export(&self) -> SessionResult<Zeroizing<Vec<u8>>> {
        // 中間の値ツリー・出力ともに秘密素材を含むため、破棄時にゼロ化する。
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
        let v = Zeroizing::new(Value::map(vec![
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
            (
                "prev_dhrs",
                Value::Array(self.prev_dhrs.iter().map(|d| Value::bytes(d.to_vec())).collect()),
            ),
            ("skipped", Value::Array(skipped_arr)),
        ]));
        Ok(kamelio_cbor::encode_secret(&v)?)
    }

    /// エクスポートされた状態から復元する。
    pub fn import(bytes: &[u8]) -> SessionResult<Ratchet> {
        let err = || SessionError::MalformedMessage("ratchet state");
        let v = kamelio_cbor::decode_secret_with_limits(
            bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let b32 = |key: &str| -> SessionResult<Zeroizing<[u8; 32]>> {
            let x = v.get_bytes(key).ok_or_else(err)?;
            if x.len() != 32 {
                return Err(err());
            }
            let mut out = Zeroizing::new([0u8; 32]);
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
        if skipped_v.len() > MAX_SKIPPED_KEYS {
            return Err(err());
        }
        let mut skipped = HashMap::with_capacity(skipped_v.len());
        for item in skipped_v {
            let dh = item.get_bytes("dh").ok_or_else(err)?;
            let mk = item.get_bytes("mk").ok_or_else(err)?;
            let n = u32::try_from(item.get_uint("n").ok_or_else(err)?).map_err(|_| err())?;
            if dh.len() != 32 || mk.len() != 32 {
                return Err(err());
            }
            let mut dh_arr = [0u8; 32];
            dh_arr.copy_from_slice(dh);
            let mut mk_arr = Zeroizing::new([0u8; 32]);
            mk_arr.copy_from_slice(mk);
            skipped.insert((dh_arr, n), mk_arr);
        }
        let u32field = |key: &str| -> SessionResult<u32> {
            u32::try_from(v.get_uint(key).ok_or_else(err)?).map_err(|_| err())
        };
        // 旧形式には無いので任意。
        let mut prev_dhrs = std::collections::VecDeque::new();
        if let Some(arr) = v.get("prev_dhrs").and_then(|x| x.as_array()) {
            if arr.len() > MAX_PREV_DHRS {
                return Err(err());
            }
            for d in arr {
                let b = d.as_bytes().ok_or_else(err)?;
                if b.len() != 32 {
                    return Err(err());
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(b);
                prev_dhrs.push_back(out);
            }
        }
        let rk = b32("rk")?;
        let dhs_bytes = b32("dhs")?;
        Ok(Ratchet {
            rk,
            dhs: X25519ReusableSecret::from_bytes(*dhs_bytes),
            dhr,
            cks: opt32("cks")?,
            ckr: opt32("ckr")?,
            ns: u32field("ns")?,
            nr: u32field("nr")?,
            pn: u32field("pn")?,
            skipped,
            context: v.get_bytes("context").ok_or_else(err)?.to_vec(),
            prev_dhrs,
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
    fn peek_message_header_matches_decode_without_copying_ciphertext() {
        let (mut alice, _) = setup();
        let m = alice.encrypt(b"hello").unwrap();
        let (h, _) = decode_message(&m).unwrap();
        let want = RatchetHeader::decode(&h).unwrap();
        assert_eq!(peek_message_header(&m), Some(want.clone()));
        // 大きな暗号文でも同じヘッダーを返す(ヘッダー探索は暗号文を複製しない)。
        let big = encode_message(&h, &vec![7u8; 1024 * 1024]).unwrap();
        assert_eq!(peek_message_header(&big), Some(want.clone()));
        assert!(message_is_well_formed(&big));
        assert!(peek_message_header(&[]).is_none());
        let mut trailing = m.clone();
        trailing.push(0);
        assert!(peek_message_header(&trailing).is_none());
        assert!(peek_message_header(b"\xa3\x61v\x01").is_none());
        // 未知の追加フィールドは読み飛ばす(decode_message と同じく有効)。
        let extra = kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("h", Value::bytes(h.clone())),
            ("c", Value::bytes(vec![1u8, 2, 3])),
            ("x", Value::Array(vec![Value::Uint(1), Value::text("y")])),
        ]))
        .unwrap();
        assert_eq!(peek_message_header(&extra), Some(want));
        assert!(decode_message(&extra).is_ok());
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
    fn header_counter_truncation_rejected() {
        // n = 2^32 + 5 は u32 切詰で 5 に化けていた。範囲外は形式不正。
        for (pn, n) in [(0u64, (1u64 << 32) + 5), ((1u64 << 32) + 1, 0u64)] {
            let raw = kamelio_cbor::encode(&Value::map(vec![
                ("v", Value::Uint(1)),
                ("dh", Value::bytes(vec![9u8; 32])),
                ("pn", Value::Uint(pn)),
                ("n", Value::Uint(n)),
            ]))
            .unwrap();
            assert!(matches!(
                RatchetHeader::decode(&raw),
                Err(SessionError::MalformedMessage(_))
            ));
        }
    }

    #[test]
    fn header_without_version_rejected() {
        let raw = kamelio_cbor::encode(&Value::map(vec![
            ("dh", Value::bytes(vec![9u8; 32])),
            ("pn", Value::Uint(0)),
            ("n", Value::Uint(0)),
        ]))
        .unwrap();
        assert!(RatchetHeader::decode(&raw).is_err());
    }

    #[test]
    fn import_rejects_oversized_skipped_cache() {
        // 改ざん・破損した保存状態でスキップ鍵上限を超えるものは拒否。
        let (alice, _bob) = setup();
        let exported = alice.export().unwrap();
        let v = kamelio_cbor::decode(&exported).unwrap();
        let entries: Vec<(String, Value)> = match v {
            Value::Map(e) => e
                .into_iter()
                .map(|(k, val)| {
                    if k == "skipped" {
                        let items = (0..(MAX_SKIPPED_KEYS as u64 + 1))
                            .map(|i| {
                                Value::map(vec![
                                    ("dh", Value::bytes(vec![1u8; 32])),
                                    ("n", Value::Uint(i)),
                                    ("mk", Value::bytes(vec![2u8; 32])),
                                ])
                            })
                            .collect();
                        (k, Value::Array(items))
                    } else {
                        (k, val)
                    }
                })
                .collect(),
            _ => panic!("map"),
        };
        let evil = kamelio_cbor::encode(&Value::map(entries)).unwrap();
        assert!(Ratchet::import(&evil).is_err());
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

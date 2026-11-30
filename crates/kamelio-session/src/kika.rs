//! KIKA v1 — PQXDH 型ハイブリッド初回鍵合意(概要書 §15 / §16)。
//!
//! 開始側(Alice)と応答側(Bob)で同一の共有秘密を導出する。
//! トランスクリプトは Deterministic CBOR で正規化してハッシュし、
//! HKDF の context として使う。これにより、使用したプレキー束の内容への
//! 束縛が効き、中間者によるバンドル差し替えは鍵不一致(復号失敗)になる。

use crate::error::{SessionError, SessionResult};
use kamelio_cbor::Value;
use kamelio_core::labels;
use kamelio_crypto::hash::sha256;
use kamelio_crypto::hkdf::derive_key32;
use kamelio_crypto::mlkem::{MlKemDecapsulationKey, MlKemEncapsulationKey, CT_LEN, EK_LEN};
use kamelio_crypto::x25519::{X25519PublicKey, X25519StaticSecret};
use zeroize::Zeroizing;

/// X3DH に倣ったプレフィックス。X25519 の DH だけで構成された入力と
/// プロトコル外の秘密入力が偶然一致しないようにする。
const FILLER: [u8; 32] = [0xff; 32];

/// KIKA のトランスクリプト入力。公開値のみを集めたもの。
///
/// 開始側・応答側の双方が同一の値を構築できる必要がある。
#[derive(Clone)]
pub struct Transcript {
    /// 開始側の端末 X25519 鍵(公開)。
    pub ik_a: [u8; 32],
    /// 応答側の端末 X25519 鍵(公開)。
    pub ik_b: [u8; 32],
    /// 開始側の ephemeral 公開鍵。
    pub ek_a: [u8; 32],
    pub spk_id: u32,
    pub spk_pub: [u8; 32],
    pub pqspk_id: u32,
    pub pqspk_ek: Vec<u8>,
    /// OPK を使った場合の id と公開鍵。
    pub opk: Option<(u32, [u8; 32])>,
    /// PQOPK を使った場合の id とカプセル化鍵。
    pub pqopk: Option<(u32, Vec<u8>)>,
    /// PQSPK へのカプセル暗号文(§14.2: KEM 暗号文も束縛する)。
    pub pqspk_ct: Vec<u8>,
    /// PQOPK へのカプセル暗号文(使用時のみ)。
    pub pqopk_ct: Option<Vec<u8>>,
}

impl Transcript {
    /// 正規化したハッシュを返す。HKDF context として使う。
    pub fn hash(&self) -> SessionResult<[u8; 32]> {
        let mut opk_arr = Vec::new();
        if let Some((id, pk)) = &self.opk {
            opk_arr.push(Value::map(vec![
                ("id", Value::Uint(*id as u64)),
                ("pk", Value::bytes(pk.to_vec())),
            ]));
        }
        let mut pqopk_arr = Vec::new();
        if let Some((id, ek)) = &self.pqopk {
            pqopk_arr.push(Value::map(vec![
                ("id", Value::Uint(*id as u64)),
                ("ek", Value::bytes(ek.clone())),
            ]));
        }
        let v = Value::map(vec![
            ("ik_a", Value::bytes(self.ik_a.to_vec())),
            ("ik_b", Value::bytes(self.ik_b.to_vec())),
            ("ek_a", Value::bytes(self.ek_a.to_vec())),
            ("spk_id", Value::Uint(self.spk_id as u64)),
            ("spk", Value::bytes(self.spk_pub.to_vec())),
            ("pqspk_id", Value::Uint(self.pqspk_id as u64)),
            ("pqspk", Value::bytes(self.pqspk_ek.clone())),
            ("opk", Value::Array(opk_arr)),
            ("pqopk", Value::Array(pqopk_arr)),
            ("pqspk_ct", Value::bytes(self.pqspk_ct.clone())),
            (
                "pqopk_ct",
                match &self.pqopk_ct {
                    Some(ct) => Value::bytes(ct.clone()),
                    None => Value::Array(vec![]),
                },
            ),
            // スイート ID とプロトコルバージョンでダウングレード耐性を確保する(§14.2)。
            ("suite", Value::Uint(kamelio_core::suite::SUITE_V1_ID as u64)),
            ("kika_version", Value::Uint(1)),
        ]);
        let bytes = kamelio_cbor::encode(&v)?;
        Ok(sha256(&bytes))
    }
}

/// DH 群と KEM 共有秘密から初期共有秘密 SK を導出する。
fn combine(
    transcript: &[u8; 32],
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    dh4: Option<&[u8; 32]>,
    ss1: &[u8; 32],
    ss2: Option<&[u8; 32]>,
) -> SessionResult<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * 8));
    ikm.extend_from_slice(&FILLER);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(d) = dh4 {
        ikm.extend_from_slice(d);
    }
    ikm.extend_from_slice(ss1);
    if let Some(s) = ss2 {
        ikm.extend_from_slice(s);
    }
    // ドメイン分離 + トランスクリプト束縛(§12.3 / §15)。
    Ok(derive_key32(None, &ikm, labels::KDF_KIKA_INIT, transcript)?)
}

/// 開始側の出力。
pub struct KikaInitiatorOutput {
    /// 応答側へ送る初期メッセージ(公開情報のみ)。
    pub message: KikaInitialMessage,
    /// 初期共有秘密。Double Ratchet のルート鍵になる。
    pub shared_secret: Zeroizing<[u8; 32]>,
    /// トランスクリプトハッシュ。セッションのコンテキスト分離に使う。
    pub transcript: [u8; 32],
}

/// 応答側の出力。
pub struct KikaResponderOutput {
    /// 初期共有秘密。Double Ratchet のルート鍵になる。
    pub shared_secret: Zeroizing<[u8; 32]>,
    /// トランスクリプトハッシュ。セッションのコンテキスト分離に使う。
    pub transcript: [u8; 32],
}

/// 初期メッセージ。応答側が同じ共有秘密を再構成するために必要な公開値。
#[derive(Clone)]
pub struct KikaInitialMessage {
    pub ik_a: [u8; 32],
    pub ek_a: [u8; 32],
    pub spk_id: u32,
    pub pqspk_id: u32,
    pub opk_id: Option<u32>,
    pub pqopk_id: Option<u32>,
    /// PQSPK へのカプセル暗号文(1568 バイト)。
    pub pqspk_ct: Vec<u8>,
    /// PQOPK へのカプセル暗号文(使用時のみ)。
    pub pqopk_ct: Option<Vec<u8>>,
    /// 送信端末のハイブリッド検証鍵(エンコード列、§14.3)。
    /// 受信者はこの鍵が端末リストに含まれることを別途検証する。
    pub sender_verify_key: Vec<u8>,
    /// トランスクリプトハッシュへの端末署名(§14.3)。
    /// ik_a を名乗る端末鍵の所持証明になり、なりすましを防ぐ。
    pub sender_signature: Vec<u8>,
}

impl KikaInitialMessage {
    /// CBOR にエンコードする。
    pub fn encode(&self) -> SessionResult<Vec<u8>> {
        let mut entries = vec![
            ("v", Value::Uint(1)),
            ("ik_a", Value::bytes(self.ik_a.to_vec())),
            ("ek_a", Value::bytes(self.ek_a.to_vec())),
            ("spk_id", Value::Uint(self.spk_id as u64)),
            ("pqspk_id", Value::Uint(self.pqspk_id as u64)),
            ("pqspk_ct", Value::bytes(self.pqspk_ct.clone())),
        ];
        if let Some(id) = self.opk_id {
            entries.push(("opk_id", Value::Uint(id as u64)));
        }
        if let (Some(id), Some(ct)) = (self.pqopk_id, &self.pqopk_ct) {
            entries.push(("pqopk_id", Value::Uint(id as u64)));
            entries.push(("pqopk_ct", Value::bytes(ct.clone())));
        }
        entries.push(("sender_vk", Value::bytes(self.sender_verify_key.clone())));
        entries.push(("sender_sig", Value::bytes(self.sender_signature.clone())));
        Ok(kamelio_cbor::encode(&Value::map(entries))?)
    }

    /// CBOR からデコードする。
    pub fn decode(bytes: &[u8]) -> SessionResult<Self> {
        let v = kamelio_cbor::decode(bytes)?;
        let b32 = |k: &str| -> SessionResult<[u8; 32]> {
            let x = v
                .get_bytes(k)
                .ok_or(SessionError::MalformedMessage("kika field"))?;
            if x.len() != 32 {
                return Err(SessionError::MalformedMessage("kika field len"));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(x);
            Ok(out)
        };
        let pqspk_ct = v
            .get_bytes("pqspk_ct")
            .ok_or(SessionError::MalformedMessage("pqspk_ct"))?
            .to_vec();
        if pqspk_ct.len() != CT_LEN {
            return Err(SessionError::MalformedMessage("pqspk_ct len"));
        }
        let pqopk_ct = v.get_bytes("pqopk_ct").map(|b| b.to_vec());
        if let Some(ct) = &pqopk_ct {
            if ct.len() != CT_LEN {
                return Err(SessionError::MalformedMessage("pqopk_ct len"));
            }
        }
        Ok(KikaInitialMessage {
            ik_a: b32("ik_a")?,
            ek_a: b32("ek_a")?,
            spk_id: v
                .get_uint("spk_id")
                .ok_or(SessionError::MalformedMessage("spk_id"))? as u32,
            pqspk_id: v
                .get_uint("pqspk_id")
                .ok_or(SessionError::MalformedMessage("pqspk_id"))? as u32,
            opk_id: v.get_uint("opk_id").map(|x| x as u32),
            pqopk_id: v.get_uint("pqopk_id").map(|x| x as u32),
            pqspk_ct,
            pqopk_ct,
            sender_verify_key: v
                .get_bytes("sender_vk")
                .ok_or(SessionError::MalformedMessage("sender_vk"))?
                .to_vec(),
            sender_signature: v
                .get_bytes("sender_sig")
                .ok_or(SessionError::MalformedMessage("sender_sig"))?
                .to_vec(),
        })
    }
}

/// 開始側:応答側の(検証済み)プレキー情報から鍵合意を行う。
///
/// `bob_pqopk` は (id, カプセル化鍵)。OPK/PQOPK が両方ある場合にのみ
/// ワンタイム性が成立するため、OPK 単独での使用は想定しない。
#[allow(clippy::too_many_arguments)]
pub fn initiate(
    alice_ik: &X25519StaticSecret,
    alice_signing: &kamelio_core::hybrid::HybridSigningKey,
    bob_ik_pub: &X25519PublicKey,
    spk_id: u32,
    spk_pub: &X25519PublicKey,
    pqspk_id: u32,
    pqspk_ek_bytes: &[u8],
    bob_opk: Option<(u32, X25519PublicKey)>,
    bob_pqopk: Option<(u32, Vec<u8>)>,
) -> SessionResult<KikaInitiatorOutput> {
    if pqspk_ek_bytes.len() != EK_LEN {
        return Err(SessionError::MalformedMessage("pqspk ek len"));
    }
    let ek_a = X25519StaticSecret::generate();

    // X25519 DH 群。
    let dh1 = alice_ik.diffie_hellman(spk_pub)?;
    let dh2 = ek_a.diffie_hellman(bob_ik_pub)?;
    let dh3 = ek_a.diffie_hellman(spk_pub)?;
    let dh4 = match &bob_opk {
        Some((_, opk_pub)) => Some(ek_a.diffie_hellman(opk_pub)?),
        None => None,
    };

    // ML-KEM カプセル化。
    let pqspk_ek = MlKemEncapsulationKey::from_bytes(pqspk_ek_bytes)?;
    let (pqspk_ct, ss1) = pqspk_ek.encapsulate();
    let (pqopk_ct, ss2) = match &bob_pqopk {
        Some((_, ek_bytes)) => {
            let ek = MlKemEncapsulationKey::from_bytes(ek_bytes)?;
            let (ct, ss) = ek.encapsulate();
            (Some(ct), Some(ss))
        }
        None => (None, None),
    };

    // id は transcript 構築で所有権が移るので先に控える。
    let opk_id = bob_opk.as_ref().map(|(id, _)| *id);
    let pqopk_id = bob_pqopk.as_ref().map(|(id, _)| *id);

    let transcript_hash = Transcript {
        ik_a: alice_ik.public_key().to_bytes(),
        ik_b: bob_ik_pub.to_bytes(),
        ek_a: ek_a.public_key().to_bytes(),
        spk_id,
        spk_pub: spk_pub.to_bytes(),
        pqspk_id,
        pqspk_ek: pqspk_ek_bytes.to_vec(),
        opk: bob_opk.map(|(id, pk)| (id, pk.to_bytes())),
        pqopk: bob_pqopk.map(|(id, ek)| (id, ek)),
        pqspk_ct: pqspk_ct.clone(),
        pqopk_ct: pqopk_ct.clone(),
    }
    .hash()?;

    let sk = combine(
        &transcript_hash,
        &dh1,
        &dh2,
        &dh3,
        dh4.as_ref(),
        &ss1,
        ss2.as_deref(),
    )?;

    // トランスクリプトに端末鍵で署名し、ik_a の所持証明とする(§14.3)。
    let signature = alice_signing.sign("kamelio-kika-transcript-v1", &transcript_hash)?;
    Ok(KikaInitiatorOutput {
        message: KikaInitialMessage {
            ik_a: alice_ik.public_key().to_bytes(),
            ek_a: ek_a.public_key().to_bytes(),
            spk_id,
            pqspk_id,
            opk_id,
            pqopk_id,
            pqspk_ct,
            pqopk_ct,
            sender_verify_key: alice_signing.verifying_key().to_bytes(),
            sender_signature: signature.to_bytes(),
        },
        shared_secret: sk,
        transcript: transcript_hash,
    })
}

/// 応答側:初期メッセージと自分の秘密鍵群から共有秘密を再構成する。
///
/// `bob_opk` / `bob_pqopk` は初期メッセージの id に対応する秘密鍵
/// (id が指定されたのに秘密鍵が無い場合は UnknownPrekey)。
/// 返り値は `(shared_secret, bob_spk_pub)`。SPK の公開鍵は開始側が
/// 初期ラチェット鍵として使うため、トランスクリプト照合のために返す。
#[allow(clippy::too_many_arguments)]
pub fn respond(
    msg: &KikaInitialMessage,
    bob_ik: &X25519StaticSecret,
    bob_spk: &X25519StaticSecret,
    bob_pqspk: &MlKemDecapsulationKey,
    bob_opk: Option<&X25519StaticSecret>,
    bob_pqopk: Option<&MlKemDecapsulationKey>,
    spk_pub: &X25519PublicKey,
    pqspk_ek_bytes: &[u8],
    opk_pub: Option<[u8; 32]>,
    pqopk_ek_bytes: Option<Vec<u8>>,
) -> SessionResult<KikaResponderOutput> {
    let ik_a_pub = X25519PublicKey::from_bytes(msg.ik_a);
    let ek_a_pub = X25519PublicKey::from_bytes(msg.ek_a);
    // トランスクリプトは後で計算する。署名検証はトランスクリプト確定後に行う。

    // X25519 DH 群(開始側と同じ順序で再構成)。
    let dh1 = bob_spk.diffie_hellman(&ik_a_pub)?;
    let dh2 = bob_ik.diffie_hellman(&ek_a_pub)?;
    let dh3 = bob_spk.diffie_hellman(&ek_a_pub)?;
    let dh4 = match (msg.opk_id, bob_opk) {
        (Some(_), Some(opk)) => Some(opk.diffie_hellman(&ek_a_pub)?),
        (Some(_), None) => return Err(SessionError::UnknownPrekey),
        (None, _) => None,
    };

    // ML-KEM デカプセル化(暗黙拒否: 不正 ct でも失敗しない)。
    let ss1 = bob_pqspk.decapsulate(&msg.pqspk_ct)?;
    let ss2 = match (msg.pqopk_id, &msg.pqopk_ct, bob_pqopk) {
        (Some(_), Some(ct), Some(pqopk)) => Some(pqopk.decapsulate(ct)?),
        (Some(_), _, None) => return Err(SessionError::UnknownPrekey),
        (None, _, _) => None,
        // id があるのに ct が無いのは形式不正。
        (Some(_), None, _) => return Err(SessionError::MalformedMessage("pqopk_ct missing")),
    };

    // OPK/PQOPK の公開値はトランスクリプトに必要。
    // id の有無と公開値の有無は一致していなければならない。
    if msg.opk_id.is_some() != opk_pub.is_some() {
        return Err(SessionError::MalformedMessage("opk presence mismatch"));
    }
    if msg.pqopk_id.is_some() != pqopk_ek_bytes.is_some() {
        return Err(SessionError::MalformedMessage("pqopk presence mismatch"));
    }

    let transcript_hash = Transcript {
        ik_a: msg.ik_a,
        ik_b: bob_ik.public_key().to_bytes(),
        ek_a: msg.ek_a,
        spk_id: msg.spk_id,
        spk_pub: spk_pub.to_bytes(),
        pqspk_id: msg.pqspk_id,
        pqspk_ek: pqspk_ek_bytes.to_vec(),
        opk: match (msg.opk_id, opk_pub) {
            (Some(id), Some(pk)) => Some((id, pk)),
            _ => None,
        },
        pqopk: match (msg.pqopk_id, pqopk_ek_bytes) {
            (Some(id), Some(ek)) => Some((id, ek)),
            _ => None,
        },
        pqspk_ct: msg.pqspk_ct.clone(),
        pqopk_ct: msg.pqopk_ct.clone(),
    }
    .hash()?;

    // 送信端末の署名を検証する(§14.3)。失敗すればなりすましなので拒否。
    let sender_vk = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&msg.sender_verify_key)
        .map_err(|_| SessionError::MalformedMessage("sender_vk encoding"))?;
    let sender_sig = kamelio_core::hybrid::HybridSignature::from_bytes(&msg.sender_signature)
        .map_err(|_| SessionError::MalformedMessage("sender_sig encoding"))?;
    sender_vk
        .verify("kamelio-kika-transcript-v1", &transcript_hash, &sender_sig)
        .map_err(|_| SessionError::DecryptFailed)?;

    let shared_secret = combine(
        &transcript_hash,
        &dh1,
        &dh2,
        &dh3,
        dh4.as_ref(),
        &ss1,
        ss2.as_deref(),
    )?;
    Ok(KikaResponderOutput {
        shared_secret,
        transcript: transcript_hash,
    })
}


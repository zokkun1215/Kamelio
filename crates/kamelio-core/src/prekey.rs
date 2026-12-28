//! プレキー管理(概要書 §13.5 / §16)。
//!
//! 端末ごとに以下を管理する。
//! - SPK: 署名付きプレキー(X25519)
//! - PQSPK: 署名付き耐量子プレキー(ML-KEM)
//! - OPK: ワンタイムプレキー(X25519)
//! - PQOPK: ワンタイム耐量子プレキー(ML-KEM)
//!
//! 各プレキーは端末鍵で署名され(§16.1)、署名のないプレキー束は受け付けない
//! (§16.2)。使用済み OPK の秘密鍵は認証付き復号の成功後に削除する(§16.3)。

use crate::error::{CoreError, CoreResult};
use crate::hybrid::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use crate::keys::DeviceId;
use crate::labels;
use kamelio_crypto::mlkem::{MlKemDecapsulationKey, EK_LEN};
use kamelio_crypto::x25519::{X25519PublicKey, X25519StaticSecret};
use zeroize::Zeroizing;

/// プレキー識別子。端末・エポック内で一意(§13.5)。
pub type PrekeyId = u32;

/// SPK / OPK 用の署名入力を構成する。
/// id を含めて署名し、同一公開鍵の別 id での流用を防ぐ。
fn spk_signing_body(id: PrekeyId, epoch: u64, public: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + 8 + 32);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(public);
    v
}

fn pqspk_signing_body(id: PrekeyId, epoch: u64, ek_bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + 8 + ek_bytes.len());
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(ek_bytes);
    v
}

/// プレキー秘密鍵セット(端末内で保管)。
pub struct PrekeySecrets {
    pub spk: X25519StaticSecret,
    pub pqspk: MlKemDecapsulationKey,
    /// ワンタイムプレキー。id と秘密鍵のペア。
    pub opks: Vec<(PrekeyId, X25519StaticSecret)>,
    pub pqopks: Vec<(PrekeyId, MlKemDecapsulationKey)>,
    /// 次に採番するプレキー ID。
    /// 消費で両方の vec が空になっても採番の連続性を保つため追跡する。
    /// OPK と PQOPK は同一の ID 空間を共有する(generate の採番に由来)。
    next_id: PrekeyId,
}

impl PrekeySecrets {
    /// 新規生成する。OPK は `opk_count` 個、PQOPK は `pqopk_count` 個。
    pub fn generate(opk_count: usize, pqopk_count: usize, first_id: PrekeyId) -> Self {
        let opks = (0..opk_count as u32)
            .map(|i| (first_id.wrapping_add(i), X25519StaticSecret::generate()))
            .collect();
        let pqopks = (0..pqopk_count as u32)
            .map(|i| {
                (
                    first_id.wrapping_add(opk_count as u32).wrapping_add(i),
                    MlKemDecapsulationKey::generate(),
                )
            })
            .collect();
        PrekeySecrets {
            spk: X25519StaticSecret::generate(),
            pqspk: MlKemDecapsulationKey::generate(),
            next_id: first_id
                .wrapping_add(opk_count as u32)
                .wrapping_add(pqopk_count as u32),
            opks,
            pqopks,
        }
    }

    /// プレキーを目標数まで補充する(§16.3 の運用要件)。
    ///
    /// 消費されたワンタイムプレキーは戻らないため、残数が目標を
    /// 下回ったら新しい鍵を連続した ID で追加する。補充後は新しい
    /// バンドルを publish して初めて外界から利用可能になる。
    /// 追加があった場合 true を返す(再 publish の合図)。
    ///
    /// ID 空間(u32)の枯渇は checked_add で検出してエラーにする。
    /// wrapping すると公開済み ID と衝突し、取り違えた鍵での
    /// 復号失敗・セッション混乱につながるため許容しない。
    pub fn replenish(&mut self, opk_target: usize, pqopk_target: usize) -> CoreResult<bool> {
        let mut added = false;
        while self.opks.len() < opk_target {
            let id = self.next_id;
            self.next_id = self
                .next_id
                .checked_add(1)
                .ok_or(CoreError::MalformedObject("prekey id space exhausted"))?;
            self.opks.push((id, X25519StaticSecret::generate()));
            added = true;
        }
        while self.pqopks.len() < pqopk_target {
            let id = self.next_id;
            self.next_id = self
                .next_id
                .checked_add(1)
                .ok_or(CoreError::MalformedObject("prekey id space exhausted"))?;
            self.pqopks.push((id, MlKemDecapsulationKey::generate()));
            added = true;
        }
        Ok(added)
    }

    /// 使用済み OPK を取り出して削除する(§16.3)。
    /// 返した秘密鍵はもうこのセットには残らない。
    pub fn take_opk(&mut self, id: PrekeyId) -> Option<X25519StaticSecret> {
        let pos = self.opks.iter().position(|(i, _)| *i == id)?;
        Some(self.opks.remove(pos).1)
    }

    /// 使用済み PQOPK を取り出して削除する(§16.3)。
    pub fn take_pqopk(&mut self, id: PrekeyId) -> Option<MlKemDecapsulationKey> {
        let pos = self.pqopks.iter().position(|(i, _)| *i == id)?;
        Some(self.pqopks.remove(pos).1)
    }

    /// 残りのワンタイムプレキー数。(opk, pqopk)
    pub fn remaining(&self) -> (usize, usize) {
        (self.opks.len(), self.pqopks.len())
    }

    /// Vault 保存用にシリアライズする(§15.7)。
    pub fn to_secret_cbor(&self) -> CoreResult<Zeroizing<kamelio_cbor::Value>> {
        use kamelio_cbor::Value;
        let pqspk_seed = self
            .pqspk
            .to_seed_bytes()
            .map_err(crate::error::CoreError::Crypto)?;
        let mut opk_arr: Zeroizing<Vec<Value>> = Zeroizing::new(Vec::with_capacity(self.opks.len()));
        for (id, k) in &self.opks {
            opk_arr.push(Value::map(vec![
                ("id", Value::Uint(*id as u64)),
                ("sk", Value::bytes(k.to_bytes().to_vec())),
            ]));
        }
        let mut pqopk_arr: Zeroizing<Vec<Value>> =
            Zeroizing::new(Vec::with_capacity(self.pqopks.len()));
        for (id, k) in &self.pqopks {
            let seed = k
                .to_seed_bytes()
                .map_err(crate::error::CoreError::Crypto)?;
            pqopk_arr.push(Value::map(vec![
                ("id", Value::Uint(*id as u64)),
                ("seed", Value::bytes(seed.to_vec())),
            ]));
        }
        Ok(Zeroizing::new(Value::map(vec![
            ("spk", Value::bytes(self.spk.to_bytes().to_vec())),
            ("pqspk_seed", Value::bytes(pqspk_seed.to_vec())),
            ("next_id", Value::Uint(self.next_id as u64)),
            ("id_scheme", Value::Uint(PREKEY_ID_SCHEME)),
            ("opks", Value::Array(std::mem::take(&mut *opk_arr))),
            ("pqopks", Value::Array(std::mem::take(&mut *pqopk_arr))),
        ])))
    }

    /// シリアライズから復元する。
    ///
    /// next_id を持たない古いスナップショットでは、残っている ID の最大値から
    /// [`LEGACY_NEXT_ID_JUMP`] 先で採番を再開する。
    pub fn from_secret_cbor(v: &kamelio_cbor::Value) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("prekey secrets");
        let b32 = |key: &str| -> CoreResult<Zeroizing<[u8; 32]>> {
            let x = v.get_bytes(key).ok_or_else(err)?;
            if x.len() != 32 {
                return Err(err());
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(x);
            Ok(out)
        };
        let pqspk_seed_bytes = v.get_bytes("pqspk_seed").ok_or_else(err)?;
        if pqspk_seed_bytes.len() != kamelio_crypto::mlkem::DK_SEED_LEN {
            return Err(err());
        }
        let mut pqspk_seed = Zeroizing::new([0u8; kamelio_crypto::mlkem::DK_SEED_LEN]);
        pqspk_seed.copy_from_slice(pqspk_seed_bytes);
        let opks = v
            .get("opks")
            .and_then(|x| x.as_array())
            .ok_or_else(err)?
            .iter()
            .map(|item| {
                let sk = item.get_bytes("sk").ok_or_else(err)?;
                if sk.len() != 32 {
                    return Err(err());
                }
                let mut b = Zeroizing::new([0u8; 32]);
                b.copy_from_slice(sk);
                let id = u32::try_from(item.get_uint("id").ok_or_else(err)?)
                    .map_err(|_| err())?;
                Ok((id, X25519StaticSecret::from_bytes(*b)))
            })
            .collect::<CoreResult<Vec<_>>>()?;
        let mut pqopks = Vec::new();
        for item in v.get("pqopks").and_then(|x| x.as_array()).ok_or_else(err)? {
            let seed = item.get_bytes("seed").ok_or_else(err)?;
            if seed.len() != kamelio_crypto::mlkem::DK_SEED_LEN {
                return Err(err());
            }
            let mut b = Zeroizing::new([0u8; kamelio_crypto::mlkem::DK_SEED_LEN]);
            b.copy_from_slice(seed);
            let id = u32::try_from(item.get_uint("id").ok_or_else(err)?)
                .map_err(|_| err())?;
            pqopks.push((id, MlKemDecapsulationKey::from_seed_bytes(&b)));
        }
        let spk = b32("spk")?;
        // next_id は後方互換で任意。古いスナップショットには存在しない。
        // 消費済み(手元に残っていない)ID は残りの最大値より大きいことがあり
        // (PQOPK は OPK の後に採番される)、それを再利用すると古いバンドルで
        // カプセル化した相手と鍵が食い違う。残りの最大値ではなく、過去に
        // 採番し得た範囲を確実に超える位置(十分大きな飛び先)から再開する。
        // 以前の版は next_id 欠落時に「残りの最大値 + 1」で再構成して保存していた
        // ため、id_scheme 印の無いスナップショットの next_id も信用しない。
        let stored = match v.get_uint("next_id") {
            Some(n) => Some(u32::try_from(n).map_err(|_| err())?),
            None => None,
        };
        let next_id = match (stored, v.get_uint("id_scheme")) {
            (Some(n), Some(PREKEY_ID_SCHEME)) => n,
            (stored, _) => {
                let max_id = opks
                    .iter()
                    .map(|(id, _)| *id)
                    .chain(pqopks.iter().map(|(id, _)| *id))
                    .chain(stored)
                    .max()
                    .unwrap_or(0);
                // 上限付近でも Vault 自体は開けるよう飽和させる(枯渇は replenish が報告する)。
                max_id.saturating_add(LEGACY_NEXT_ID_JUMP)
            }
        };
        Ok(PrekeySecrets {
            spk: X25519StaticSecret::from_bytes(*spk),
            pqspk: MlKemDecapsulationKey::from_seed_bytes(&pqspk_seed),
            next_id,
            opks,
            pqopks,
        })
    }
}

/// next_id の無い古いスナップショットから復元するときの採番の飛び幅。
/// 消費済みで手元に残っていない ID(過去に公開済み)と重ならないよう、
/// 1 端末が生涯に発行し得るプレキー数より十分大きく取る。
pub const LEGACY_NEXT_ID_JUMP: u32 = 1 << 20;

/// 採番方式の印。この値が保存されたスナップショットの next_id だけを信用する。
const PREKEY_ID_SCHEME: u64 = 2;

/// 公開プレキー束(§16.1)。配布・検証されるのはこちら。
///
/// バンドルには発行エポック・有効期限・一意な識別子を付ける(§13.5)。
#[derive(Clone)]
pub struct PrekeyBundle {
    pub device_id: DeviceId,
    pub epoch: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub spk_id: PrekeyId,
    pub spk_public: [u8; 32],
    pub spk_signature: HybridSignature,
    pub pqspk_id: PrekeyId,
    pub pqspk_encapsulation: Vec<u8>,
    pub pqspk_signature: HybridSignature,
    /// (id, 公開鍵)。ワンタイムプレキーは個別署名せず、バンドル署名で覆う。
    pub opks: Vec<(PrekeyId, [u8; 32])>,
    /// (id, カプセル化鍵)。
    pub pqopks: Vec<(PrekeyId, Vec<u8>)>,
    /// バンドル全体に対する端末署名。
    pub bundle_signature: HybridSignature,
}

/// 署名用のバンドル本体(署名自体を除く)を CBOR で構成する。
fn bundle_body_cbor(b: &BundleUnsigned<'_>) -> kamelio_cbor::Value {
    use kamelio_cbor::Value;
    Value::map(vec![
        ("device_id", Value::bytes(b.device_id.to_vec())),
        ("epoch", Value::Uint(b.epoch)),
        ("created_at", Value::Uint(b.created_at)),
        ("expires_at", Value::Uint(b.expires_at)),
        ("spk_id", Value::Uint(b.spk_id as u64)),
        ("spk", Value::bytes(b.spk_public.to_vec())),
        ("pqspk_id", Value::Uint(b.pqspk_id as u64)),
        ("pqspk", Value::bytes(b.pqspk_encapsulation.to_vec())),
        (
            "opks",
            Value::Array(
                b.opks
                    .iter()
                    .map(|(id, pk)| {
                        Value::map(vec![
                            ("id", Value::Uint(*id as u64)),
                            ("pk", Value::bytes(pk.to_vec())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "pqopks",
            Value::Array(
                b.pqopks
                    .iter()
                    .map(|(id, ek)| {
                        Value::map(vec![
                            ("id", Value::Uint(*id as u64)),
                            ("ek", Value::bytes(ek.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

struct BundleUnsigned<'a> {
    device_id: &'a DeviceId,
    epoch: u64,
    created_at: u64,
    expires_at: u64,
    spk_id: PrekeyId,
    spk_public: &'a [u8; 32],
    pqspk_id: PrekeyId,
    pqspk_encapsulation: &'a [u8],
    opks: &'a [(PrekeyId, [u8; 32])],
    pqopks: &'a [(PrekeyId, Vec<u8>)],
}

impl PrekeyBundle {
    /// 秘密鍵セットから公開バンドルを構築し、端末鍵で署名する。
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        secrets: &PrekeySecrets,
        spk_id: PrekeyId,
        pqspk_id: PrekeyId,
        device_signing: &HybridSigningKey,
        device_id: DeviceId,
        epoch: u64,
        created_at: u64,
        expires_at: u64,
    ) -> CoreResult<Self> {
        let spk_public = secrets.spk.public_key().to_bytes();
        let pqspk_ek = secrets.pqspk.encapsulation_key().to_bytes();

        // 個別署名(§16.1: 各プレキーは端末鍵により署名する)。
        let spk_sig = device_signing.sign(
            labels::LABEL_SPK,
            &spk_signing_body(spk_id, epoch, &spk_public),
        )?;
        let pqspk_sig = device_signing.sign(
            labels::LABEL_PQSPK,
            &pqspk_signing_body(pqspk_id, epoch, &pqspk_ek),
        )?;

        let opks: Vec<(PrekeyId, [u8; 32])> = secrets
            .opks
            .iter()
            .map(|(id, sk)| (*id, sk.public_key().to_bytes()))
            .collect();
        let pqopks: Vec<(PrekeyId, Vec<u8>)> = secrets
            .pqopks
            .iter()
            .map(|(id, dk)| (*id, dk.encapsulation_key().to_bytes()))
            .collect();

        let unsigned = BundleUnsigned {
            device_id: &device_id,
            epoch,
            created_at,
            expires_at,
            spk_id,
            spk_public: &spk_public,
            pqspk_id,
            pqspk_encapsulation: &pqspk_ek,
            opks: &opks,
            pqopks: &pqopks,
        };
        let body = kamelio_cbor::encode(&bundle_body_cbor(&unsigned))?;
        let bundle_sig = device_signing.sign(labels::LABEL_PREKEY_BUNDLE, &body)?;

        Ok(PrekeyBundle {
            device_id,
            epoch,
            created_at,
            expires_at,
            spk_id,
            spk_public,
            spk_signature: spk_sig,
            pqspk_id,
            pqspk_encapsulation: pqspk_ek,
            pqspk_signature: pqspk_sig,
            opks,
            pqopks,
            bundle_signature: bundle_sig,
        })
    }

    /// バンドル全体を検証する(§16.2)。
    ///
    /// - バンドル署名
    /// - SPK / PQSPK の個別署名
    /// - 有効期限(now との比較)
    ///
    /// エポックの新しさや端末リストとの整合は呼び出し側で確認する。
    pub fn verify(&self, device_vk: &HybridVerifyingKey, now: u64) -> CoreResult<()> {
        if self.device_id != crate::keys::device_id_of(device_vk) {
            return Err(CoreError::InvalidSignatureChain);
        }
        if now >= self.expires_at {
            return Err(CoreError::Expired);
        }
        let unsigned = BundleUnsigned {
            device_id: &self.device_id,
            epoch: self.epoch,
            created_at: self.created_at,
            expires_at: self.expires_at,
            spk_id: self.spk_id,
            spk_public: &self.spk_public,
            pqspk_id: self.pqspk_id,
            pqspk_encapsulation: &self.pqspk_encapsulation,
            opks: &self.opks,
            pqopks: &self.pqopks,
        };
        let body = kamelio_cbor::encode(&bundle_body_cbor(&unsigned))?;
        device_vk.verify(labels::LABEL_PREKEY_BUNDLE, &body, &self.bundle_signature)?;

        device_vk.verify(
            labels::LABEL_SPK,
            &spk_signing_body(self.spk_id, self.epoch, &self.spk_public),
            &self.spk_signature,
        )?;
        device_vk.verify(
            labels::LABEL_PQSPK,
            &pqspk_signing_body(self.pqspk_id, self.epoch, &self.pqspk_encapsulation),
            &self.pqspk_signature,
        )?;
        Ok(())
    }

    /// id で OPK 公開鍵を引く。
    pub fn opk_public(&self, id: PrekeyId) -> Option<X25519PublicKey> {
        self.opks
            .iter()
            .find(|(i, _)| *i == id)
            .map(|(_, pk)| X25519PublicKey::from_bytes(*pk))
    }

    /// id で PQOPK カプセル化鍵を引く。
    pub fn pqopk_encapsulation(&self, id: PrekeyId) -> Option<&[u8]> {
        self.pqopks
            .iter()
            .find(|(i, _)| *i == id)
            .map(|(_, ek)| ek.as_slice())
    }
}

// ---------------------------------------------------------------------------
// バンドルのワイヤ形式(配布用)
// ---------------------------------------------------------------------------

impl PrekeyBundle {
    /// CBOR にエンコードする(公開情報のみ)。
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        use kamelio_cbor::Value;
        let opks: Vec<Value> = self
            .opks
            .iter()
            .map(|(id, pk)| {
                Value::map(vec![
                    ("id", Value::Uint(*id as u64)),
                    ("pk", Value::bytes(pk.to_vec())),
                ])
            })
            .collect();
        let pqopks: Vec<Value> = self
            .pqopks
            .iter()
            .map(|(id, ek)| {
                Value::map(vec![
                    ("id", Value::Uint(*id as u64)),
                    ("ek", Value::bytes(ek.clone())),
                ])
            })
            .collect();
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("device_id", Value::bytes(self.device_id.to_vec())),
            ("epoch", Value::Uint(self.epoch)),
            ("created_at", Value::Uint(self.created_at)),
            ("expires_at", Value::Uint(self.expires_at)),
            ("spk_id", Value::Uint(self.spk_id as u64)),
            ("spk", Value::bytes(self.spk_public.to_vec())),
            ("spk_sig", Value::bytes(self.spk_signature.to_bytes())),
            ("pqspk_id", Value::Uint(self.pqspk_id as u64)),
            ("pqspk", Value::bytes(self.pqspk_encapsulation.clone())),
            ("pqspk_sig", Value::bytes(self.pqspk_signature.to_bytes())),
            ("opks", Value::Array(opks)),
            ("pqopks", Value::Array(pqopks)),
            ("bundle_sig", Value::bytes(self.bundle_signature.to_bytes())),
        ]))?)
    }

    /// CBOR からデコードする。署名の検証は `verify` で行うこと。
    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("prekey bundle");
        let v = kamelio_cbor::decode(bytes)?;
        if v.as_map().map(|m| m.len()) != Some(14) {
            return Err(err());
        }
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let dev = v.get_bytes("device_id").ok_or_else(err)?;
        if dev.len() != 16 {
            return Err(err());
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(dev);
        let spk = v.get_bytes("spk").ok_or_else(err)?;
        if spk.len() != 32 {
            return Err(err());
        }
        let mut spk_public = [0u8; 32];
        spk_public.copy_from_slice(spk);
        let opks = v
            .get("opks")
            .and_then(|x| x.as_array())
            .ok_or_else(err)?
            .iter()
            .map(|item| {
                if item.as_map().map(|m| m.len()) != Some(2) {
                    return Err(err());
                }
                let pk = item.get_bytes("pk").ok_or_else(err)?;
                if pk.len() != 32 {
                    return Err(err());
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(pk);
                let id = u32::try_from(item.get_uint("id").ok_or_else(err)?)
                    .map_err(|_| err())?;
                Ok((id, out))
            })
            .collect::<CoreResult<Vec<_>>>()?;
        let pqopks = v
            .get("pqopks")
            .and_then(|x| x.as_array())
            .ok_or_else(err)?
            .iter()
            .map(|item| {
                if item.as_map().map(|m| m.len()) != Some(2) {
                    return Err(err());
                }
                let id = u32::try_from(item.get_uint("id").ok_or_else(err)?)
                    .map_err(|_| err())?;
                let ek = item.get_bytes("ek").ok_or_else(err)?;
                if ek.len() != EK_LEN {
                    return Err(err());
                }
                Ok((id, ek.to_vec()))
            })
            .collect::<CoreResult<Vec<_>>>()?;
        let spk_id =
            u32::try_from(v.get_uint("spk_id").ok_or_else(err)?).map_err(|_| err())?;
        let pqspk_id =
            u32::try_from(v.get_uint("pqspk_id").ok_or_else(err)?).map_err(|_| err())?;
        Ok(PrekeyBundle {
            device_id,
            epoch: v.get_uint("epoch").ok_or_else(err)?,
            created_at: v.get_uint("created_at").ok_or_else(err)?,
            expires_at: v.get_uint("expires_at").ok_or_else(err)?,
            spk_id,
            spk_public,
            spk_signature: HybridSignature::from_bytes(
                v.get_bytes("spk_sig").ok_or_else(err)?,
            )?,
            pqspk_id,
            pqspk_encapsulation: {
                let ek = v.get_bytes("pqspk").ok_or_else(err)?;
                if ek.len() != EK_LEN {
                    return Err(err());
                }
                ek.to_vec()
            },
            pqspk_signature: HybridSignature::from_bytes(
                v.get_bytes("pqspk_sig").ok_or_else(err)?,
            )?,
            opks,
            pqopks,
            bundle_signature: HybridSignature::from_bytes(
                v.get_bytes("bundle_sig").ok_or_else(err)?,
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKeys;

    fn setup() -> (DeviceKeys, PrekeySecrets) {
        (DeviceKeys::generate(1000), PrekeySecrets::generate(3, 2, 1))
    }


    #[test]
    fn replenish_adds_continuous_ids() {
        let mut secrets = PrekeySecrets::generate(2, 1, 10);
        // 初期: opk 2 + pqopk 1、id は 10,11,12
        // 1 個消費して補充すると、既存と重複しない連続 id で追加される。
        let first_opk_id = secrets.opks[0].0;
        secrets.take_opk(first_opk_id);
        assert_eq!(secrets.remaining().0, 1);
        assert!(secrets.replenish(2, 1).unwrap());
        assert_eq!(secrets.remaining(), (2, 1));
        // id の一意性
        let mut ids: Vec<u32> = secrets.opks.iter().map(|(i, _)| *i).collect();
        ids.extend(secrets.pqopks.iter().map(|(i, _)| *i));
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ids.len(), sorted.len(), "ids must be unique");
        // 消費済み id は再利用されていない
        assert!(!ids.contains(&first_opk_id));
    }

    #[test]
    fn replenish_noop_when_sufficient() {
        let mut secrets = PrekeySecrets::generate(3, 2, 10);
        // 十分なら追加なし(false)
        assert!(!secrets.replenish(2, 1).unwrap());
        assert_eq!(secrets.remaining(), (3, 2));
    }

    #[test]
    fn legacy_snapshot_without_next_id_never_reuses_consumed_ids() {
        // OPK 10..=14、PQOPK 15..=19。PQOPK をすべて消費し、OPK 14 だけ残る。
        let mut secrets = PrekeySecrets::generate(5, 5, 10);
        let consumed: Vec<u32> = secrets
            .opks
            .iter()
            .map(|(i, _)| *i)
            .filter(|i| *i != 14)
            .chain(secrets.pqopks.iter().map(|(i, _)| *i))
            .collect();
        for id in &consumed {
            secrets.take_opk(*id);
            secrets.take_pqopk(*id);
        }
        assert_eq!(secrets.remaining(), (1, 0));
        // next_id を持たない旧形式、および旧版が誤って再構成した next_id(15)を
        // 保存した形式(id_scheme 印なし)の両方を模す。
        let mut cbor = secrets.to_secret_cbor().unwrap();
        let mut cbor_bad = secrets.to_secret_cbor().unwrap();
        if let kamelio_cbor::Value::Map(entries) = &mut *cbor {
            entries.retain(|(k, _)| k != "next_id" && k != "id_scheme");
        }
        if let kamelio_cbor::Value::Map(entries) = &mut *cbor_bad {
            entries.retain(|(k, _)| k != "id_scheme");
            for (k, val) in entries.iter_mut() {
                if k == "next_id" {
                    *val = kamelio_cbor::Value::Uint(15);
                }
            }
        }
        let mut restored_bad = PrekeySecrets::from_secret_cbor(&cbor_bad).unwrap();
        assert!(restored_bad.replenish(5, 5).unwrap());
        assert!(restored_bad.pqopks.iter().all(|(id, _)| *id > 19));
        let mut restored = PrekeySecrets::from_secret_cbor(&cbor).unwrap();
        assert!(restored.replenish(5, 5).unwrap());
        for (id, _) in restored.opks.iter().filter(|(i, _)| *i != 14) {
            assert!(*id > 19, "opk id {id} may collide with a published one");
        }
        for (id, _) in &restored.pqopks {
            assert!(*id > 19, "pqopk id {id} may collide with a published one");
        }
    }

    #[test]
    fn replenish_survives_full_consumption_via_persistence() {
        // 全消費後も永続化経由で採番が連続する(next_id の永続化)。
        let mut secrets = PrekeySecrets::generate(1, 1, 10);
        let opk_id = secrets.opks[0].0;
        let pqopk_id = secrets.pqopks[0].0;
        secrets.take_opk(opk_id);
        secrets.take_pqopk(pqopk_id);
        assert_eq!(secrets.remaining(), (0, 0));
        let cbor = secrets.to_secret_cbor().unwrap();
        let mut restored = PrekeySecrets::from_secret_cbor(&cbor).unwrap();
        assert!(restored.replenish(1, 1).unwrap());
        let mut ids: Vec<u32> = restored.opks.iter().map(|(i, _)| *i).collect();
        ids.extend(restored.pqopks.iter().map(|(i, _)| *i));
        assert!(!ids.contains(&opk_id) && !ids.contains(&pqopk_id));
    }

    #[test]
    fn issue_and_verify() {
        let (dk, secrets) = setup();
        let bundle = PrekeyBundle::issue(
            &secrets,
            1,
            2,
            dk.signing_key(),
            dk.device_id(),
            1,
            1000,
            2000,
        )
        .unwrap();
        bundle.verify(&dk.verifying_key(), 1500).unwrap();
    }

    #[test]
    fn expired_bundle_rejected() {
        let (dk, secrets) = setup();
        let bundle = PrekeyBundle::issue(
            &secrets,
            1,
            2,
            dk.signing_key(),
            dk.device_id(),
            1,
            1000,
            2000,
        )
        .unwrap();
        assert!(matches!(
            bundle.verify(&dk.verifying_key(), 2000),
            Err(CoreError::Expired)
        ));
    }

    #[test]
    fn verify_rejects_mismatched_device_id() {
        let (dk, secrets) = setup();
        let fake_id = [0xAAu8; 16];
        let bundle = PrekeyBundle::issue(
            &secrets,
            1,
            2,
            dk.signing_key(),
            fake_id,
            1,
            1000,
            2000,
        )
        .unwrap();
        assert!(matches!(
            bundle.verify(&dk.verifying_key(), 1500),
            Err(CoreError::InvalidSignatureChain)
        ));
    }

    #[test]
    fn decode_rejects_extra_key_and_u32_truncation() {
        let (dk, secrets) = setup();
        let bundle = PrekeyBundle::issue(
            &secrets,
            1,
            2,
            dk.signing_key(),
            dk.device_id(),
            1,
            1000,
            2000,
        )
        .unwrap();
        let bytes = bundle.encode().unwrap();
        let v = kamelio_cbor::decode(&bytes).unwrap();
        let mut entries = match v {
            kamelio_cbor::Value::Map(m) => m,
            _ => panic!("map"),
        };
        // 1. 未知キーの追記は拒否。
        let mut with_extra = entries.clone();
        with_extra.push(("z".into(), kamelio_cbor::Value::Uint(0)));
        let evil1 = kamelio_cbor::encode(&kamelio_cbor::Value::map(with_extra)).unwrap();
        assert!(PrekeyBundle::decode(&evil1).is_err());

        // 2. spk_id の上位 32bit 改変(暗黙切詰)は拒否。
        for (k, val) in &mut entries {
            if k == "spk_id" {
                *val = kamelio_cbor::Value::Uint((1u64 << 32) + 1);
            }
        }
        let evil2 = kamelio_cbor::encode(&kamelio_cbor::Value::map(entries)).unwrap();
        assert!(PrekeyBundle::decode(&evil2).is_err());
    }

    #[test]
    fn wrong_device_key_rejected() {
        let (dk, secrets) = setup();
        let other = DeviceKeys::generate(1000);
        let bundle = PrekeyBundle::issue(
            &secrets,
            1,
            2,
            dk.signing_key(),
            dk.device_id(),
            1,
            1000,
            2000,
        )
        .unwrap();
        // 別端末の検証鍵では受理されない(署名のない束の差し替え検出、§16.3)。
        assert!(bundle.verify(&other.verifying_key(), 1500).is_err());
    }

    #[test]
    fn tampered_spk_rejected() {
        let (dk, secrets) = setup();
        let mut bundle = PrekeyBundle::issue(
            &secrets,
            1,
            2,
            dk.signing_key(),
            dk.device_id(),
            1,
            1000,
            2000,
        )
        .unwrap();
        bundle.spk_public[0] ^= 1;
        assert!(bundle.verify(&dk.verifying_key(), 1500).is_err());
    }

    #[test]
    fn opk_consumed_once() {
        let mut secrets = PrekeySecrets::generate(2, 1, 10);
        assert_eq!(secrets.remaining(), (2, 1));
        assert!(secrets.take_opk(10).is_some());
        // 同じ id は二度取り出せない(再使用防止、§16.2/§16.3)。
        assert!(secrets.take_opk(10).is_none());
        assert_eq!(secrets.remaining(), (1, 1));
    }

    #[test]
    fn bundle_wire_roundtrip() {
        let (dk, secrets) = setup();
        let bundle = PrekeyBundle::issue(
            &secrets, 1, 2, dk.signing_key(), dk.device_id(), 1, 1000, 2000,
        )
        .unwrap();
        let bytes = bundle.encode().unwrap();
        let decoded = PrekeyBundle::decode(&bytes).unwrap();
        // デコードしたバンドルも同じ検証を通る。
        decoded.verify(&dk.verifying_key(), 1500).unwrap();
        assert_eq!(decoded.spk_public, bundle.spk_public);
        assert_eq!(decoded.opks.len(), bundle.opks.len());
        assert_eq!(decoded.pqopks.len(), bundle.pqopks.len());
    }
}

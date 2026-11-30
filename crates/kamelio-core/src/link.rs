//! 端末リンクセレモニー(§18.2 / §18.3)。
//!
//! 新端末は自分の鍵を自分で生成する(秘密鍵素材をコピーしない)。
//! QR に載るのは一時的な X25519 公開鍵とペアリング nonce のみ。
//! 既存端末との DH で暗号化チャネルを作り、トランスクリプトから
//! 導出した検証コード(§14)を目視照合してから、DeviceLink 署名
//! オブジェクトとアカウント公開情報を暗号化して転送する。
//!
//! ラチェット状態の複製は禁止(§18.6)。転送されるのは公開情報と
//! 承認オブジェクトのみで、メールボックス認証秘密は端末ごとに
//! 独立して端末内で導出される(§18.4)ため転送対象に含まない。

use crate::error::{CoreError, CoreResult};
use crate::hybrid::HybridVerifyingKey;
use crate::keys::{AccountId, DeviceId, DeviceKeys};
use crate::labels;
use crate::objects::{DeviceLink, SignedObject};
use crate::verify;
use kamelio_cbor::Value;
use kamelio_crypto::aead;
use kamelio_crypto::hkdf::derive_key32;
use kamelio_crypto::x25519::{X25519PublicKey, X25519StaticSecret};
use zeroize::Zeroizing;

fn malformed() -> CoreError {
    CoreError::MalformedObject("device link pairing")
}

// ---------------------------------------------------------------------------
// QR ペイロード
// ---------------------------------------------------------------------------

/// QR に載せるペアリング情報。一時的な公開鍵と nonce のみ(§18.2)。
#[derive(Clone)]
pub struct QrPayload {
    pub ephemeral_public: X25519PublicKey,
    pub nonce: [u8; 32],
    /// 新端末の端末 ID(永続鍵の fingerprint。公開情報)。
    pub device_id: DeviceId,
    /// 新端末の永続的な検証鍵(公開情報)。
    pub device_verify_key: Vec<u8>,
}

impl QrPayload {
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            (
                "eph",
                Value::bytes(self.ephemeral_public.to_bytes().to_vec()),
            ),
            ("nonce", Value::bytes(self.nonce.to_vec())),
            ("device", Value::bytes(self.device_id.to_vec())),
            ("dvk", Value::bytes(self.device_verify_key.clone())),
        ]))?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let v = kamelio_cbor::decode(bytes).map_err(|_| malformed())?;
        if v.get_uint("v") != Some(1) {
            return Err(malformed());
        }
        let eph = v.get_bytes("eph").ok_or_else(malformed)?;
        if eph.len() != 32 {
            return Err(malformed());
        }
        let mut eph_arr = [0u8; 32];
        eph_arr.copy_from_slice(eph);
        let nonce = v.get_bytes("nonce").ok_or_else(malformed)?;
        if nonce.len() != 32 {
            return Err(malformed());
        }
        let mut nonce_arr = [0u8; 32];
        nonce_arr.copy_from_slice(nonce);
        let dev = v.get_bytes("device").ok_or_else(malformed)?;
        if dev.len() != 16 {
            return Err(malformed());
        }
        let mut dev_arr = [0u8; 16];
        dev_arr.copy_from_slice(dev);
        Ok(QrPayload {
            ephemeral_public: X25519PublicKey::from_bytes(eph_arr),
            nonce: nonce_arr,
            device_id: dev_arr,
            device_verify_key: v.get_bytes("dvk").ok_or_else(malformed)?.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// セレモニー状態
// ---------------------------------------------------------------------------


/// チャネル鍵導出とトランスクリプト計算。両側で同一の結果になるよう、
/// 公開鍵・ID はソートして正規化する。
fn derive_channel(
    dh: &[u8; 32],
    joiner_qr: &QrPayload,
    acceptor_eph: &X25519PublicKey,
    acceptor_device: &DeviceKeys,
    account: &AccountId,
) -> CoreResult<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    // トランスクリプト: 双方の端末公開鍵・アカウント・nonce・ephemeral(§18.2)。
    let transcript = kamelio_cbor::encode(&Value::map(vec![
        ("label", Value::text(labels::LINK_TRANSCRIPT)),
        ("account", Value::bytes(account.to_vec())),
        ("j_eph", Value::bytes(joiner_qr.ephemeral_public.to_bytes().to_vec())),
        ("a_eph", Value::bytes(acceptor_eph.to_bytes().to_vec())),
        ("nonce", Value::bytes(joiner_qr.nonce.to_vec())),
        ("j_device", Value::bytes(joiner_qr.device_id.to_vec())),
        ("j_dvk", Value::bytes(joiner_qr.device_verify_key.clone())),
        (
            "a_device",
            Value::bytes(acceptor_device.device_id().to_vec()),
        ),
        (
            "a_dvk",
            Value::bytes(acceptor_device.verifying_key().to_bytes()),
        ),
    ]));
    let th = kamelio_crypto::hash::sha256(&transcript.expect("fixed transcript fields"));
    let key = derive_key32(None, dh, labels::KDF_LINK_CHANNEL, &th)?;
    Ok((key, th.to_vec()))
}

/// 新端末側。
pub struct LinkJoiner {
    ephemeral: X25519StaticSecret,
    qr: QrPayload,
}

impl LinkJoiner {
    /// 新端末が開始する。`device` は新端末が自分で生成した永続鍵。
    pub fn new(device: &DeviceKeys) -> Self {
        let ephemeral = X25519StaticSecret::generate();
        let nonce: [u8; 32] = kamelio_crypto::rng::random_bytes();
        let ephemeral_public = ephemeral.public_key();
        LinkJoiner {
            ephemeral,
            qr: QrPayload {
                ephemeral_public,
                nonce,
                device_id: device.device_id(),
                device_verify_key: device.verifying_key().to_bytes(),
            },
        }
    }

    pub fn qr_payload(&self) -> &QrPayload {
        &self.qr
    }

    /// 既存端末の応答(その ephemeral 公開鍵)を受け取り、チャネルを確立する。
    /// 返り値は `(チャネル, 検証コード)`。検証コードを目視で照合する(§18.2)。
    pub fn complete(
        self,
        acceptor_eph_bytes: &[u8; 32],
        acceptor_device: &DeviceKeys,
        account: &AccountId,
    ) -> CoreResult<(LinkChannel, String)> {
        let acceptor_eph = X25519PublicKey::from_bytes(*acceptor_eph_bytes);
        let dh = self.ephemeral.diffie_hellman(&acceptor_eph)?;
        let (key, _th) = derive_channel(&dh, &self.qr, &acceptor_eph, acceptor_device, account)?;
        let code = pairing_code(account, &self.qr, &acceptor_eph, acceptor_device);
        Ok((LinkChannel { key }, code))
    }
}

/// 既存端末側。
pub struct LinkAcceptor {
    ephemeral: X25519StaticSecret,
}

impl LinkAcceptor {
    pub fn new() -> Self {
        LinkAcceptor {
            ephemeral: X25519StaticSecret::generate(),
        }
    }

    pub fn ephemeral_public(&self) -> [u8; 32] {
        self.ephemeral.public_key().to_bytes()
    }

    /// QR を読み取ってチャネルを確立する。
    pub fn accept(
        self,
        qr: &QrPayload,
        acceptor_device: &DeviceKeys,
        account: &AccountId,
    ) -> CoreResult<(LinkChannel, String)> {
        let dh = self.ephemeral.diffie_hellman(&qr.ephemeral_public)?;
        let (key, th) = derive_channel(
            &dh,
            qr,
            &self.ephemeral.public_key(),
            acceptor_device,
            account,
        )?;
        let _ = th;
        let code = pairing_code(account, qr, &self.ephemeral.public_key(), acceptor_device);
        Ok((LinkChannel { key }, code))
    }
}

/// 検証コード(§18.2): 双方の端末公開鍵(永続+ephemeral)・アカウント・
/// ペアリング nonce から導出する。両側で joiner 先の固定順に並べる。
fn pairing_code(
    account: &AccountId,
    qr: &QrPayload,
    acceptor_eph: &X25519PublicKey,
    acceptor_device: &DeviceKeys,
) -> String {
    let mut j_material = qr.device_verify_key.clone();
    j_material.extend_from_slice(&qr.ephemeral_public.to_bytes());
    let mut a_material = acceptor_device.verifying_key().to_bytes();
    a_material.extend_from_slice(&acceptor_eph.to_bytes());
    verify::verification_code(account, &j_material, account, &a_material, &qr.nonce)
}

impl Default for LinkAcceptor {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// 暗号化チャネル
// ---------------------------------------------------------------------------

/// ペアリング DH 上の暗号化チャネル。1 回限りの転送に使う。
pub struct LinkChannel {
    key: Zeroizing<[u8; 32]>,
}

impl LinkChannel {
    /// 転送ペイロードを暗号化する。AAD にチャネル用途ラベルを置く。
    pub fn seal(&self, plaintext: &[u8]) -> CoreResult<Vec<u8>> {
        let nonce: [u8; 12] = kamelio_crypto::rng::random_bytes();
        let ct = aead::encrypt(&self.key, &nonce, labels::LINK_CHANNEL_AAD.as_bytes(), plaintext)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, blob: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        if blob.len() < 12 {
            return Err(malformed());
        }
        let (nonce, ct) = blob.split_at(12);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce);
        Ok(Zeroizing::new(aead::decrypt(
            &self.key,
            &nonce_arr,
            labels::LINK_CHANNEL_AAD.as_bytes(),
            ct,
        )?))
    }
}

// ---------------------------------------------------------------------------
// 転送ペイロード(§18.3)
// ---------------------------------------------------------------------------

/// 既存端末から新端末へ転送する情報。秘密鍵素材は含まない。
pub struct LinkTransfer {
    /// 既存(承認)端末が署名した端末リンクオブジェクト。
    pub device_link: SignedObject<DeviceLink>,
    /// ルート検証鍵(アカウントの信頼起点)。
    pub root_verify_key: Vec<u8>,
}

impl LinkTransfer {
    /// 承認端末側で構築し、新端末の公開鍵情報を承認する。
    pub fn build(
        authorizing_device: &DeviceKeys,
        account: &AccountId,
        root_vk: &HybridVerifyingKey,
        qr: &QrPayload,
        new_device_ikx: [u8; 32],
        new_device_pq: Vec<u8>,
        now: u64,
    ) -> CoreResult<Self> {
        let link = DeviceLink {
            account: *account,
            new_device_id: qr.device_id,
            new_device_verify_key: qr.device_verify_key.clone(),
            new_device_ikx,
            new_device_pq,
            created_at: now,
        };
        let signed = SignedObject::sign(link, authorizing_device.signing_key())?;
        Ok(LinkTransfer {
            device_link: signed,
            root_verify_key: root_vk.to_bytes(),
        })
    }

    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("link", Value::bytes(self.device_link.encode_envelope()?)),
            ("rvk", Value::bytes(self.root_verify_key.clone())),
        ]))?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let v = kamelio_cbor::decode(bytes).map_err(|_| malformed())?;
        if v.get_uint("v") != Some(1) {
            return Err(malformed());
        }
        Ok(LinkTransfer {
            device_link: SignedObject::decode_envelope(
                v.get_bytes("link").ok_or_else(malformed)?,
            )?,
            root_verify_key: v.get_bytes("rvk").ok_or_else(malformed)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Account;

    fn setup() -> (Account, DeviceKeys, [u8; 32]) {
        let acc = Account::create(1000).unwrap().account;
        let new_device = DeviceKeys::generate(2);
        let account_id = acc.account_id();
        (acc, new_device, account_id)
    }

    /// §18.2 の完全なセレモニー: QR → DH チャネル → 検証コード一致 → 転送。
    #[test]
    fn full_linking_ceremony() {
        let (acc, new_device, account_id) = setup();
        let existing = acc.device().clone();

        // 1. 新端末: QR ペイロード生成(一時鍵 + nonce + 公開情報のみ)。
        let joiner = LinkJoiner::new(&new_device);
        let qr_bytes = joiner.qr_payload().encode().unwrap();
        let qr = QrPayload::decode(&qr_bytes).unwrap();

        // 2. 既存端末: QR を読んでチャネル確立。
        let acceptor = LinkAcceptor::new();
        let acceptor_eph = acceptor.ephemeral_public();
        let root_vk = acc.root().verifying_key();
        let (a_channel, a_code) = acceptor
            .accept(&qr, &existing, &account_id)
            .unwrap();

        // 3. 新端末: 既存端末の ephemeral でチャネル完成。
        let (j_channel, j_code) = joiner
            .complete(&acceptor_eph, &existing, &account_id)
            .unwrap();

        // 4. 検証コードは両側で一致(目視照合の対象)。
        assert_eq!(a_code, j_code);

        // 5. 承認オブジェクトを暗号化して転送(§18.3)。
        let transfer = LinkTransfer::build(
            &existing,
            &account_id,
            &root_vk,
            &qr,
            new_device.ikx_secret().public_key().to_bytes(),
            vec![1u8; 100], // PQ カプセル化鍵(テスト用ダミー)
            2000,
        )
        .unwrap();
        let blob = a_channel.seal(&transfer.encode().unwrap()).unwrap();
        let opened = j_channel.open(&blob).unwrap();
        let received = LinkTransfer::decode(&opened).unwrap();

        // 6. 新端末は DeviceLink を検証し、自分の端末 ID を確認できる。
        received
            .device_link
            .verify(&existing.verifying_key())
            .unwrap();
        assert_eq!(received.device_link.payload.new_device_id, new_device.device_id());
        assert_eq!(received.root_verify_key, root_vk.to_bytes());
    }

    /// 中間者が ephemeral を差し替えると検証コードが食い違う。
    #[test]
    fn mitm_changes_verification_codes() {
        let (acc, new_device, account_id) = setup();
        let existing = acc.device().clone();

        let joiner = LinkJoiner::new(&new_device);
        let qr = joiner.qr_payload().clone();

        // 攻撃者は自分の ephemeral で応答する。
        let attacker = LinkAcceptor::new();
        let attacker_eph = attacker.ephemeral_public();

        // 正規の acceptor も存在する。
        let real_acceptor = LinkAcceptor::new();
        let real_eph = real_acceptor.ephemeral_public();

        // joiner が攻撃者の ephemeral で完成させた場合のコードと、
        // 正規 acceptor が計算したコードは一致しない → 目視照合で検出。
        let (_jc, j_code) = joiner
            .complete(&attacker_eph, &existing, &account_id)
            .unwrap();
        let (_ac, a_code) = real_acceptor
            .accept(&qr, &existing, &account_id)
            .unwrap();
        assert_ne!(j_code, a_code);

        // 逆に正規 ephemeral なら一致する。
        let joiner2 = LinkJoiner::new(&new_device);
        let qr2 = joiner2.qr_payload().clone();
        let acceptor2 = LinkAcceptor::new();
        let eph2 = acceptor2.ephemeral_public();
        let (_c1, code_a) = acceptor2.accept(&qr2, &existing, &account_id).unwrap();
        let (_c2, code_j) = joiner2.complete(&eph2, &existing, &account_id).unwrap();
        assert_eq!(code_a, code_j);
        let _ = real_eph;
    }

    /// 転送ペイロードの改ざんは AEAD で検出される。
    #[test]
    fn tampered_transfer_rejected() {
        let (acc, new_device, account_id) = setup();
        let existing = acc.device().clone();

        let joiner = LinkJoiner::new(&new_device);
        let qr = joiner.qr_payload().clone();
        let acceptor = LinkAcceptor::new();
        let eph = acceptor.ephemeral_public();
        let (a_channel, _) = acceptor.accept(&qr, &existing, &account_id).unwrap();
        let (j_channel, _) = joiner.complete(&eph, &existing, &account_id).unwrap();

        let blob = a_channel.seal(b"transfer payload").unwrap();
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(j_channel.open(&tampered).is_err());
        // 正規のものは開く。
        assert_eq!(&*j_channel.open(&blob).unwrap(), b"transfer payload");
    }

    /// QR ペイロードのワイヤ往復。
    #[test]
    fn qr_roundtrip() {
        let (_acc, new_device, _id) = setup();
        let joiner = LinkJoiner::new(&new_device);
        let bytes = joiner.qr_payload().encode().unwrap();
        let qr = QrPayload::decode(&bytes).unwrap();
        assert_eq!(qr.device_id, new_device.device_id());
        assert!(QrPayload::decode(&bytes[..bytes.len() - 2]).is_err());
    }
}

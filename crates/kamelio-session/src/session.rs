//! セッション — KIKA と Double Ratchet を束ねた上位 API(概要書 §15)。
//!
//! ## 使い方
//!
//! 開始側(Alice):
//! 1. 相手の検証済みプレキー束を用意する(§16.2 の検証は呼び出し側)
//! 2. `Session::initiate` でセッションと初期メッセージを得る
//! 3. `encrypt` で最初のメッセージを暗号化し、`wrap_initial` で包んで送る
//!
//! 応答側(Bob):
//! 1. 初期メッセージを `Session::respond` に通す。KIKA の再構成・
//!    ラチェット初期化・最初のメッセージの復号を一度に行う
//! 2. 使用済み OPK の秘密鍵は呼び出し側で破棄する(§16.3)

use crate::error::{SessionError, SessionResult};
use crate::kika::{self, KikaInitialMessage};
use crate::ratchet::Ratchet;
use kamelio_cbor::Value;
use kamelio_core::prekey::PrekeyBundle;
use kamelio_crypto::mlkem::MlKemDecapsulationKey;
use kamelio_crypto::x25519::{X25519PublicKey, X25519ReusableSecret, X25519StaticSecret};
use zeroize::Zeroizing;

/// 確立済みセッション。暗号化・復号のインターフェース。
pub struct Session {
    ratchet: Ratchet,
}

/// 最初のメッセージのワイヤ形式。
/// `{ "v": 1, "kika": bytes, "inner": bytes(ラチェット付きメッセージ) }`
pub struct InitialMessage;

impl InitialMessage {
    /// 初期メッセージを包む。
    pub fn wrap(kika_bytes: &[u8], first_message: &[u8]) -> SessionResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("kika", Value::bytes(kika_bytes.to_vec())),
            ("inner", Value::bytes(first_message.to_vec())),
        ]))?)
    }

    /// 初期メッセージを開く。`(kika_bytes, inner_message)` を返す。
    pub fn unwrap(bytes: &[u8]) -> SessionResult<(Vec<u8>, Vec<u8>)> {
        let v = kamelio_cbor::decode(bytes)?;
        let kika = v
            .get_bytes("kika")
            .ok_or(SessionError::MalformedMessage("initial kika"))?;
        let inner = v
            .get_bytes("inner")
            .ok_or(SessionError::MalformedMessage("initial inner"))?;
        Ok((kika.to_vec(), inner.to_vec()))
    }
}

/// `RatchetedMessage` のエイリアス(通常メッセージは生バイト列)。
pub type RatchetedMessage = Vec<u8>;

impl Session {
    /// 開始側:検証済みプレキー束からセッションを開始する。
    ///
    /// OPK/PQOPK が束に含まれていれば先頭のものを使う(ワンタイム性のため)。
    /// 返り値は `(セッション, KIKA メッセージ)`。KIKA メッセージは最初の
    /// 暗号メッセージとともに `InitialMessage::wrap` で包んで送る。
    pub fn initiate(
        alice_ik: &X25519StaticSecret,
        alice_signing: &kamelio_core::hybrid::HybridSigningKey,
        bob_ik_pub: &X25519PublicKey,
        bundle: &PrekeyBundle,
    ) -> SessionResult<(Session, Vec<u8>)> {
        let opk = bundle
            .opks
            .first()
            .map(|(id, pk)| (*id, X25519PublicKey::from_bytes(*pk)));
        let pqopk = bundle.pqopks.first().map(|(id, ek)| (*id, ek.clone()));

        let out = kika::initiate(
            alice_ik,
            alice_signing,
            bob_ik_pub,
            bundle.spk_id,
            &X25519PublicKey::from_bytes(bundle.spk_public),
            bundle.pqspk_id,
            &bundle.pqspk_encapsulation,
            opk,
            pqopk,
        )?;
        let kika_bytes = out.message.encode()?;

        // Signal 方式: 相手の初期ラチェット鍵は SPK_B(§15)。
        let ratchet = Ratchet::init_initiator(
            out.shared_secret,
            bundle.spk_public,
            out.transcript.to_vec(),
        )?;
        Ok((Session { ratchet }, kika_bytes))
    }

    /// 応答側:初期メッセージを処理し、セッションと最初の平文を返す。
    ///
    /// `keys` は自分のプレキー秘密鍵群。OPK/PQOPK は使用後に破棄すること。
    pub fn respond(
        keys: &ResponderKeys,
        initial_blob: &[u8],
    ) -> SessionResult<(Session, Zeroizing<Vec<u8>>)> {
        let (kika_bytes, inner) = InitialMessage::unwrap(initial_blob)?;
        let msg = KikaInitialMessage::decode(&kika_bytes)?;

        let out = kika::respond(
            &msg,
            keys.ik,
            keys.spk,
            keys.pqspk,
            keys.opk.as_ref(),
            keys.pqopk.as_ref(),
            &keys.spk.public_key(),
            &keys.pqspk_encapsulation,
            keys.opk_public,
            keys.pqopk_encapsulation.clone(),
        )?;

        // 応答側の初期ラチェット鍵は自分の SPK(§15)。
        // 再利用可能な鍵として同じ素材で作り直す。
        let spk_reusable = X25519ReusableSecret::from_bytes(*keys.spk.to_bytes());
        let ratchet = Ratchet::init_responder(out.shared_secret, spk_reusable, out.transcript.to_vec());
        let mut session = Session { ratchet };
        let pt = session.decrypt(&inner)?;
        Ok((session, pt))
    }

    /// セッション状態をエクスポートする(§15.7)。
    /// 秘密鍵素材を含むので Vault などの暗号化ストレージに保管すること。
    pub fn export(&self) -> SessionResult<Vec<u8>> {
        self.ratchet.export()
    }

    /// エクスポートからセッションを復元する。
    pub fn import(bytes: &[u8]) -> SessionResult<Session> {
        Ok(Session {
            ratchet: crate::ratchet::Ratchet::import(bytes)?,
        })
    }

    /// メッセージを暗号化する。
    pub fn encrypt(&mut self, plaintext: &[u8]) -> SessionResult<Vec<u8>> {
        self.ratchet.encrypt(plaintext)
    }

    /// メッセージを復号する(順序外対応)。
    pub fn decrypt(&mut self, bytes: &[u8]) -> SessionResult<Zeroizing<Vec<u8>>> {
        self.ratchet.decrypt(bytes)
    }
}

/// 応答側が `respond` に渡す秘密鍵一式。
///
/// OPK/PQOPK は初期メッセージで指定された id のもの。
/// この構造体へのセット前に `PrekeySecrets::take_opk` などで取り出し、
/// 二度使われないようにする(§16.3)。
pub struct ResponderKeys<'a> {
    pub ik: &'a X25519StaticSecret,
    pub spk: &'a X25519StaticSecret,
    pub pqspk: &'a MlKemDecapsulationKey,
    pub opk: Option<X25519StaticSecret>,
    pub pqopk: Option<MlKemDecapsulationKey>,
    /// PQSPK のカプセル化鍵(トランスクリプト照合用)。
    pub pqspk_encapsulation: Vec<u8>,
    /// OPK の公開鍵(同上)。OPK を使わない場合は None。
    pub opk_public: Option<[u8; 32]>,
    /// PQOPK のカプセル化鍵(同上)。
    pub pqopk_encapsulation: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::keys::DeviceKeys;
    use kamelio_core::prekey::PrekeySecrets;
    use kamelio_core::prekey::PrekeyBundle;

    struct Bob {
        device: DeviceKeys,
        prekeys: PrekeySecrets,
        bundle: PrekeyBundle,
    }

    fn make_bob() -> Bob {
        let device = DeviceKeys::generate(1000);
        let prekeys = PrekeySecrets::generate(2, 2, 1);
        let bundle = PrekeyBundle::issue(
            &prekeys,
            1,
            2,
            device.signing_key(),
            device.device_id(),
            1,
            1000,
            2000,
        )
        .unwrap();
        Bob {
            device,
            prekeys,
            bundle,
        }
    }

    fn bob_responder_keys(bob: &mut Bob, use_opk: bool) -> ResponderKeys<'_> {
        let (opk, opk_public, pqopk, pqopk_encapsulation) = if use_opk {
            let opk = bob.prekeys.take_opk(1).expect("opk 1 exists");
            let opk_pub = opk.public_key().to_bytes();
            let pqopk = bob.prekeys.take_pqopk(3).expect("pqopk 3 exists");
            let pqopk_ek = pqopk.encapsulation_key().to_bytes();
            (Some(opk), Some(opk_pub), Some(pqopk), Some(pqopk_ek))
        } else {
            (None, None, None, None)
        };
        ResponderKeys {
            ik: bob.device.ikx_secret(),
            spk: &bob.prekeys.spk,
            pqspk: &bob.prekeys.pqspk,
            opk,
            pqopk,
            pqspk_encapsulation: bob.prekeys.pqspk.encapsulation_key().to_bytes(),
            opk_public,
            pqopk_encapsulation,
        }
    }

    #[test]
    fn full_handshake_and_conversation() {
        let alice_device = DeviceKeys::generate(1000);
        let mut bob = make_bob();

        // Alice: バンドルを検証してから開始(§16.2)。
        bob.bundle
            .verify(&bob.device.verifying_key(), 1500)
            .unwrap();
        let (mut alice, kika_bytes) = Session::initiate(
            alice_device.ikx_secret(),
            alice_device.signing_key(),
            &bob.device.public_keys().ikx,
            &bob.bundle,
        )
        .unwrap();

        // Alice: 最初のメッセージを暗号化して包む。
        let first = alice.encrypt(b"hello bob").unwrap();
        let blob = InitialMessage::wrap(&kika_bytes, &first).unwrap();

        // Bob: 初期メッセージを処理。使用された OPK は事前に取り出す。
        let keys = bob_responder_keys(&mut bob, true);
        let (mut bob_session, pt) = Session::respond(&keys, &blob).unwrap();
        assert_eq!(&pt[..], b"hello bob");

        // 以降は普通に往復できる。
        for i in 0..5 {
            let m = alice.encrypt(format!("a{i}").as_bytes()).unwrap();
            assert_eq!(
                &bob_session.decrypt(&m).unwrap()[..],
                format!("a{i}").as_bytes()
            );
            let m = bob_session.encrypt(format!("b{i}").as_bytes()).unwrap();
            assert_eq!(&alice.decrypt(&m).unwrap()[..], format!("b{i}").as_bytes());
        }
    }

    #[test]
    fn handshake_without_opk() {
        // OPK なしでも(ワンタイム性は落ちるが)鍵合意は成立する(§16.4)。
        let alice_device = DeviceKeys::generate(1000);
        let mut bob = make_bob();
        // バンドルから OPK を除いたケースを再現。
        bob.bundle.opks.clear();
        bob.bundle.pqopks.clear();

        let (mut alice, kika_bytes) = Session::initiate(
            alice_device.ikx_secret(),
            alice_device.signing_key(),
            &bob.device.public_keys().ikx,
            &bob.bundle,
        )
        .unwrap();
        let first = alice.encrypt(b"no opk").unwrap();
        let blob = InitialMessage::wrap(&kika_bytes, &first).unwrap();

        let keys = bob_responder_keys(&mut bob, false);
        let (_bob_session, pt) = Session::respond(&keys, &blob).unwrap();
        assert_eq!(&pt[..], b"no opk");
    }

    #[test]
    fn opk_single_use_enforced() {
        let mut bob = make_bob();
        assert!(bob.prekeys.take_opk(1).is_some());
        // 二度目は取り出せない(§16.2/§16.3: ワンタイムプレキーの再使用防止)。
        assert!(bob.prekeys.take_opk(1).is_none());
    }

    #[test]
    fn tampered_kika_message_fails() {
        let alice_device = DeviceKeys::generate(1000);
        let mut bob = make_bob();
        let (mut alice, kika_bytes) = Session::initiate(
            alice_device.ikx_secret(),
            alice_device.signing_key(),
            &bob.device.public_keys().ikx,
            &bob.bundle,
        )
        .unwrap();
        let first = alice.encrypt(b"hello").unwrap();
        let blob = InitialMessage::wrap(&kika_bytes, &first).unwrap();

        // KEM 暗号文を改ざん。暗黙拒否で SS が変わり、鍵不一致で復号失敗する。
        let (mut k, inner) = InitialMessage::unwrap(&blob).unwrap();
        let pos = k.len() / 2;
        k[pos] ^= 1;
        let forged = InitialMessage::wrap(&k, &inner).unwrap();

        let keys = bob_responder_keys(&mut bob, true);
        // 復号失敗か CBOR エラーになる。いずれにせよ平文は得られない。
        assert!(Session::respond(&keys, &forged).is_err());
    }
}

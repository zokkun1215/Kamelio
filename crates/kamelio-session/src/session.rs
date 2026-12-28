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
        if v.as_map().map(|m| m.len()) != Some(3) || v.get_uint("v") != Some(1) {
            return Err(SessionError::MalformedMessage("initial version"));
        }
        let kika = v
            .get_bytes("kika")
            .ok_or(SessionError::MalformedMessage("initial kika"))?;
        let inner = v
            .get_bytes("inner")
            .ok_or(SessionError::MalformedMessage("initial inner"))?;
        if Self::wrap(kika, inner)? != bytes {
            return Err(SessionError::MalformedMessage("non-canonical initial"));
        }
        Ok((kika.to_vec(), inner.to_vec()))
    }
}

/// 一様に近い無作為な 1 件(束の件数は小さいので剰余の偏りは無視できる)。
fn pick<T>(items: &[T]) -> Option<&T> {
    if items.is_empty() {
        return None;
    }
    let r = u64::from_le_bytes(kamelio_crypto::rng::random_bytes::<8>());
    items.get((r % items.len() as u64) as usize)
}

/// `RatchetedMessage` のエイリアス(通常メッセージは生バイト列)。
pub type RatchetedMessage = Vec<u8>;

impl Session {
    /// 開始側:検証済みプレキー束からセッションを開始する。
    ///
    /// OPK/PQOPK が束に含まれていれば、その中から無作為に 1 つずつ使う。
    /// 公開済みの束は受信側が補充して出し直すまで変わらないので、先頭に固定すると、
    /// 同じ束を取った 2 人目以降の開始側が消費済みの OPK を選び、受信側で
    /// `UnknownPrekey` になって初回メッセージが永久に読めなくなる。
    /// 返り値は `(セッション, KIKA メッセージ)`。KIKA メッセージは最初の
    /// 暗号メッセージとともに `InitialMessage::wrap` で包んで送る。
    pub fn initiate(
        alice_ik: &X25519StaticSecret,
        alice_signing: &kamelio_core::hybrid::HybridSigningKey,
        bob_ik_pub: &X25519PublicKey,
        bundle: &PrekeyBundle,
    ) -> SessionResult<(Session, Vec<u8>)> {
        let opk = pick(&bundle.opks).map(|(id, pk)| (*id, X25519PublicKey::from_bytes(*pk)));
        let pqopk = pick(&bundle.pqopks).map(|(id, ek)| (*id, ek.clone()));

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
    /// 返り値の検証鍵はトランスクリプト署名の検証に成功した送信端末の鍵で、
    /// セッション相手の身元束縛(端末リスト照合・制御メッセージ検証)に使う。
    pub fn respond(
        keys: &ResponderKeys,
        initial_blob: &[u8],
    ) -> SessionResult<(Session, Zeroizing<Vec<u8>>, Vec<u8>)> {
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
        let spk_reusable = X25519ReusableSecret::from_static(keys.spk);
        let ratchet = Ratchet::init_responder(out.shared_secret, spk_reusable, out.transcript.to_vec());
        let mut session = Session { ratchet };
        let pt = session.decrypt(&inner)?;
        Ok((session, pt, out.sender_verify_key))
    }

    /// セッション状態をエクスポートする(§15.7)。
    /// 秘密鍵素材を含むので Vault などの暗号化ストレージに保管すること。
    pub fn export(&self) -> SessionResult<Zeroizing<Vec<u8>>> {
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

    /// 処理済みメッセージの重複配送か(DH 計算なし)。
    pub fn is_stale_duplicate(&self, bytes: &[u8]) -> bool {
        self.ratchet.is_stale_duplicate(bytes)
    }

    /// メッセージのラチェット鍵がこのセッションで既知か(DH 計算なし)。
    pub fn knows_message_chain(&self, bytes: &[u8]) -> bool {
        self.ratchet.knows_message_chain(bytes)
    }

    /// 状態を変えずに既知チェーン宛てメッセージの AEAD 真正性を確認する。
    /// `Some(true)`=本物、`Some(false)`=偽造・破損、`None`=既知チェーン宛てでないか検証範囲外。
    pub fn probe_known_chain_message(&self, bytes: &[u8]) -> Option<bool> {
        self.ratchet.probe_known_chain_message(bytes)
    }

    /// 状態を変えずに既知チェーン宛てメッセージの AEAD 真正性を確認する(作業量予算つき)。
    pub fn probe_known_chain_message_with_budget(
        &self,
        bytes: &[u8],
        max_steps: u32,
    ) -> (Option<bool>, u32) {
        self.ratchet.probe_known_chain_message_with_budget(bytes, max_steps)
    }

    /// ラチェット付きメッセージとして形式が正しいか(復号はしない)。
    pub fn is_well_formed_message(bytes: &[u8]) -> bool {
        crate::ratchet::message_is_well_formed(bytes)
    }

    /// 事前認証の復号作業量の見積もり(チェーンステップ数)。
    pub fn decrypt_work(&self, bytes: &[u8]) -> Option<u32> {
        self.ratchet.decrypt_work(bytes)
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

    fn bob_responder_keys<'a>(bob: &'a mut Bob, kika_bytes: &[u8]) -> ResponderKeys<'a> {
        let msg = KikaInitialMessage::decode(kika_bytes).unwrap();
        let (opk, opk_public) = match msg.opk_id {
            Some(id) => {
                let opk = bob.prekeys.take_opk(id).expect("chosen opk exists");
                let opk_pub = opk.public_key().to_bytes();
                (Some(opk), Some(opk_pub))
            }
            None => (None, None),
        };
        let (pqopk, pqopk_encapsulation) = match msg.pqopk_id {
            Some(id) => {
                let pqopk = bob.prekeys.take_pqopk(id).expect("chosen pqopk exists");
                let pqopk_ek = pqopk.encapsulation_key().to_bytes();
                (Some(pqopk), Some(pqopk_ek))
            }
            None => (None, None),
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
    fn initiators_spread_over_one_time_prekeys() {
        let bob = make_bob();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let alice_device = DeviceKeys::generate(1000);
            let (_s, kika_bytes) = Session::initiate(
                alice_device.ikx_secret(),
                alice_device.signing_key(),
                &bob.device.public_keys().ikx,
                &bob.bundle,
            )
            .unwrap();
            seen.insert(KikaInitialMessage::decode(&kika_bytes).unwrap().opk_id);
        }
        // 束の OPK が 2 つなら、64 回でどちらも選ばれる(先頭固定なら 1 種類だけ)。
        assert_eq!(seen.len(), bob.bundle.opks.len().min(2));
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
        let keys = bob_responder_keys(&mut bob, &kika_bytes);
        let (mut bob_session, pt, sender_vk) = Session::respond(&keys, &blob).unwrap();
        assert_eq!(&pt[..], b"hello bob");
        // 応答側は送信者の検証鍵を取得できる(身分束縛の基礎)。
        assert_eq!(
            sender_vk,
            alice_device.signing_key().verifying_key().to_bytes()
        );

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

        let keys = bob_responder_keys(&mut bob, &kika_bytes);
        let (_bob_session, pt, _vk) = Session::respond(&keys, &blob).unwrap();
        assert_eq!(&pt[..], b"no opk");
    }

    #[test]
    fn opk_single_use_enforced() {
        let mut bob = make_bob();
        assert!(bob.prekeys.take_opk(1).is_some());
        // 二度目は取り出せない(§16.2/§16.3: ワンタイムプレキーの再使用防止)。
        assert!(bob.prekeys.take_opk(1).is_none());
    }

    /// 攻撃者が初期メッセージの送信端末鍵・署名を自分のものに差し替える。
    /// トランスクリプトは公開値だけで再計算できるので、署名自体は正当に作れる。
    fn substitute_sender(blob: &[u8], bob: &Bob, use_opk: bool, mallory: &kamelio_core::hybrid::HybridSigningKey) -> Vec<u8> {
        use crate::kika::Transcript;
        let (kika_bytes, inner) = InitialMessage::unwrap(blob).unwrap();
        let mut msg = KikaInitialMessage::decode(&kika_bytes).unwrap();
        let mallory_vk = mallory.verifying_key().to_bytes();
        let transcript = Transcript {
            ik_a: msg.ik_a,
            ik_b: bob.device.public_keys().ikx.to_bytes(),
            ek_a: msg.ek_a,
            spk_id: msg.spk_id,
            spk_pub: bob.bundle.spk_public,
            pqspk_id: msg.pqspk_id,
            pqspk_ek: bob.bundle.pqspk_encapsulation.clone(),
            opk: if use_opk {
                bob.bundle.opks.iter().find(|(id, _)| Some(*id) == msg.opk_id).map(|(id, pk)| (*id, *pk))
            } else {
                None
            },
            pqopk: if use_opk {
                bob.bundle
                    .pqopks
                    .iter()
                    .find(|(id, _)| Some(*id) == msg.pqopk_id)
                    .map(|(id, ek)| (*id, ek.clone()))
            } else {
                None
            },
            pqspk_ct: msg.pqspk_ct.clone(),
            pqopk_ct: msg.pqopk_ct.clone(),
            sender_vk: mallory_vk.clone(),
        };
        let th = transcript.hash().unwrap();
        let sig = mallory.sign("kamelio-kika-transcript-v1", &th).unwrap();
        msg.sender_verify_key = mallory_vk;
        msg.sender_signature = sig.to_bytes();
        InitialMessage::wrap(&msg.encode().unwrap(), &inner).unwrap()
    }

    #[test]
    fn substituted_sender_key_is_rejected_uks() {
        // UKS 回帰テスト: 経路上の攻撃者が sender_vk/sender_sig を自分の鍵に
        // 差し替えても、応答側は攻撃者の鍵をセッション相手として受理しない。
        // (v1 では署名検証が通り、攻撃者の鍵が session_vks に束縛された。)
        let alice_device = DeviceKeys::generate(1000);
        let mallory = kamelio_core::hybrid::HybridSigningKey::generate();
        for use_opk in [true, false] {
            let mut bob = make_bob();
            if !use_opk {
                bob.bundle.opks.clear();
                bob.bundle.pqopks.clear();
            }
            let (mut alice, kika_bytes) = Session::initiate(
                alice_device.ikx_secret(),
                alice_device.signing_key(),
                &bob.device.public_keys().ikx,
                &bob.bundle,
            )
            .unwrap();
            let first = alice.encrypt(b"from alice").unwrap();
            let blob = InitialMessage::wrap(&kika_bytes, &first).unwrap();
            let forged = substitute_sender(&blob, &bob, use_opk, &mallory);

            let keys = bob_responder_keys(&mut bob, &kika_bytes);
            assert!(
                Session::respond(&keys, &forged).is_err(),
                "substituted sender key must not establish a session (opk={use_opk})"
            );
            // 正規のメッセージは同じ鍵で受理され、正しい送信者鍵が束縛される。
            let (_s, pt, vk) = Session::respond(&keys, &blob).unwrap();
            assert_eq!(&pt[..], b"from alice");
            assert_eq!(vk, alice_device.signing_key().verifying_key().to_bytes());
        }
    }

    #[test]
    fn one_sided_signature_tampering_rejected() {
        // AND モード: Ed25519 部分だけ・ML-DSA 部分だけの改ざんでも拒否される。
        let alice_device = DeviceKeys::generate(1000);
        let mut bob = make_bob();
        let (mut alice, kika_bytes) = Session::initiate(
            alice_device.ikx_secret(),
            alice_device.signing_key(),
            &bob.device.public_keys().ikx,
            &bob.bundle,
        )
        .unwrap();
        let first = alice.encrypt(b"x").unwrap();
        let keys = bob_responder_keys(&mut bob, &kika_bytes);
        for offset in [0usize, 64 + 100] {
            let mut msg = KikaInitialMessage::decode(&kika_bytes).unwrap();
            msg.sender_signature[offset] ^= 1;
            let blob = InitialMessage::wrap(&msg.encode().unwrap(), &first).unwrap();
            assert!(Session::respond(&keys, &blob).is_err(), "offset {offset}");
        }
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

        let keys = bob_responder_keys(&mut bob, &kika_bytes);
        // 復号失敗か CBOR エラーになる。いずれにせよ平文は得られない。
        assert!(Session::respond(&keys, &forged).is_err());
    }
}

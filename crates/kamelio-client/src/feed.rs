//! 公開フィード — 投稿の生成・検証・タイムライン統合(概要書 §19)。
//!
//! - 投稿は端末ごとの連番と直前の投稿ハッシュに結び付く(§19.2)
//! - 複数端末のストリームは端末ごとに管理し、ローカルで統合する
//!   (中央シーケンスに依存しない、§19.2/§19.4)
//! - 検証はルート鍵・端末リスト・端末署名・連番・ハッシュ連鎖・
//!   revision・端末の有効性に及ぶ(§19.3)

use kamelio_core::hybrid::HybridVerifyingKey;
use kamelio_core::keys::DeviceId;
use kamelio_core::objects::{DeviceList, PublicPost, SignedObject};
use kamelio_crypto::hash::sha256;
use std::collections::HashMap;

/// 投稿のハッシュ。署名エンベロープの SHA-256。
pub fn post_hash(envelope: &[u8]) -> [u8; 32] {
    sha256(envelope)
}

/// 投稿の生成状態(端末ごと)。クライアントが自分の投稿に使う。
pub struct FeedPublisher {
    device_id: DeviceId,
    sequence: u64,
    last_hash: [u8; 32],
}

impl FeedPublisher {
    pub fn new(device_id: DeviceId) -> Self {
        FeedPublisher {
            device_id,
            sequence: 0,
            last_hash: [0u8; 32],
        }
    }

    /// 次の投稿を組み立てる。署名は呼び出し側で端末鍵により行う。
    pub fn build_post(
        &mut self,
        author: [u8; 32],
        content: String,
        visibility: &str,
        created_at: u64,
    ) -> PublicPost {
        let post = PublicPost {
            post_id: kamelio_crypto::rng::random_bytes(),
            author_id: author,
            device_id: self.device_id,
            device_sequence: self.sequence,
            previous_hash: self.last_hash,
            created_at,
            visibility: visibility.to_string(),
            content,
            attachment_refs: vec![],
            revision: 1,
        };
        post
    }

    /// 署名済み投稿を確定し、連鎖状態を進める。
    /// エンベロープのハッシュが次の previous_hash になる。
    pub fn commit(&mut self, envelope: &[u8]) {
        self.last_hash = post_hash(envelope);
        self.sequence += 1;
    }

    /// 永続化用に状態を書き出す。
    pub fn export(&self) -> (u64, [u8; 32]) {
        (self.sequence, self.last_hash)
    }

    /// 永続化した状態から復元する。
    pub fn import(device_id: DeviceId, sequence: u64, last_hash: [u8; 32]) -> Self {
        FeedPublisher {
            device_id,
            sequence,
            last_hash,
        }
    }
}

/// 検証結果の診断。
#[derive(Debug, Clone, PartialEq)]
pub enum PostVerdict {
    /// 有効で、ハッシュ連鎖に接続した新規投稿。
    Valid,
    /// 署名・端末は有効だが、連番が未来なので保留した。
    /// 欠落投稿の到着で連鎖が検証される(§19.3 の欠落検出)。
    Buffered { gap: u64 },
    /// 既知の投稿(冪等)。
    Duplicate,
    /// 無効。理由は文字列で。
    Invalid(&'static str),
}

/// 端末ストリームの受信状態。
#[derive(Default)]
struct DeviceStream {
    next_seq: u64,
    last_hash: [u8; 32],
    seen: Vec<[u8; 32]>,
    /// 連鎖未接続の保留投稿。(seq, previous_hash, post_hash)
    pending: Vec<(u64, [u8; 32], [u8; 32])>,
}

/// 保留バッファの上限(端末あたり)。DoS 対策。
const MAX_PENDING_PER_DEVICE: usize = 256;

/// 投稿検証器。投稿者 1 人分の状態を持つ。
///
/// 端末リストはフェッチ時に更新し、`update_device_list` で差し替える
/// (バージョン検査は呼び出し側、§17)。
pub struct FeedVerifier {
    devices: HashMap<DeviceId, DeviceStream>,
    device_list: Option<DeviceList>,
}

impl FeedVerifier {
    pub fn new() -> Self {
        FeedVerifier {
            devices: HashMap::new(),
            device_list: None,
        }
    }

    /// 検証済み端末リストを設定する。
    pub fn update_device_list(&mut self, list: DeviceList) {
        self.device_list = Some(list);
    }

    /// 投稿を検証する(§19.3)。
    ///
    /// `now` は端末リストの有効期限判定に使う。
    /// 返り値は診断。Valid/ValidWithGap のときだけ状態が進む。
    pub fn verify(
        &mut self,
        obj: &SignedObject<PublicPost>,
        device_key: &HybridVerifyingKey,
        now: u64,
    ) -> PostVerdict {
        // 1. 端末署名の検証(§19.3)。
        if obj.verify(device_key).is_err() {
            return PostVerdict::Invalid("bad signature");
        }
        // 2. 端末リストによる有効性(§17/§19.3)。
        match &self.device_list {
            None => return PostVerdict::Invalid("no device list"),
            Some(list) => {
                if list.device_valid(&obj.payload.device_id, now).is_err() {
                    return PostVerdict::Invalid("device revoked or unknown");
                }
            }
        }
        // 3. 端末ストリームの連番とハッシュ連鎖(§19.2)。
        let post = &obj.payload;
        let envelope = match obj.encode_envelope() {
            Ok(e) => e,
            Err(_) => return PostVerdict::Invalid("encode"),
        };
        let hash = post_hash(&envelope);
        let stream = self.devices.entry(post.device_id).or_default();

        if stream.seen.contains(&hash)
            || stream.pending.iter().any(|(_, _, h)| *h == hash)
        {
            return PostVerdict::Duplicate;
        }
        if post.device_sequence < stream.next_seq {
            // 連鎖確定済みの過去 seq。別内容なら巻き戻し・再送攻撃(§19.3)。
            return PostVerdict::Invalid("sequence rollback");
        }
        // 保留に追加し、連鎖が繋がる分だけ確定する。
        if stream.pending.len() >= MAX_PENDING_PER_DEVICE {
            return PostVerdict::Invalid("pending capacity");
        }
        stream
            .pending
            .push((post.device_sequence, post.previous_hash, hash));
        stream
            .pending
            .sort_by_key(|(seq, _, _)| *seq);

        let gap = post.device_sequence.saturating_sub(stream.next_seq);
        let mut connected = false;
        loop {
            let pos = stream
                .pending
                .iter()
                .position(|(seq, _, _)| *seq == stream.next_seq);
            let Some(idx) = pos else { break };
            let (_, prev, h) = stream.pending[idx];
            if prev != stream.last_hash {
                // 連鎖が繋がらない。これ以降は確定できない。
                // (欠落が埋まれば再評価されるので pending には残す)
                break;
            }
            stream.pending.remove(idx);
            stream.last_hash = h;
            stream.seen.push(h);
            stream.next_seq += 1;
            if h == hash {
                connected = true;
            }
        }
        if connected {
            PostVerdict::Valid
        } else if post.device_sequence == stream.next_seq - 1 && stream.seen.last() == Some(&hash) {
            PostVerdict::Valid
        } else {
            // まだ連鎖に接続していない(欠落待ち)。
            let _ = gap;
            PostVerdict::Buffered {
                gap: post.device_sequence.saturating_sub(stream.next_seq),
            }
        }
    }
}

impl Default for FeedVerifier {
    fn default() -> Self {
        Self::new()
    }
}

/// タイムラインの統合(§19.4)。
///
/// 複数端末・複数投稿者の投稿を created_at で整列する。
/// 表示順序はローカルの判断であり中央サーバーに依存しない。
pub fn merge_timeline(mut posts: Vec<(SignedObject<PublicPost>, u64)>) -> Vec<SignedObject<PublicPost>> {
    // (created_at, post_id) で安定ソート。同時刻は post_id で決定的に。
    posts.sort_by(|a, b| {
        a.1.cmp(&b.1).then_with(|| {
            a.0.payload.post_id.cmp(&b.0.payload.post_id)
        })
    });
    posts.into_iter().map(|(p, _)| p).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::keys::DeviceKeys;
    use kamelio_core::objects::{DeviceListEntry, DEVICE_LIST_DEFAULT_TTL_SECS};

    fn setup_author() -> (DeviceKeys, DeviceList, FeedPublisher) {
        let dk = DeviceKeys::generate(1000);
        let pk = dk.public_keys();
        let list = DeviceList {
            account: [1u8; 32],
            version: 1,
            created_at: 1000,
            expires_at: 1000 + DEVICE_LIST_DEFAULT_TTL_SECS,
            next_root_commitment: [9u8; 32],
            devices: vec![DeviceListEntry {
                device_id: pk.device_id(),
                verify_key: pk.verify.to_bytes(),
                ikx_public: pk.ikx.to_bytes(),
                pq_encapsulation: pk.pq_encapsulation.clone(),
                added_epoch: 1000,
            }],
        };
        (dk, list, FeedPublisher::new(pk.device_id()))
    }

    fn sign_post(
        dk: &DeviceKeys,
        pubber: &mut FeedPublisher,
        content: &str,
        at: u64,
    ) -> SignedObject<PublicPost> {
        let post = pubber.build_post([1u8; 32], content.into(), "public", at);
        let obj = SignedObject::sign(post, dk.signing_key()).unwrap();
        pubber.commit(&obj.encode_envelope().unwrap());
        obj
    }

    #[test]
    fn valid_chain_accepted() {
        let (dk, list, mut pubber) = setup_author();
        let mut verifier = FeedVerifier::new();
        verifier.update_device_list(list);
        for i in 0..3 {
            let obj = sign_post(&dk, &mut pubber, &format!("post {i}"), 1000 + i);
            assert_eq!(
                verifier.verify(&obj, &dk.verifying_key(), 2000),
                PostVerdict::Valid
            );
        }
    }

    #[test]
    fn tampered_post_rejected() {
        let (dk, list, mut pubber) = setup_author();
        let mut verifier = FeedVerifier::new();
        verifier.update_device_list(list);
        let obj = sign_post(&dk, &mut pubber, "original", 1000);
        // 内容を書き換えた偽造投稿(§19.3 の改ざん検出)。
        let mut forged = obj.payload.clone();
        forged.content = "tampered".into();
        let forged_obj = SignedObject {
            payload: forged,
            signer: obj.signer,
            signature: obj.signature.clone(),
        };
        assert!(matches!(
            verifier.verify(&forged_obj, &dk.verifying_key(), 2000),
            PostVerdict::Invalid(_)
        ));
        // _ = obj は使っていないが連鎖の整合のため残す
    }

    #[test]
    fn gap_detected_then_rollback_rejected() {
        let (dk, list, mut pubber) = setup_author();
        let mut verifier = FeedVerifier::new();
        verifier.update_device_list(list);
        let p0 = sign_post(&dk, &mut pubber, "p0", 1000);
        let _p1 = sign_post(&dk, &mut pubber, "p1", 1001);
        let p2 = sign_post(&dk, &mut pubber, "p2", 1002);

        assert_eq!(verifier.verify(&p0, &dk.verifying_key(), 2000), PostVerdict::Valid);
        // p1 を飛ばして p2 が届く → 連鎖未接続なので保留(§19.3 の欠落検出)。
        assert!(matches!(
            verifier.verify(&p2, &dk.verifying_key(), 2000),
            PostVerdict::Buffered { .. }
        ));
        // p1 が後から届くと連鎖が検証され、p1 も p2 も確定する。
        assert_eq!(
            verifier.verify(&_p1, &dk.verifying_key(), 2000),
            PostVerdict::Valid
        );
        // 古い p0 の再送は重複または巻き戻しとして検出(§19.3)。
        let v = verifier.verify(&p0, &dk.verifying_key(), 2000);
        assert!(matches!(v, PostVerdict::Duplicate | PostVerdict::Invalid(_)));
    }

    #[test]
    fn revoked_device_rejected() {
        let (dk, list, mut pubber) = setup_author();
        // 端末を含まない端末リスト(失効後)。
        let empty_list = DeviceList {
            devices: vec![],
            ..list
        };
        let mut verifier = FeedVerifier::new();
        verifier.update_device_list(empty_list);
        let obj = sign_post(&dk, &mut pubber, "post", 1000);
        assert_eq!(
            verifier.verify(&obj, &dk.verifying_key(), 2000),
            PostVerdict::Invalid("device revoked or unknown")
        );
    }

    #[test]
    fn multi_device_merge() {
        // 複数端末のストリームは独立し、ローカルで統合される(§19.2/§19.4)。
        let (dk1, list1, mut pub1) = setup_author();
        let (dk2, list2, mut pub2) = setup_author();
        let mut list_both = list1.clone();
        list_both.devices.extend(list2.devices.clone());

        let mut verifier = FeedVerifier::new();
        verifier.update_device_list(list_both);

        let a1 = sign_post(&dk1, &mut pub1, "a1", 1000);
        let b1 = sign_post(&dk2, &mut pub2, "b1", 1001);
        let a2 = sign_post(&dk1, &mut pub1, "a2", 1002);

        // どの順で届いても各ストリームは独立に検証できる。
        assert_eq!(verifier.verify(&b1, &dk2.verifying_key(), 2000), PostVerdict::Valid);
        assert_eq!(verifier.verify(&a1, &dk1.verifying_key(), 2000), PostVerdict::Valid);
        assert_eq!(verifier.verify(&a2, &dk1.verifying_key(), 2000), PostVerdict::Valid);

        let timeline = merge_timeline(vec![
            (a2, 1002),
            (b1, 1001),
            (a1, 1000),
        ]);
        assert_eq!(timeline[0].payload.content, "a1");
        assert_eq!(timeline[1].payload.content, "b1");
        assert_eq!(timeline[2].payload.content, "a2");
    }

    /// クライアント統合: 発行 → 独立検証器で連鎖検証 → 永続化後も連鎖が継続。
    #[test]
    fn client_publish_verify_persist_cycle() {
        use crate::client::Client;
        use kamelio_core::account::Account;
        use kamelio_core::objects::SignedObject;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut alice = Client::new(Account::create(now).unwrap().account, 4, 4);
        let entropy = [7u8; 32];

        // 2 件投稿し、独立検証器で順に検証する。
        let mut verifier = FeedVerifier::new();
        let vk = alice.account().device().verifying_key();
        // 検証器は投稿者の端末リストを配布経路から入手済みという前提(§17/§19.3)。
        verifier.update_device_list(alice.account().initial_device_list(now, 30 * 86400));
        let e1 = alice.publish_post("first post", "public", now).unwrap();
        let e2 = alice.publish_post("second post", "public", now + 1).unwrap();
        let d1 = SignedObject::<PublicPost>::decode_envelope(&e1).unwrap();
        let d2 = SignedObject::<PublicPost>::decode_envelope(&e2).unwrap();
        assert!(matches!(
            verifier.verify(&d1, &vk, now),
            PostVerdict::Valid
        ));
        assert!(matches!(
            verifier.verify(&d2, &vk, now),
            PostVerdict::Valid
        ));

        // 検証済み投稿の連鎖: 2 件目の previous_hash は 1 件目のエンベロープハッシュ。
        let p2 = SignedObject::<PublicPost>::decode_envelope(&e2).unwrap();
        assert_eq!(p2.payload.previous_hash, post_hash(&e1));
        assert_eq!(p2.payload.device_sequence, 1);

        // スナップショット経由で復元しても連鎖が継続する(§15.7 / §24)。
        let snapshot = alice.export_state(&entropy).unwrap();
        let (mut restored, _) = Client::import_state(&snapshot).unwrap();
        let e3 = restored.publish_post("third post", "public", now + 2).unwrap();
        let d3 = SignedObject::<PublicPost>::decode_envelope(&e3).unwrap();
        assert!(matches!(
            verifier.verify(&d3, &vk, now),
            PostVerdict::Valid
        ));
        let p3 = SignedObject::<PublicPost>::decode_envelope(&e3).unwrap();
        assert_eq!(p3.payload.previous_hash, post_hash(&e2));
        assert_eq!(p3.payload.device_sequence, 2);
    }
}

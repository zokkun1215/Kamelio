//! 署名オブジェクト(概要書 §12.6 / §17 / §19.2)。
//!
//! 署名対象は種類ラベルを前置したうえで Deterministic CBOR に対して行う。
//! エンベロープは単一の CBOR ドキュメント:
//!
//! ```text
//! { "v": 1, "suite": 1, "signer": bytes(32), "sig": bytes, "body": {...} }
//! ```
//!
//! 署名入力は `label || 0x00 || encode(body)`。
//! 決定的エンコードなので、デコードした body を再エンコードすると
//! 署名時と同一のバイト列が得られ、検証が成立する。
//!
//! 版管理(§17): version の巻き戻し拒否・同一 version の内容相違検出を提供する。

use crate::error::{CoreError, CoreResult};
use crate::hybrid::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use crate::labels;
use crate::suite::{CryptoSuite, SUITE_V1_ID};
use kamelio_cbor::Value;

const ENVELOPE_VERSION: u64 = 1;

/// 署名オブジェクトの本体が実装すべきトレイト。
pub trait SignedPayload: Sized {
    /// 種類ラベル(§12.6)。
    const LABEL: &'static str;
    /// 本体を CBOR 値にエンコードする。
    fn encode_body(&self) -> CoreResult<Value>;
    /// CBOR 値から本体をデコードする。
    fn decode_body(v: &Value) -> CoreResult<Self>;
    /// 単調増加 version(§17)。
    fn version(&self) -> u64;
}

/// 署名済みオブジェクトのエンベロープ。
#[derive(Clone)]
pub struct SignedObject<P> {
    pub payload: P,
    pub signer: [u8; 32],
    pub signature: HybridSignature,
}

/// オブジェクトの署名入力を作る。
fn signing_bytes<P: SignedPayload>(payload: &P) -> CoreResult<Vec<u8>> {
    let body = payload.encode_body()?;
    Ok(kamelio_cbor::encode(&body)?)
}

impl<P: SignedPayload> SignedObject<P> {
    /// 署名して作成する。
    pub fn sign(payload: P, key: &HybridSigningKey) -> CoreResult<Self> {
        let body_bytes = signing_bytes(&payload)?;
        let signature = key.sign(P::LABEL, &body_bytes)?;
        Ok(SignedObject {
            payload,
            signer: key.verifying_key().key_id(),
            signature,
        })
    }

    /// 署名を検証する。signer の key_id と検証鍵の一致も確認する。
    pub fn verify(&self, vk: &HybridVerifyingKey) -> CoreResult<()> {
        if vk.key_id() != self.signer {
            return Err(CoreError::InvalidSignatureChain);
        }
        let body_bytes = signing_bytes(&self.payload)?;
        vk.verify(P::LABEL, &body_bytes, &self.signature)
    }

    /// ワイヤ形式(単一 CBOR)にエンコードする。
    pub fn encode_envelope(&self) -> CoreResult<Vec<u8>> {
        let env = Value::map(vec![
            ("v", Value::Uint(ENVELOPE_VERSION)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            ("signer", Value::bytes(self.signer.to_vec())),
            ("sig", Value::bytes(self.signature.to_bytes())),
            ("body", self.payload.encode_body()?),
        ]);
        Ok(kamelio_cbor::encode(&env)?)
    }

    /// ワイヤ形式からデコードする。形式不正・スイート不一致は拒否。
    /// 署名の検証は別途 `verify` を呼ぶこと(検証鍵が必要なため)。
    pub fn decode_envelope(bytes: &[u8]) -> CoreResult<Self> {
        let v = kamelio_cbor::decode(bytes)?;
        if v.as_map().map(|m| m.len()) != Some(5) {
            return Err(CoreError::MalformedObject("envelope fields"));
        }
        if v.get_uint("v") != Some(ENVELOPE_VERSION) {
            return Err(CoreError::MalformedObject("envelope version"));
        }
        let suite = v
            .get_uint("suite")
            .ok_or(CoreError::MalformedObject("envelope suite"))?;
        // u16 への暗黙切詰で別 ID が V1 に化けないよう、範囲外は拒否する。
        let suite = u16::try_from(suite).map_err(|_| CoreError::SuiteMismatch)?;
        if CryptoSuite::from_id(suite) != Some(CryptoSuite::V1) {
            return Err(CoreError::SuiteMismatch);
        }
        let signer_bytes = v
            .get_bytes("signer")
            .ok_or(CoreError::MalformedObject("envelope signer"))?;
        if signer_bytes.len() != 32 {
            return Err(CoreError::MalformedObject("envelope signer length"));
        }
        let mut signer = [0u8; 32];
        signer.copy_from_slice(signer_bytes);
        let sig_bytes = v
            .get_bytes("sig")
            .ok_or(CoreError::MalformedObject("envelope sig"))?;
        let signature = HybridSignature::from_bytes(sig_bytes)?;
        let body = v
            .get("body")
            .ok_or(CoreError::MalformedObject("envelope body"))?;
        let payload = P::decode_body(body)?;
        Ok(SignedObject {
            payload,
            signer,
            signature,
        })
    }
}

/// §17 の版検査。
///
/// - 受信 version が受理済みより古ければ巻き戻しとして拒否
/// - 同じ version で内容(ハッシュ)が異なれば競合として警告
/// - それ以外は受理
pub fn check_version(
    current: Option<(u64, [u8; 32])>,
    received_version: u64,
    received_hash: [u8; 32],
) -> CoreResult<()> {
    if let Some((cur_v, cur_hash)) = current {
        if received_version < cur_v {
            return Err(CoreError::VersionRollback {
                current: cur_v,
                received: received_version,
            });
        }
        if received_version == cur_v && cur_hash != received_hash {
            return Err(CoreError::VersionConflict(cur_v));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 端末リスト(§17: 有効期限の既定は 14 日)
// ---------------------------------------------------------------------------

/// 端末リストの有効期間の既定値(秒)。§17: 初期設定では 14 日。
pub const DEVICE_LIST_DEFAULT_TTL_SECS: u64 = 14 * 24 * 60 * 60;

/// 端末リストの 1 エントリ。
#[derive(Clone)]
pub struct DeviceListEntry {
    pub device_id: crate::keys::DeviceId,
    pub verify_key: Vec<u8>,
    pub ikx_public: [u8; 32],
    pub pq_encapsulation: Vec<u8>,
    pub added_epoch: u64,
}

/// 端末リスト。ルート鍵で署名される(§13.2)。
#[derive(Clone)]
pub struct DeviceList {
    pub account: crate::keys::AccountId,
    pub version: u64,
    pub created_at: u64,
    pub expires_at: u64,
    /// 次期ルート鍵コミットメント(§13.3)。
    pub next_root_commitment: [u8; 32],
    pub devices: Vec<DeviceListEntry>,
}

fn entry_to_cbor(e: &DeviceListEntry) -> Value {
    Value::map(vec![
        ("device_id", Value::bytes(e.device_id.to_vec())),
        ("verify_key", Value::bytes(e.verify_key.clone())),
        ("ikx", Value::bytes(e.ikx_public.to_vec())),
        ("pq", Value::bytes(e.pq_encapsulation.clone())),
        ("added", Value::Uint(e.added_epoch)),
    ])
}

impl SignedPayload for DeviceList {
    const LABEL: &'static str = labels::LABEL_DEVICE_LIST;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("account", Value::bytes(self.account.to_vec())),
            ("version", Value::Uint(self.version)),
            ("created_at", Value::Uint(self.created_at)),
            ("expires_at", Value::Uint(self.expires_at)),
            (
                "next_root",
                Value::bytes(self.next_root_commitment.to_vec()),
            ),
            (
                "devices",
                Value::Array(self.devices.iter().map(entry_to_cbor).collect()),
            ),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        if v.as_map().map(|m| m.len()) != Some(6) {
            return Err(CoreError::MalformedObject("device list fields"));
        }
        let need = |k: &str| v.get(k).ok_or(CoreError::MalformedObject("device list field"));
        let account_bytes = need("account")?
            .as_bytes()
            .ok_or(CoreError::MalformedObject("device list account"))?;
        if account_bytes.len() != 32 {
            return Err(CoreError::MalformedObject("device list account len"));
        }
        let mut account = [0u8; 32];
        account.copy_from_slice(account_bytes);
        let nr = need("next_root")?
            .as_bytes()
            .ok_or(CoreError::MalformedObject("device list next_root"))?;
        if nr.len() != 32 {
            return Err(CoreError::MalformedObject("device list next_root len"));
        }
        let mut next_root = [0u8; 32];
        next_root.copy_from_slice(nr);
        let devices = need("devices")?
            .as_array()
            .ok_or(CoreError::MalformedObject("device list devices"))?
            .iter()
            .map(|d| {
                if d.as_map().map(|m| m.len()) != Some(5) {
                    return Err(CoreError::MalformedObject("entry fields"));
                }
                let id = d
                    .get_bytes("device_id")
                    .ok_or(CoreError::MalformedObject("entry device_id"))?;
                if id.len() != 16 {
                    return Err(CoreError::MalformedObject("entry device_id len"));
                }
                let mut device_id = [0u8; 16];
                device_id.copy_from_slice(id);
                let vk_bytes = d
                    .get_bytes("verify_key")
                    .ok_or(CoreError::MalformedObject("entry verify_key"))?;
                let parsed_vk = HybridVerifyingKey::from_bytes(vk_bytes)
                    .map_err(|_| CoreError::MalformedObject("entry verify_key"))?;
                if crate::keys::device_id_of(&parsed_vk) != device_id {
                    return Err(CoreError::MalformedObject("entry device_id mismatch"));
                }
                let ikx = d
                    .get_bytes("ikx")
                    .ok_or(CoreError::MalformedObject("entry ikx"))?;
                if ikx.len() != 32 {
                    return Err(CoreError::MalformedObject("entry ikx len"));
                }
                let mut ikx_public = [0u8; 32];
                ikx_public.copy_from_slice(ikx);
                let pq = d
                    .get_bytes("pq")
                    .ok_or(CoreError::MalformedObject("entry pq"))?;
                if pq.len() != kamelio_crypto::mlkem::EK_LEN {
                    return Err(CoreError::MalformedObject("entry pq len"));
                }
                Ok(DeviceListEntry {
                    device_id,
                    verify_key: vk_bytes.to_vec(),
                    ikx_public,
                    pq_encapsulation: pq.to_vec(),
                    added_epoch: d
                        .get_uint("added")
                        .ok_or(CoreError::MalformedObject("entry added"))?,
                })
            })
            .collect::<CoreResult<Vec<_>>>()?;
        Ok(DeviceList {
            account,
            version: need("version")?
                .as_uint()
                .ok_or(CoreError::MalformedObject("device list version"))?,
            created_at: need("created_at")?
                .as_uint()
                .ok_or(CoreError::MalformedObject("device list created_at"))?,
            expires_at: need("expires_at")?
                .as_uint()
                .ok_or(CoreError::MalformedObject("device list expires_at"))?,
            next_root_commitment: next_root,
            devices,
        })
    }

    fn version(&self) -> u64 {
        self.version
    }
}

impl DeviceList {
    /// 端末がリストに含まれ、期限も有効か確認する(§17)。
    pub fn device_valid(&self, device_id: &crate::keys::DeviceId, now: u64) -> CoreResult<()> {
        if now >= self.expires_at {
            return Err(CoreError::Expired);
        }
        if !self.devices.iter().any(|d| &d.device_id == device_id) {
            return Err(CoreError::DeviceRevokedOrUnknown);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 公開投稿(§19.2)
// ---------------------------------------------------------------------------

/// 公開投稿。端末鍵で署名され、端末ごとの連番とハッシュ連鎖を持つ。
#[derive(Clone)]
pub struct PublicPost {
    pub post_id: [u8; 32],
    pub author_id: [u8; 32],
    pub device_id: crate::keys::DeviceId,
    pub device_sequence: u64,
    pub previous_hash: [u8; 32],
    pub created_at: u64,
    /// "public" / "followers" / "private" など。
    pub visibility: String,
    pub content: String,
    /// 添付参照(暗号文の保管場所と鍵参照)。§21。
    pub attachment_refs: Vec<String>,
    pub revision: u64,
}

impl SignedPayload for PublicPost {
    const LABEL: &'static str = labels::LABEL_PUBLIC_POST;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("post_id", Value::bytes(self.post_id.to_vec())),
            ("author", Value::bytes(self.author_id.to_vec())),
            ("device", Value::bytes(self.device_id.to_vec())),
            ("seq", Value::Uint(self.device_sequence)),
            ("prev", Value::bytes(self.previous_hash.to_vec())),
            ("created_at", Value::Uint(self.created_at)),
            ("visibility", Value::text(self.visibility.clone())),
            ("content", Value::text(self.content.clone())),
            (
                "attachments",
                Value::Array(
                    self.attachment_refs
                        .iter()
                        .map(|r| Value::text(r.clone()))
                        .collect(),
                ),
            ),
            ("revision", Value::Uint(self.revision)),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        if v.as_map().map(|m| m.len()) != Some(10) {
            return Err(CoreError::MalformedObject("post fields"));
        }
        let b32 = |k: &str| -> CoreResult<[u8; 32]> {
            let x = v
                .get_bytes(k)
                .ok_or(CoreError::MalformedObject("post field"))?;
            if x.len() != 32 {
                return Err(CoreError::MalformedObject("post field len"));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(x);
            Ok(out)
        };
        let dev = v
            .get_bytes("device")
            .ok_or(CoreError::MalformedObject("post device"))?;
        if dev.len() != 16 {
            return Err(CoreError::MalformedObject("post device len"));
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(dev);
        Ok(PublicPost {
            post_id: b32("post_id")?,
            author_id: b32("author")?,
            device_id,
            device_sequence: v
                .get_uint("seq")
                .ok_or(CoreError::MalformedObject("post seq"))?,
            previous_hash: b32("prev")?,
            created_at: v
                .get_uint("created_at")
                .ok_or(CoreError::MalformedObject("post created_at"))?,
            visibility: v
                .get_text("visibility")
                .ok_or(CoreError::MalformedObject("post visibility"))?
                .to_string(),
            content: v
                .get_text("content")
                .ok_or(CoreError::MalformedObject("post content"))?
                .to_string(),
            attachment_refs: v
                .get("attachments")
                .and_then(|a| a.as_array())
                .ok_or(CoreError::MalformedObject("post attachments"))?
                .iter()
                .map(|r| {
                    r.as_text()
                        .map(|s| s.to_string())
                        .ok_or(CoreError::MalformedObject("post attachment ref"))
                })
                .collect::<CoreResult<Vec<_>>>()?,
            revision: v
                .get_uint("revision")
                .ok_or(CoreError::MalformedObject("post revision"))?,
        })
    }

    fn version(&self) -> u64 {
        self.revision
    }
}

// ---------------------------------------------------------------------------
// ルート鍵ローテーション(§13.3)
// ---------------------------------------------------------------------------

/// ルート鍵ローテーション。
///
/// 旧ルート鍵で署名し、事前コミットされた次期ルート鍵への移行を証明する。
/// 検証者は `new_root_key` の key_id が旧端末リスト等の
/// `next_root_commitment` と一致することを確認する。
#[derive(Clone)]
pub struct KeyRotation {
    pub account: crate::keys::AccountId,
    pub version: u64,
    pub created_at: u64,
    /// 旧ルート検証鍵(エンコード列)。
    pub old_root_key: Vec<u8>,
    /// 新ルート検証鍵(エンコード列)。旧コミットメントと照合される。
    pub new_root_key: Vec<u8>,
    /// 新しい次期ルート鍵コミットメント。
    pub new_next_commitment: [u8; 32],
}

impl SignedPayload for KeyRotation {
    const LABEL: &'static str = labels::LABEL_KEY_ROTATION;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("account", Value::bytes(self.account.to_vec())),
            ("version", Value::Uint(self.version)),
            ("created_at", Value::Uint(self.created_at)),
            ("old_root", Value::bytes(self.old_root_key.clone())),
            ("new_root", Value::bytes(self.new_root_key.clone())),
            (
                "new_next",
                Value::bytes(self.new_next_commitment.to_vec()),
            ),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        if v.as_map().map(|m| m.len()) != Some(6) {
            return Err(CoreError::MalformedObject("rotation fields"));
        }
        let need_bytes = |k: &str| -> CoreResult<Vec<u8>> {
            Ok(v.get_bytes(k)
                .ok_or(CoreError::MalformedObject("rotation field"))?
                .to_vec())
        };
        let account = need_bytes("account")?;
        if account.len() != 32 {
            return Err(CoreError::MalformedObject("rotation account len"));
        }
        let mut account_id = [0u8; 32];
        account_id.copy_from_slice(&account);
        let nn = need_bytes("new_next")?;
        if nn.len() != 32 {
            return Err(CoreError::MalformedObject("rotation new_next len"));
        }
        let mut new_next = [0u8; 32];
        new_next.copy_from_slice(&nn);
        Ok(KeyRotation {
            account: account_id,
            version: v
                .get_uint("version")
                .ok_or(CoreError::MalformedObject("rotation version"))?,
            created_at: v
                .get_uint("created_at")
                .ok_or(CoreError::MalformedObject("rotation created_at"))?,
            old_root_key: need_bytes("old_root")?,
            new_root_key: need_bytes("new_root")?,
            new_next_commitment: new_next,
        })
    }

    fn version(&self) -> u64 {
        self.version
    }
}


// ---------------------------------------------------------------------------
// プロフィール(§19.1 / §7.2: 預け先情報を含む)
// ---------------------------------------------------------------------------

/// 配送先(預け先)。預け先ごとに配送用識別子を分離する(§7.2)。
#[derive(Clone, PartialEq, Debug)]
pub struct Destination {
    /// 預け先ノードの識別子。
    pub node_id: Vec<u8>,
    /// この預け先でのメールボックス識別子(端末・預け先ごとに分離)。
    pub mailbox_id: Vec<u8>,
    /// 対象端末(配送用識別子の分離のため端末ごとに異なる)。
    pub device_id: crate::keys::DeviceId,
}

/// 署名済みプロフィール。ルート鍵で署名する(§13.2)。
#[derive(Clone)]
pub struct Profile {
    pub account: crate::keys::AccountId,
    pub version: u64,
    pub created_at: u64,
    pub display_name: String,
    pub bio: String,
    /// アバター画像の参照(暗号化添付)。§21。
    pub avatar_ref: Option<String>,
    /// 配送先一覧(2〜3 か所を推奨、§7.1)。
    pub destinations: Vec<Destination>,
}

impl SignedPayload for Profile {
    const LABEL: &'static str = labels::LABEL_PROFILE;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("account", Value::bytes(self.account.to_vec())),
            ("version", Value::Uint(self.version)),
            ("created_at", Value::Uint(self.created_at)),
            ("display_name", Value::text(self.display_name.clone())),
            ("bio", Value::text(self.bio.clone())),
            (
                "avatar_ref",
                match &self.avatar_ref {
                    Some(r) => Value::text(r.clone()),
                    None => Value::text(String::new()),
                },
            ),
            (
                "destinations",
                Value::Array(
                    self.destinations
                        .iter()
                        .map(|d| {
                            Value::map(vec![
                                ("node", Value::bytes(d.node_id.clone())),
                                ("mbox", Value::bytes(d.mailbox_id.clone())),
                                ("device", Value::bytes(d.device_id.to_vec())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("profile field");
        if v.as_map().map(|m| m.len()) != Some(7) {
            return Err(err());
        }
        let acc = v.get_bytes("account").ok_or_else(err)?;
        if acc.len() != 32 {
            return Err(err());
        }
        let mut account = [0u8; 32];
        account.copy_from_slice(acc);
        let destinations = v
            .get("destinations")
            .and_then(|d| d.as_array())
            .ok_or_else(err)?
            .iter()
            .map(|d| {
                if d.as_map().map(|m| m.len()) != Some(3) {
                    return Err(err());
                }
                let dev = d.get_bytes("device").ok_or_else(err)?;
                if dev.len() != 16 {
                    return Err(err());
                }
                let mut device_id = [0u8; 16];
                device_id.copy_from_slice(dev);
                Ok(Destination {
                    node_id: d.get_bytes("node").ok_or_else(err)?.to_vec(),
                    mailbox_id: d.get_bytes("mbox").ok_or_else(err)?.to_vec(),
                    device_id,
                })
            })
            .collect::<CoreResult<Vec<_>>>()?;
        Ok(Profile {
            account,
            version: v.get_uint("version").ok_or_else(err)?,
            created_at: v.get_uint("created_at").ok_or_else(err)?,
            display_name: v.get_text("display_name").ok_or_else(err)?.to_string(),
            bio: v.get_text("bio").ok_or_else(err)?.to_string(),
            avatar_ref: match v.get_text("avatar_ref").ok_or_else(err)? {
                "" => None,
                r => Some(r.to_string()),
            },
            destinations,
        })
    }

    fn version(&self) -> u64 {
        self.version
    }
}

// ---------------------------------------------------------------------------
// プロフィールの拡張(ヘッダー画像・固定投稿)
// ---------------------------------------------------------------------------

/// プロフィールの拡張。`Profile` は欄の数を厳密に検査する(古いアプリが新しい欄を
/// 持つプロフィールを読めなくなる)ので、追加の欄は別のオブジェクトにする。
/// 将来の欄を足せるよう、デコードは知らない欄を無視する。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileExt {
    pub account: crate::keys::AccountId,
    pub version: u64,
    pub created_at: u64,
    /// ヘッダー画像の参照(暗号化添付、空 = 無し)。
    pub header_ref: String,
    /// 固定した投稿のキー(アプリの形式、空 = 無し)。
    pub pinned: String,
}

/// 拡張の文字列欄の上限(相手由来なので有界にする)。
const PROFILE_EXT_MAX_TEXT: usize = 1024;

impl SignedPayload for ProfileExt {
    const LABEL: &'static str = labels::LABEL_PROFILE_EXT;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("account", Value::bytes(self.account.to_vec())),
            ("version", Value::Uint(self.version)),
            ("created_at", Value::Uint(self.created_at)),
            ("header", Value::text(self.header_ref.clone())),
            ("pinned", Value::text(self.pinned.clone())),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("profile ext field");
        let acc = v.get_bytes("account").ok_or_else(err)?;
        let account: crate::keys::AccountId = acc.try_into().map_err(|_| err())?;
        let text = |k: &str| -> CoreResult<String> {
            match v.get_text(k) {
                None => Ok(String::new()),
                Some(t) if t.len() <= PROFILE_EXT_MAX_TEXT => Ok(t.to_string()),
                Some(_) => Err(err()),
            }
        };
        Ok(ProfileExt {
            account,
            version: v.get_uint("version").ok_or_else(err)?,
            created_at: v.get_uint("created_at").ok_or_else(err)?,
            header_ref: text("header")?,
            pinned: text("pinned")?,
        })
    }

    fn version(&self) -> u64 {
        self.version
    }
}

// ---------------------------------------------------------------------------
// メッセージ撤回(§22.1)
// ---------------------------------------------------------------------------

/// 署名付き撤回要求。送信側の端末鍵で署名する。
///
/// 改造クライアントや外部保存済みデータについては削除を保証しない(§22.1)。
#[derive(Clone)]
pub struct MessageRevoke {
    /// 撤回対象のメッセージ識別子。
    pub target_msg_id: [u8; 32],
    /// 撤回を発行した送信者のアカウント。
    pub sender: crate::keys::AccountId,
    /// 発行端末。
    pub device_id: crate::keys::DeviceId,
    pub issued_at: u64,
}

impl SignedPayload for MessageRevoke {
    const LABEL: &'static str = labels::LABEL_MESSAGE_REVOKE;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("target", Value::bytes(self.target_msg_id.to_vec())),
            ("sender", Value::bytes(self.sender.to_vec())),
            ("device", Value::bytes(self.device_id.to_vec())),
            ("issued_at", Value::Uint(self.issued_at)),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("revoke field");
        if v.as_map().map(|m| m.len()) != Some(4) {
            return Err(err());
        }
        let b32 = |k: &str| -> CoreResult<[u8; 32]> {
            let x = v.get_bytes(k).ok_or_else(err)?;
            if x.len() != 32 {
                return Err(err());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(x);
            Ok(out)
        };
        let dev = v.get_bytes("device").ok_or_else(err)?;
        if dev.len() != 16 {
            return Err(err());
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(dev);
        Ok(MessageRevoke {
            target_msg_id: b32("target")?,
            sender: b32("sender")?,
            device_id,
            issued_at: v.get_uint("issued_at").ok_or_else(err)?,
        })
    }

    fn version(&self) -> u64 {
        // 撤回要求は version 管理対象ではない(単発イベント)。
        0
    }
}

// ---------------------------------------------------------------------------
// 端末リンク(§18.2)
// ---------------------------------------------------------------------------

/// 端末リンク。既存端末またはルート鍵が新端末を承認する。
#[derive(Clone)]
pub struct DeviceLink {
    pub account: crate::keys::AccountId,
    /// リンクする新端末の ID。
    pub new_device_id: crate::keys::DeviceId,
    /// 新端末の公開鍵セット。
    pub new_device_verify_key: Vec<u8>,
    pub new_device_ikx: [u8; 32],
    pub new_device_pq: Vec<u8>,
    pub created_at: u64,
}

impl SignedPayload for DeviceLink {
    const LABEL: &'static str = labels::LABEL_DEVICE_LINK;

    fn encode_body(&self) -> CoreResult<Value> {
        Ok(Value::map(vec![
            ("account", Value::bytes(self.account.to_vec())),
            ("device", Value::bytes(self.new_device_id.to_vec())),
            ("verify_key", Value::bytes(self.new_device_verify_key.clone())),
            ("ikx", Value::bytes(self.new_device_ikx.to_vec())),
            ("pq", Value::bytes(self.new_device_pq.clone())),
            ("created_at", Value::Uint(self.created_at)),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("device link field");
        if v.as_map().map(|m| m.len()) != Some(6) {
            return Err(err());
        }
        let acc = v.get_bytes("account").ok_or_else(err)?;
        if acc.len() != 32 {
            return Err(err());
        }
        let mut account = [0u8; 32];
        account.copy_from_slice(acc);
        let dev = v.get_bytes("device").ok_or_else(err)?;
        if dev.len() != 16 {
            return Err(err());
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(dev);
        let ikx = v.get_bytes("ikx").ok_or_else(err)?;
        if ikx.len() != 32 {
            return Err(err());
        }
        let mut ikx_arr = [0u8; 32];
        ikx_arr.copy_from_slice(ikx);
        let vk_bytes = v.get_bytes("verify_key").ok_or_else(err)?;
        let parsed_vk = HybridVerifyingKey::from_bytes(vk_bytes).map_err(|_| err())?;
        if crate::keys::device_id_of(&parsed_vk) != device_id {
            return Err(err());
        }
        let pq = v.get_bytes("pq").ok_or_else(err)?;
        if pq.len() != kamelio_crypto::mlkem::EK_LEN {
            return Err(err());
        }
        Ok(DeviceLink {
            account,
            new_device_id: device_id,
            new_device_verify_key: vk_bytes.to_vec(),
            new_device_ikx: ikx_arr,
            new_device_pq: pq.to_vec(),
            created_at: v.get_uint("created_at").ok_or_else(err)?,
        })
    }

    fn version(&self) -> u64 {
        0
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::HybridSigningKey;
    use crate::keys::DeviceKeys;

    fn sample_device_list() -> DeviceList {
        let dk = DeviceKeys::generate(1000);
        let pk = dk.public_keys();
        DeviceList {
            account: [1u8; 32],
            version: 1,
            created_at: 1000,
            expires_at: 1000 + DEVICE_LIST_DEFAULT_TTL_SECS,
            next_root_commitment: [9u8; 32],
            devices: vec![DeviceListEntry {
                device_id: pk.device_id(),
                verify_key: pk.verify.to_bytes(),
                ikx_public: pk.ikx.to_bytes(),
                pq_encapsulation: pk.pq_encapsulation,
                added_epoch: 1000,
            }],
        }
    }

    #[test]
    fn envelope_roundtrip_device_list() {
        let root = HybridSigningKey::generate();
        let obj = SignedObject::sign(sample_device_list(), &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<DeviceList> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.devices.len(), 1);
    }

    #[test]
    fn tampered_body_rejected() {
        let root = HybridSigningKey::generate();
        let obj = SignedObject::sign(sample_device_list(), &root).unwrap();
        let mut bytes = obj.encode_envelope().unwrap();
        // 末尾付近(body)を改ざん。CBOR が壊れても署名不一致でもよい。
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let decoded: Result<SignedObject<DeviceList>, _> = SignedObject::decode_envelope(&bytes);
        match decoded {
            Err(_) => {}
            Ok(d) => assert!(d.verify(&root.verifying_key()).is_err()),
        }
    }

    #[test]
    fn suite_id_truncation_rejected() {
        // suite = 0x1_0000 + V1 は u16 切詰で V1 に化けていた(エンベロープの
        // 可鍛性)。範囲外は SuiteMismatch で拒否する。
        let root = HybridSigningKey::generate();
        let obj = SignedObject::sign(sample_device_list(), &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let v = kamelio_cbor::decode(&bytes).unwrap();
        let entries: Vec<(String, kamelio_cbor::Value)> = match v {
            kamelio_cbor::Value::Map(e) => e
                .into_iter()
                .map(|(k, val)| {
                    if k == "suite" {
                        (k, kamelio_cbor::Value::Uint(0x1_0000 + SUITE_V1_ID as u64))
                    } else {
                        (k, val)
                    }
                })
                .collect(),
            _ => panic!("envelope is map"),
        };
        let evil = kamelio_cbor::encode(&kamelio_cbor::Value::map(entries)).unwrap();
        assert!(matches!(
            SignedObject::<DeviceList>::decode_envelope(&evil),
            Err(CoreError::SuiteMismatch)
        ));
    }

    #[test]
    fn extra_keys_in_envelope_or_body_rejected() {
        // 署名鍵なしで CBOR マップに未知キーを追記するワイヤ可鍛性攻撃を拒否。
        let root = HybridSigningKey::generate();
        let obj = SignedObject::sign(sample_device_list(), &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let v = kamelio_cbor::decode(&bytes).unwrap();
        let entries = match v {
            kamelio_cbor::Value::Map(e) => e,
            _ => panic!("envelope is map"),
        };
        let mut env_extra = entries.clone();
        env_extra.push(("z".into(), kamelio_cbor::Value::Uint(0)));
        let evil_env = kamelio_cbor::encode(&kamelio_cbor::Value::map(env_extra)).unwrap();
        assert!(SignedObject::<DeviceList>::decode_envelope(&evil_env).is_err());

        let body_extra: Vec<_> = entries
            .into_iter()
            .map(|(k, val)| {
                if k == "body" {
                    let mut bm = match val {
                        kamelio_cbor::Value::Map(m) => m,
                        _ => panic!("body is map"),
                    };
                    bm.push(("z".into(), kamelio_cbor::Value::Uint(0)));
                    (k, kamelio_cbor::Value::map(bm))
                } else {
                    (k, val)
                }
            })
            .collect();
        let evil_body = kamelio_cbor::encode(&kamelio_cbor::Value::map(body_extra)).unwrap();
        assert!(SignedObject::<DeviceList>::decode_envelope(&evil_body).is_err());
    }

    #[test]
    fn wrong_signer_rejected() {
        let root = HybridSigningKey::generate();
        let other = HybridSigningKey::generate();
        let obj = SignedObject::sign(sample_device_list(), &root).unwrap();
        assert!(obj.verify(&other.verifying_key()).is_err());
    }

    #[test]
    fn version_checks() {
        let h = [0u8; 32];
        // 巻き戻し拒否。
        assert!(matches!(
            check_version(Some((5, h)), 4, h),
            Err(CoreError::VersionRollback { .. })
        ));
        // 同一 version の内容相違。
        assert!(matches!(
            check_version(Some((5, h)), 5, [1u8; 32]),
            Err(CoreError::VersionConflict(5))
        ));
        // 新しい version は受理。
        assert!(check_version(Some((5, h)), 6, h).is_ok());
        // 同一 version 同一内容は冪等受理。
        assert!(check_version(Some((5, h)), 5, h).is_ok());
        // 初回は受理。
        assert!(check_version(None, 1, h).is_ok());
    }

    #[test]
    fn public_post_roundtrip() {
        let dk = DeviceKeys::generate(1000);
        let post = PublicPost {
            post_id: [2u8; 32],
            author_id: [3u8; 32],
            device_id: dk.device_id(),
            device_sequence: 7,
            previous_hash: [0u8; 32],
            created_at: 1234,
            visibility: "public".into(),
            content: "はじめての投稿".into(),
            attachment_refs: vec![],
            revision: 1,
        };
        let obj = SignedObject::sign(post, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<PublicPost> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        assert_eq!(decoded.payload.device_sequence, 7);
        assert_eq!(decoded.payload.content, "はじめての投稿");
    }

    #[test]
    fn key_rotation_roundtrip() {
        let root = HybridSigningKey::generate();
        let rot = KeyRotation {
            account: [1u8; 32],
            version: 2,
            created_at: 1000,
            old_root_key: vec![1, 2, 3],
            new_root_key: vec![4, 5, 6],
            new_next_commitment: [7u8; 32],
        };
        let obj = SignedObject::sign(rot, &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<KeyRotation> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.new_next_commitment, [7u8; 32]);
    }

    #[test]
    fn profile_roundtrip() {
        let root = HybridSigningKey::generate();
        let dev = [5u8; 16];
        let profile = Profile {
            account: [1u8; 32],
            version: 3,
            created_at: 1000,
            display_name: "テストユーザー".into(),
            bio: "分散SNSへようこそ".into(),
            avatar_ref: Some("att:abcd".into()),
            destinations: vec![
                Destination {
                    node_id: b"node-a".to_vec(),
                    mailbox_id: b"mbox-1".to_vec(),
                    device_id: dev,
                },
                Destination {
                    node_id: b"node-b".to_vec(),
                    mailbox_id: b"mbox-2".to_vec(),
                    device_id: dev,
                },
            ],
        };
        let obj = SignedObject::sign(profile, &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<Profile> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.destinations.len(), 2);
        assert_eq!(decoded.payload.display_name, "テストユーザー");
        assert_eq!(decoded.payload.version(), 3);
    }

    #[test]
    fn profile_tampered_destination_rejected() {
        let root = HybridSigningKey::generate();
        let mut profile = Profile {
            account: [1u8; 32],
            version: 1,
            created_at: 1000,
            display_name: "a".into(),
            bio: String::new(),
            avatar_ref: None,
            destinations: vec![Destination {
                node_id: b"node-a".to_vec(),
                mailbox_id: b"mbox-1".to_vec(),
                device_id: [5u8; 16],
            }],
        };
        let obj = SignedObject::sign(profile.clone(), &root).unwrap();
        // 攻撃者が預け先を自分のノードに差し替える(§7.2 の脅威)。
        profile.destinations[0].node_id = b"evil-node".to_vec();
        let forged = SignedObject {
            payload: profile,
            signer: obj.signer,
            signature: obj.signature.clone(),
        };
        assert!(forged.verify(&root.verifying_key()).is_err());
    }

    #[test]
    fn message_revoke_roundtrip() {
        let dk = DeviceKeys::generate(1000);
        let revoke = MessageRevoke {
            target_msg_id: [9u8; 32],
            sender: [1u8; 32],
            device_id: dk.device_id(),
            issued_at: 1500,
        };
        let obj = SignedObject::sign(revoke, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<MessageRevoke> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        assert_eq!(decoded.payload.target_msg_id, [9u8; 32]);
    }

    #[test]
    fn device_link_roundtrip() {
        let root = HybridSigningKey::generate();
        let new_device = DeviceKeys::generate(1000);
        let pk = new_device.public_keys();
        let link = DeviceLink {
            account: [1u8; 32],
            new_device_id: pk.device_id(),
            new_device_verify_key: pk.verify.to_bytes(),
            new_device_ikx: pk.ikx.to_bytes(),
            new_device_pq: pk.pq_encapsulation.clone(),
            created_at: 1000,
        };
        let obj = SignedObject::sign(link, &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<DeviceLink> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.new_device_id, pk.device_id());
    }
}

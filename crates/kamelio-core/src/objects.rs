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
        if vk.verify(P::LABEL, &body_bytes, &self.signature).is_ok() {
            return Ok(());
        }
        Err(CoreError::InvalidSignature)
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

/// 端末リストに載せる引退済み端末の上限(検証鍵は約 2 KiB あるため有界化)。
pub const MAX_RETIRED_DEVICES: usize = 8;
/// 端末リストの現役端末数の上限。未信頼ノードのリストでも検証前に
/// 大量の鍵展開・保持をしないための上限(通常は最大 5 端末)。
pub const MAX_DEVICES: usize = 64;

/// 端末リストの 1 エントリ。
#[derive(Clone)]
pub struct DeviceListEntry {
    pub device_id: crate::keys::DeviceId,
    pub verify_key: Vec<u8>,
    pub ikx_public: [u8; 32],
    pub pq_encapsulation: Vec<u8>,
    pub added_epoch: u64,
}

/// 解除済み(引退済み)端末の検証情報。
/// 解除前の過去投稿(`device_sequence < max_sequence_exclusive`)の検証にのみ使い、
/// 新規投稿・DM・グループ・ModFlag はすべて拒否する。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetiredDevice {
    pub device_id: crate::keys::DeviceId,
    pub verify_key: Vec<u8>,
    /// この連番未満の投稿のみ有効とする(0 は 1 件も許可しない)。
    pub max_sequence_exclusive: u64,
    pub retired_at: u64,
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
    /// 解除済み端末の過去投稿検証用エントリ(空なら CBOR に出力しない)。
    pub retired_devices: Vec<RetiredDevice>,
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

fn retired_to_cbor(r: &RetiredDevice) -> Value {
    Value::map(vec![
        ("device_id", Value::bytes(r.device_id.to_vec())),
        ("verify_key", Value::bytes(r.verify_key.clone())),
        ("max_seq", Value::Uint(r.max_sequence_exclusive)),
        ("retired_at", Value::Uint(r.retired_at)),
    ])
}

impl SignedPayload for DeviceList {
    const LABEL: &'static str = labels::LABEL_DEVICE_LIST;

    fn encode_body(&self) -> CoreResult<Value> {
        if self.devices.len() > MAX_DEVICES {
            return Err(CoreError::MalformedObject("device list devices limit"));
        }
        let mut fields = vec![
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
        ];
        if !self.retired_devices.is_empty() {
            fields.push((
                "retired",
                Value::Array(self.retired_devices.iter().map(retired_to_cbor).collect()),
            ));
        }
        Ok(Value::map(fields))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        let has_retired = v.get("retired").is_some();
        let expected_len = if has_retired { 7 } else { 6 };
        if v.as_map().map(|m| m.len()) != Some(expected_len) {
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
        let devices_arr = need("devices")?
            .as_array()
            .ok_or(CoreError::MalformedObject("device list devices"))?;
        if devices_arr.len() > MAX_DEVICES {
            return Err(CoreError::MalformedObject("device list devices limit"));
        }
        let devices = devices_arr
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
        // 同じ device_id の現役エントリが並ぶと、どちらの鍵で検証されるかが
        // 探索順に依存するうえ、送信側の正規形とも一致しない。
        for (i, d) in devices.iter().enumerate() {
            if devices[..i].iter().any(|x| x.device_id == d.device_id) {
                return Err(CoreError::MalformedObject("duplicate device_id"));
            }
        }
        let retired_devices = if has_retired {
            let arr = need("retired")?
                .as_array()
                .ok_or(CoreError::MalformedObject("device list retired"))?;
            if arr.is_empty() {
                // encode_body は空の retired を省略する。空配列を許すと同一内容の
                // 別エンコードで署名検証が通ってしまう(署名の展性)。
                return Err(CoreError::MalformedObject("device list retired empty"));
            }
            if arr.len() > MAX_RETIRED_DEVICES {
                return Err(CoreError::MalformedObject("device list retired limit"));
            }
            let mut out = Vec::with_capacity(arr.len());
            for r in arr {
                if r.as_map().map(|m| m.len()) != Some(4) {
                    return Err(CoreError::MalformedObject("retired entry fields"));
                }
                let id = r
                    .get_bytes("device_id")
                    .ok_or(CoreError::MalformedObject("retired device_id"))?;
                if id.len() != 16 {
                    return Err(CoreError::MalformedObject("retired device_id len"));
                }
                let mut device_id = [0u8; 16];
                device_id.copy_from_slice(id);
                if devices.iter().any(|d| d.device_id == device_id)
                    || out.iter().any(|x: &RetiredDevice| x.device_id == device_id)
                {
                    return Err(CoreError::MalformedObject("retired device duplicate"));
                }
                let vk_bytes = r
                    .get_bytes("verify_key")
                    .ok_or(CoreError::MalformedObject("retired verify_key"))?;
                let parsed_vk = HybridVerifyingKey::from_bytes(vk_bytes)
                    .map_err(|_| CoreError::MalformedObject("retired verify_key"))?;
                if crate::keys::device_id_of(&parsed_vk) != device_id {
                    return Err(CoreError::MalformedObject("retired device_id mismatch"));
                }
                out.push(RetiredDevice {
                    device_id,
                    verify_key: vk_bytes.to_vec(),
                    max_sequence_exclusive: r
                        .get_uint("max_seq")
                        .ok_or(CoreError::MalformedObject("retired max_seq"))?,
                    retired_at: r
                        .get_uint("retired_at")
                        .ok_or(CoreError::MalformedObject("retired retired_at"))?,
                });
            }
            out
        } else {
            Vec::new()
        };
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
            retired_devices,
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

    /// 公開投稿の署名検証に使える検証鍵を返す。
    /// 現役端末は全連番、引退済み端末は `post_seq < max_sequence_exclusive` のみ許可する。
    /// DM・グループ・ModFlag には使わないこと。
    pub fn post_verify_key(
        &self,
        device_id: &crate::keys::DeviceId,
        post_seq: u64,
        now: u64,
    ) -> CoreResult<&[u8]> {
        if now >= self.expires_at {
            return Err(CoreError::Expired);
        }
        if let Some(d) = self.devices.iter().find(|d| &d.device_id == device_id) {
            return Ok(&d.verify_key);
        }
        if let Some(r) = self.retired_devices.iter().find(|r| &r.device_id == device_id) {
            if post_seq < r.max_sequence_exclusive {
                return Ok(&r.verify_key);
            }
        }
        Err(CoreError::DeviceRevokedOrUnknown)
    }
}

// ---------------------------------------------------------------------------
// 公開投稿(§19.2)
// ---------------------------------------------------------------------------

/// 投票の選択肢数の下限。
pub const POLL_MIN_OPTIONS: usize = 2;
/// 投票の選択肢数の上限。
pub const POLL_MAX_OPTIONS: usize = 4;
/// 投票の選択肢 1 件の最大文字数(Unicode 文字数)。
pub const POLL_OPTION_MAX_CHARS: usize = 50;
/// 1 投稿に載せられる添付・参照の最大数(アプリの MAX_REFS と一致)。
pub const MAX_POST_REFS: usize = 16;
/// プロフィールの配送先一覧の最大数(端末数・配送先数の想定上限)。
pub const MAX_PROFILE_DESTINATIONS: usize = 32;
/// 投票を作成時刻から最長どれだけ先まで開けるか(秒)。
pub const POLL_MAX_DURATION_SECS: u64 = 14 * 24 * 60 * 60;

/// 公開投稿につく投票(docs/spec/poll.md)。投稿本体の署名で選択肢と期限を束縛する。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poll {
    pub options: Vec<String>,
    /// 終了時刻(unixtime 秒)。この時刻ちょうどまでの投票を数える。
    pub end: u64,
    /// true なら複数選択可。
    pub multi: bool,
}

impl Poll {
    /// 投稿の作成時刻に対して、wire 上の制約をすべて満たすか。
    pub fn valid_at(&self, created_at: u64) -> bool {
        if !(POLL_MIN_OPTIONS..=POLL_MAX_OPTIONS).contains(&self.options.len()) {
            return false;
        }
        if self
            .options
            .iter()
            .any(|o| o.is_empty() || o.chars().count() > POLL_OPTION_MAX_CHARS)
        {
            return false;
        }
        if self
            .options
            .iter()
            .enumerate()
            .any(|(i, o)| self.options[..i].contains(o))
        {
            return false;
        }
        self.end > created_at && self.end <= created_at.saturating_add(POLL_MAX_DURATION_SECS)
    }

    fn encode_value(&self) -> Value {
        Value::map(vec![
            (
                "options",
                Value::Array(
                    self.options
                        .iter()
                        .map(|o| Value::text(o.clone()))
                        .collect(),
                ),
            ),
            ("end", Value::Uint(self.end)),
            ("multi", Value::Bool(self.multi)),
        ])
    }
}

/// CBOR 値から投票を読む。制約に合わないもの・将来の拡張キーつきは None
/// (投稿そのものは通常投稿として扱うが、署名入力を保つため生値は残す)。
fn decode_poll_value(v: &Value, created_at: u64) -> Option<Poll> {
    if v.as_map().map(|m| m.len()) != Some(3) {
        return None;
    }
    let option_values = v.get("options")?.as_array()?;
    // 件数検査を文字列化より前に置き、未信頼 CBOR の大量要素で String を
    // 確保させない(制約違反は raw のまま extra_fields に残る)。
    if option_values.is_empty() || option_values.len() > POLL_MAX_OPTIONS {
        return None;
    }
    let options = option_values
        .iter()
        .map(|o| {
            o.as_text()
                .filter(|s| s.chars().count() <= POLL_OPTION_MAX_CHARS)
                .map(str::to_string)
        })
        .collect::<Option<Vec<_>>>()?;
    let end = v.get_uint("end")?;
    let multi = match v.get("multi") {
        Some(Value::Bool(b)) => *b,
        _ => return None,
    };
    let poll = Poll {
        options,
        end,
        multi,
    };
    poll.valid_at(created_at).then_some(poll)
}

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
    /// 閲覧注意の理由(空でなければ表示を折りたたむ。docs/spec/moderation.md)。
    pub cw: Option<String>,
    /// 投票。制約に合わない wire 上の poll は None にし、生値は extra_fields に残す。
    pub poll: Option<Poll>,
    /// この版が知らない body キー。表示ロジックでは読み飛ばすが、署名検証で
    /// 再エンコードしたバイト列が署名時と一致するようそのまま保持する
    /// (落とすと未知キーつきの正当な投稿の署名が検証できない)。
    pub extra_fields: Vec<(String, Value)>,
}

/// PublicPost body の既知キー。これ以外は将来拡張として読み飛ばす。
fn is_known_post_body_key(key: &str) -> bool {
    matches!(
        key,
        "post_id"
            | "author"
            | "device"
            | "seq"
            | "prev"
            | "created_at"
            | "visibility"
            | "content"
            | "attachments"
            | "revision"
            | "cw"
            | "poll"
    )
}

impl SignedPayload for PublicPost {
    const LABEL: &'static str = labels::LABEL_PUBLIC_POST;

    fn encode_body(&self) -> CoreResult<Value> {
        let mut entries = vec![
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
        ];
        if let Some(cw) = &self.cw {
            entries.push(("cw", Value::text(cw.clone())));
        }
        if let Some(poll) = &self.poll {
            if !poll.valid_at(self.created_at) {
                return Err(CoreError::MalformedObject("post poll"));
            }
            entries.push(("poll", poll.encode_value()));
        }
        // 既知キーは型つきの欄が正を表す。未知キーは署名対象の保全のためだけに保持し、
        // 衝突するものを二重に出すと DuplicateKey でエンコードできないため省く。
        // 制約に合わない poll は意味づけせず None にするが、署名入力を変えないよう
        // 生値を extra_fields に残して同じく出力する。
        entries.extend(
            self.extra_fields
                .iter()
                .filter(|(k, _)| !is_known_post_body_key(k) || (k == "poll" && self.poll.is_none()))
                .map(|(k, v)| (k.as_str(), v.clone())),
        );
        Ok(Value::map(entries))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        // 厳格な個数一致では読まない。将来の拡張キーは意味づけせず読み飛ばすが、
        // extra_fields に保持して再エンコード時の署名入力を変えない(§12.6)。
        let entries = v
            .as_map()
            .ok_or(CoreError::MalformedObject("post fields"))?;
        let created_at = v
            .get_uint("created_at")
            .ok_or(CoreError::MalformedObject("post created_at"))?;
        let poll = v
            .get("poll")
            .and_then(|val| decode_poll_value(val, created_at));
        let mut extra_fields: Vec<(String, Value)> = entries
            .iter()
            .filter(|(k, _)| !is_known_post_body_key(k))
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        // 制約に合わない poll は表示上は無いものとして扱うが、署名入力を
        // 変えないよう生値を残す(既知キーなので通常の未知キー収集には乗らない)。
        if poll.is_none() {
            if let Some(val) = v.get("poll") {
                extra_fields.push(("poll".to_string(), val.clone()));
            }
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
            attachment_refs: {
                let refs = v
                    .get("attachments")
                    .and_then(|a| a.as_array())
                    .ok_or(CoreError::MalformedObject("post attachments"))?;
                if refs.len() > MAX_POST_REFS {
                    return Err(CoreError::MalformedObject("post attachments capacity"));
                }
                refs.iter()
                    .map(|r| {
                        r.as_text()
                            .map(|s| s.to_string())
                            .ok_or(CoreError::MalformedObject("post attachment ref"))
                    })
                    .collect::<CoreResult<Vec<_>>>()?
            },
            revision: v
                .get_uint("revision")
                .ok_or(CoreError::MalformedObject("post revision"))?,
            cw: match v.get("cw") {
                None => None,
                Some(val) => Some(
                    val.as_text()
                        .ok_or(CoreError::MalformedObject("post cw"))?
                        .to_string(),
                ),
            },
            poll,
            extra_fields,
        })
    }

    fn version(&self) -> u64 {
        self.revision
    }
}

// ---------------------------------------------------------------------------
// 分散モデレーション(docs/spec/moderation.md)
// ---------------------------------------------------------------------------

/// 1 版の ModList に載せられる target の上限(add/del 合計)。
pub const MOD_LIST_MAX_TARGETS_PER_VERSION: usize = 4096;
/// ModFlag コメントの最大文字数(Unicode 文字数)。
pub const MOD_FLAG_MAX_COMMENT_CHARS: usize = 140;

/// ModFlag category: フラグの取り消し(撤回)。同じ対象への過去の自分のフラグを無効化する。
pub const MOD_CATEGORY_RETRACT: u64 = 0;
/// ModFlag category: スパム。
pub const MOD_CATEGORY_SPAM: u64 = 1;
/// ModFlag category: 違法。
pub const MOD_CATEGORY_ILLEGAL: u64 = 2;
/// ModFlag category: センシティブ未処理。
pub const MOD_CATEGORY_SENSITIVE: u64 = 3;
/// ModFlag category: ハラスメント。
pub const MOD_CATEGORY_HARASSMENT: u64 = 4;
/// ModFlag category: その他(集計しない)。
pub const MOD_CATEGORY_OTHER: u64 = 5;
/// ModFlag category: 児童の性的虐待・搾取(CSAM)。緊急対応の対象。
pub const MOD_CATEGORY_CSAM: u64 = 6;
/// ModFlag category: 同意のない性的画像(NCII。盗撮・リベンジポルノ等)。緊急対応の対象。
pub const MOD_CATEGORY_NCII: u64 = 7;

/// この版が意味を理解する ModFlag category か。
pub fn is_known_mod_category(category: u64) -> bool {
    matches!(
        category,
        MOD_CATEGORY_RETRACT
            | MOD_CATEGORY_SPAM
            | MOD_CATEGORY_ILLEGAL
            | MOD_CATEGORY_SENSITIVE
            | MOD_CATEGORY_HARASSMENT
            | MOD_CATEGORY_OTHER
            | MOD_CATEGORY_CSAM
            | MOD_CATEGORY_NCII
    )
}

/// 緊急対応を優先する違法コンテンツの category か。
pub fn is_urgent_mod_category(category: u64) -> bool {
    matches!(category, MOD_CATEGORY_CSAM | MOD_CATEGORY_NCII)
}

/// モデレーション対象の種別。
///
/// 未知の値はデコード時に拒否せず `Unknown` として保持する。表示判定では
/// 無効エントリとして落とすが、署名検証では再エンコードが署名時のバイト列と
/// 一致する必要があるため、文字列は落とさずに残す。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ModTargetKind {
    /// アカウント ID(32 バイト)を対象にする。
    Account,
    /// 公開投稿の post_id(32 バイト)を対象にする。
    Post,
    /// 画像の PDQ 知覚ハッシュ(256 ビット = 32 バイト)を対象にする。
    Pdq,
    /// この版が知らない種別。判定ロジックでは無効エントリとして落とす。
    Unknown(String),
}

impl ModTargetKind {
    /// ワイヤ上の文字列。
    pub fn as_str(&self) -> &str {
        match self {
            ModTargetKind::Account => "account",
            ModTargetKind::Post => "post",
            ModTargetKind::Pdq => "pdq",
            ModTargetKind::Unknown(s) => s,
        }
    }

    /// この版が意味を理解する種別か。
    pub fn is_known(&self) -> bool {
        matches!(
            self,
            ModTargetKind::Account | ModTargetKind::Post | ModTargetKind::Pdq
        )
    }

    fn from_wire(s: &str) -> Self {
        match s {
            "account" => ModTargetKind::Account,
            "post" => ModTargetKind::Post,
            "pdq" => ModTargetKind::Pdq,
            other => ModTargetKind::Unknown(other.to_string()),
        }
    }
}

/// ModList の対象。account/post/pdq のいずれも id は 32 バイトに統一する。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ModTarget {
    pub kind: ModTargetKind,
    pub id: [u8; 32],
}

impl ModTarget {
    /// アカウント対象を作る。
    pub fn account(id: [u8; 32]) -> Self {
        ModTarget {
            kind: ModTargetKind::Account,
            id,
        }
    }

    /// 投稿対象を作る。
    pub fn post(id: [u8; 32]) -> Self {
        ModTarget {
            kind: ModTargetKind::Post,
            id,
        }
    }

    /// PDQ 知覚ハッシュ(256 ビット)対象を作る。
    pub fn pdq(hash: [u8; 32]) -> Self {
        ModTarget {
            kind: ModTargetKind::Pdq,
            id: hash,
        }
    }

    /// この版が意味を理解する対象か。
    pub fn is_known(&self) -> bool {
        self.kind.is_known()
    }
}

fn encode_mod_target(t: &ModTarget) -> Value {
    Value::map(vec![
        ("kind", Value::text(t.kind.as_str().to_string())),
        ("id", Value::bytes(t.id.to_vec())),
    ])
}

fn decode_mod_target(v: &Value) -> CoreResult<ModTarget> {
    if v.as_map().map(|m| m.len()) != Some(2) {
        return Err(CoreError::MalformedObject("mod target fields"));
    }
    let kind = v
        .get_text("kind")
        .ok_or(CoreError::MalformedObject("mod target kind"))?;
    let id = v
        .get_bytes("id")
        .ok_or(CoreError::MalformedObject("mod target id"))?;
    if id.len() != 32 {
        return Err(CoreError::MalformedObject("mod target id len"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(id);
    Ok(ModTarget {
        kind: ModTargetKind::from_wire(kind),
        id: out,
    })
}

/// 共有モデレーションリスト。アカウントごとに 1 本の版つきオブジェクト。
///
/// add/del は累積された操作集合として保持する。現状態は「add にあって
/// del にない対象」で、del が優先する。ルート鍵で署名する。
#[derive(Clone)]
pub struct ModList {
    pub seq: u64,
    pub updated_at: u64,
    pub add: Vec<ModTarget>,
    pub del: Vec<ModTarget>,
}

impl ModList {
    /// 空の初期状態。
    pub fn empty() -> Self {
        ModList {
            seq: 0,
            updated_at: 0,
            add: Vec::new(),
            del: Vec::new(),
        }
    }

    /// add/del 合計件数。
    pub fn target_count(&self) -> usize {
        self.add.len().saturating_add(self.del.len())
    }
}

impl SignedPayload for ModList {
    const LABEL: &'static str = labels::LABEL_MOD_LIST;

    fn encode_body(&self) -> CoreResult<Value> {
        if self.target_count() > MOD_LIST_MAX_TARGETS_PER_VERSION {
            return Err(CoreError::MalformedObject("mod list target capacity"));
        }
        Ok(Value::map(vec![
            ("seq", Value::Uint(self.seq)),
            ("updated_at", Value::Uint(self.updated_at)),
            (
                "add",
                Value::Array(self.add.iter().map(encode_mod_target).collect()),
            ),
            (
                "del",
                Value::Array(self.del.iter().map(encode_mod_target).collect()),
            ),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        if v.as_map().map(|m| m.len()) != Some(4) {
            return Err(CoreError::MalformedObject("mod list fields"));
        }
        let add_values = v
            .get("add")
            .and_then(|a| a.as_array())
            .ok_or(CoreError::MalformedObject("mod list add"))?;
        let del_values = v
            .get("del")
            .and_then(|a| a.as_array())
            .ok_or(CoreError::MalformedObject("mod list del"))?;
        if add_values.len().saturating_add(del_values.len()) > MOD_LIST_MAX_TARGETS_PER_VERSION {
            return Err(CoreError::MalformedObject("mod list target capacity"));
        }
        let add = add_values
            .iter()
            .map(decode_mod_target)
            .collect::<CoreResult<Vec<_>>>()?;
        let del = del_values
            .iter()
            .map(decode_mod_target)
            .collect::<CoreResult<Vec<_>>>()?;
        Ok(ModList {
            seq: v
                .get_uint("seq")
                .ok_or(CoreError::MalformedObject("mod list seq"))?,
            updated_at: v
                .get_uint("updated_at")
                .ok_or(CoreError::MalformedObject("mod list updated_at"))?,
            add,
            del,
        })
    }

    fn version(&self) -> u64 {
        self.seq
    }
}

/// モデレーションフラグ。1 件 1 オブジェクトの不変の公開発言。
#[derive(Clone)]
pub struct ModFlag {
    pub target_kind: ModTargetKind,
    pub target: [u8; 32],
    pub category: u64,
    pub created_at: u64,
    pub comment: String,
}

impl ModFlag {
    /// 対象を `ModTarget` として返す。
    pub fn moderation_target(&self) -> ModTarget {
        ModTarget {
            kind: self.target_kind.clone(),
            id: self.target,
        }
    }
}

impl SignedPayload for ModFlag {
    const LABEL: &'static str = labels::LABEL_MOD_FLAG;

    fn encode_body(&self) -> CoreResult<Value> {
        if self.comment.chars().count() > MOD_FLAG_MAX_COMMENT_CHARS {
            return Err(CoreError::MalformedObject("mod flag comment capacity"));
        }
        Ok(Value::map(vec![
            (
                "target_kind",
                Value::text(self.target_kind.as_str().to_string()),
            ),
            ("target", Value::bytes(self.target.to_vec())),
            ("category", Value::Uint(self.category)),
            ("created_at", Value::Uint(self.created_at)),
            ("comment", Value::text(self.comment.clone())),
        ]))
    }

    fn decode_body(v: &Value) -> CoreResult<Self> {
        if v.as_map().map(|m| m.len()) != Some(5) {
            return Err(CoreError::MalformedObject("mod flag fields"));
        }
        let kind = v
            .get_text("target_kind")
            .ok_or(CoreError::MalformedObject("mod flag target_kind"))?;
        let target = v

            .get_bytes("target")
            .ok_or(CoreError::MalformedObject("mod flag target"))?;
        if target.len() != 32 {
            return Err(CoreError::MalformedObject("mod flag target len"));
        }
        let mut target_id = [0u8; 32];
        target_id.copy_from_slice(target);
        let comment = v
            .get_text("comment")
            .ok_or(CoreError::MalformedObject("mod flag comment"))?;
        if comment.chars().count() > MOD_FLAG_MAX_COMMENT_CHARS {
            return Err(CoreError::MalformedObject("mod flag comment capacity"));
        }
        Ok(ModFlag {
            target_kind: ModTargetKind::from_wire(kind),
            target: target_id,
            category: v
                .get_uint("category")
                .ok_or(CoreError::MalformedObject("mod flag category"))?,
            created_at: v
                .get_uint("created_at")
                .ok_or(CoreError::MalformedObject("mod flag created_at"))?,
            comment: comment.to_string(),
        })
    }

    fn version(&self) -> u64 {
        1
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
        let destination_values = v
            .get("destinations")
            .and_then(|d| d.as_array())
            .ok_or_else(err)?;
        if destination_values.len() > MAX_PROFILE_DESTINATIONS {
            return Err(err());
        }
        let destinations = destination_values
            .iter()
            .map(|d| {
                if d.as_map().map(|m| m.len()) != Some(3) {
                    return Err(err());
                }
                let dev = d.get_bytes("device").ok_or_else(err)?;
                if dev.len() != 16 {
                    return Err(err());
                }
                let node = d.get_bytes("node").ok_or_else(err)?;
                let mbox = d.get_bytes("mbox").ok_or_else(err)?;
                // ノードアドレス・メールボックス ID の異常長で接続処理を
                // 膨らませない(通常の IPv6 表現・64B 上限に十分な余裕)。
                if node.is_empty() || node.len() > 256 || mbox.is_empty() || mbox.len() > 64 {
                    return Err(err());
                }
                let mut device_id = [0u8; 16];
                device_id.copy_from_slice(dev);
                Ok(Destination {
                    node_id: node.to_vec(),
                    mailbox_id: mbox.to_vec(),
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
    /// 公開するフォロー中アカウント一覧(`None` = 非公開、`Some([])` = 0 人で公開)。
    pub following: Option<Vec<crate::keys::AccountId>>,
    /// 公開するフォロワー一覧(`None` = 非公開、`Some([])` = 0 人で公開)。
    pub followers: Option<Vec<crate::keys::AccountId>>,
    /// このアカウントが運営している公開ノードのアドレス一覧(`IP:port`、空 = 未設定)。
    /// ノード側の `/kamelio-node.json` の `operator` / `advertise` と相互一致したときだけ検証済みとして扱う。
    pub operator_nodes: Vec<String>,
    /// 0.2.11 以前の `operator_node` 単一フィールド形式で受信した本体かどうか。
    /// 署名検証のため受信した形式のまま再エンコードする。新規作成時は常に false。
    pub legacy_operator_node: bool,
}

/// 拡張の文字列欄の上限(相手由来なので有界にする)。
const PROFILE_EXT_MAX_TEXT: usize = 1024;
/// 運営ノードのアドレス欄の上限(`IP:port` として十分な長さ)。
const PROFILE_EXT_MAX_OPERATOR_NODE: usize = 64;
/// 1 アカウントに登録できる運営ノードの上限。
pub const PROFILE_EXT_MAX_OPERATOR_NODES: usize = 4;
/// 公開するフォロー・フォロワー一覧の上限件数(512 × 32B = 16 KiB/一覧)。
pub const PROFILE_EXT_MAX_FOLLOW_ENTRIES: usize = 512;

fn decode_account_id_list(
    v: &Value,
    key: &str,
) -> CoreResult<Option<Vec<crate::keys::AccountId>>> {
    let err = || CoreError::MalformedObject("profile ext follow list");
    let Some(val) = v.get(key) else {
        return Ok(None);
    };
    let arr = val.as_array().ok_or_else(err)?;
    if arr.len() > PROFILE_EXT_MAX_FOLLOW_ENTRIES {
        return Err(err());
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let b = item.as_bytes().ok_or_else(err)?;
        let id: crate::keys::AccountId = b.try_into().map_err(|_| err())?;
        out.push(id);
    }
    Ok(Some(out))
}

impl ProfileExt {
    /// 本体をエンコードする。`include_nodes_array` が偽のときは 0.2.11 以前の
    /// `operator_node` 単一フィールド形式(単一ノードのときのみ)を再現する。
    fn encode_body_variant(&self, include_nodes_array: bool) -> CoreResult<Value> {
        let mut entries = vec![
            ("account", Value::bytes(self.account.to_vec())),
            ("version", Value::Uint(self.version)),
            ("created_at", Value::Uint(self.created_at)),
            ("header", Value::text(self.header_ref.clone())),
            ("pinned", Value::text(self.pinned.clone())),
        ];
        if let Some(following) = &self.following {
            if following.len() > PROFILE_EXT_MAX_FOLLOW_ENTRIES {
                return Err(CoreError::MalformedObject("profile ext following limit"));
            }
            entries.push((
                "following",
                Value::Array(
                    following
                        .iter()
                        .map(|id| Value::bytes(id.to_vec()))
                        .collect(),
                ),
            ));
        }
        if let Some(followers) = &self.followers {
            if followers.len() > PROFILE_EXT_MAX_FOLLOW_ENTRIES {
                return Err(CoreError::MalformedObject("profile ext followers limit"));
            }
            entries.push((
                "followers",
                Value::Array(
                    followers
                        .iter()
                        .map(|id| Value::bytes(id.to_vec()))
                        .collect(),
                ),
            ));
        }
        if !self.operator_nodes.is_empty() {
            if self.operator_nodes.len() > PROFILE_EXT_MAX_OPERATOR_NODES {
                return Err(CoreError::MalformedObject("profile ext operator nodes limit"));
            }
            for node in &self.operator_nodes {
                if node.is_empty() || node.len() > PROFILE_EXT_MAX_OPERATOR_NODE {
                    return Err(CoreError::MalformedObject("profile ext operator_node limit"));
                }
            }
            if !include_nodes_array && self.operator_nodes.len() != 1 {
                return Err(CoreError::MalformedObject("profile ext legacy operator_node"));
            }
            // 旧クライアント向けに先頭を旧フィールドにも載せ、新クライアントは配列を読む。
            entries.push((
                "operator_node",
                Value::text(self.operator_nodes[0].clone()),
            ));
            if include_nodes_array {
                entries.push((
                    "operator_nodes",
                    Value::Array(
                        self.operator_nodes
                            .iter()
                            .map(|n| Value::text(n.clone()))
                            .collect(),
                    ),
                ));
            }
        }
        Ok(Value::map(entries))
    }
}

impl SignedPayload for ProfileExt {
    const LABEL: &'static str = labels::LABEL_PROFILE_EXT;

    fn encode_body(&self) -> CoreResult<Value> {
        // 受信した形式をそのまま再現する。ここで形式を変えると、同じ署名のまま
        // 別の本体バイト列が検証を通り、同版競合による妨害に使われる。
        self.encode_body_variant(!self.legacy_operator_node)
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
        let operator_nodes = if let Some(val) = v.get("operator_nodes") {
            let arr = val
                .as_array()
                .ok_or(CoreError::MalformedObject("profile ext operator_nodes"))?;
            if arr.len() > PROFILE_EXT_MAX_OPERATOR_NODES {
                return Err(CoreError::MalformedObject("profile ext operator_nodes limit"));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let t = item
                    .as_text()
                    .ok_or(CoreError::MalformedObject("profile ext operator_nodes"))?;
                if t.is_empty() || t.len() > PROFILE_EXT_MAX_OPERATOR_NODE {
                    return Err(CoreError::MalformedObject("profile ext operator_node limit"));
                }
                out.push(t.to_string());
            }
            out
        } else {
            match v.get("operator_node") {
                None => Vec::new(),
                Some(Value::Text(t)) if t.is_empty() => Vec::new(),
                Some(Value::Text(t)) if t.len() <= PROFILE_EXT_MAX_OPERATOR_NODE => {
                    vec![t.clone()]
                }
                Some(Value::Text(_)) => {
                    return Err(CoreError::MalformedObject("profile ext operator_node limit"));
                }
                Some(_) => {
                    return Err(CoreError::MalformedObject("profile ext operator_node"));
                }
            }
        };
        let mut out = ProfileExt {
            account,
            version: v.get_uint("version").ok_or_else(err)?,
            created_at: v.get_uint("created_at").ok_or_else(err)?,
            header_ref: text("header")?,
            pinned: text("pinned")?,
            following: decode_account_id_list(v, "following")?,
            followers: decode_account_id_list(v, "followers")?,
            operator_nodes,
            legacy_operator_node: false,
        };
        // 署名検証はデコード結果を正規化再エンコードした本体で行うため、ここで
        // 入力本体が正規形(または 0.2.11 以前の operator_node 単一形式)と完全に
        // 一致することを確かめる。未知キーの追加や省略を許すと、署名済みオブジェクトの
        // バイト列を改変したものが検証を通ってしまう(恣意的な同版 put で本物を弾ける)。
        let canonical = out.encode_body_variant(true).map_err(|_| err())?;
        if v == &canonical {
            return Ok(out);
        }
        let legacy = out.operator_nodes.len() == 1
            && out
                .encode_body_variant(false)
                .map(|b| &b == v)
                .unwrap_or(false);
        if !legacy {
            return Err(CoreError::MalformedObject("profile ext non-canonical"));
        }
        out.legacy_operator_node = true;
        Ok(out)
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
            retired_devices: Vec::new(),
        }
    }

    #[test]
    fn envelope_roundtrip_device_list() {
        let root = HybridSigningKey::generate();
        let list = sample_device_list();
        let obj = SignedObject::sign(list.clone(), &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<DeviceList> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.devices.len(), 1);
        assert!(decoded.payload.retired_devices.is_empty());

        // 引退済み端末を含めたラウンドトリップと検証鍵判定。
        let old_dk = DeviceKeys::generate(500);
        let old_pk = old_dk.public_keys();
        let mut with_retired = list.clone();
        with_retired.retired_devices.push(RetiredDevice {
            device_id: old_pk.device_id(),
            verify_key: old_pk.verify.to_bytes(),
            max_sequence_exclusive: 3,
            retired_at: 1200,
        });
        let signed2 = SignedObject::sign(with_retired, &root).unwrap();
        let decoded2: SignedObject<DeviceList> =
            SignedObject::decode_envelope(&signed2.encode_envelope().unwrap()).unwrap();
        decoded2.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded2.payload.retired_devices.len(), 1);
        assert!(decoded2.payload.post_verify_key(&old_pk.device_id(), 2, 1500).is_ok());
        assert!(decoded2.payload.post_verify_key(&old_pk.device_id(), 3, 1500).is_err());
        assert!(decoded2.payload.device_valid(&old_pk.device_id(), 1500).is_err());

        // 現役端末と引退済み端末の重複はデコードで拒否する。
        let mut dup = list.clone();
        dup.retired_devices.push(RetiredDevice {
            device_id: dup.devices[0].device_id,
            verify_key: dup.devices[0].verify_key.clone(),
            max_sequence_exclusive: 1,
            retired_at: 1200,
        });
        let signed_dup = SignedObject::sign(dup, &root).unwrap();
        assert!(SignedObject::<DeviceList>::decode_envelope(&signed_dup.encode_envelope().unwrap()).is_err());

        // 空の retired 配列は encode_body の省略形と同義になってしまうため拒否する。
        let body = <DeviceList as SignedPayload>::encode_body(&list).unwrap();
        let Value::Map(mut fields) = body else {
            panic!("device list body is map");
        };
        fields.push(("retired".to_string(), Value::Array(Vec::new())));
        assert!(<DeviceList as SignedPayload>::decode_body(&Value::map(fields)).is_err());

        // 現役端末の device_id 重複も拒否する。
        let mut dup_active = sample_device_list();
        let first = dup_active.devices[0].clone();
        dup_active.devices.push(first);
        let dup_body = <DeviceList as SignedPayload>::encode_body(&dup_active).unwrap();
        assert!(<DeviceList as SignedPayload>::decode_body(&dup_body).is_err());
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
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let obj = SignedObject::sign(post, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<PublicPost> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        assert_eq!(decoded.payload.device_sequence, 7);
        assert_eq!(decoded.payload.content, "はじめての投稿");
    }

    fn sample_post(dk: &DeviceKeys) -> PublicPost {
        PublicPost {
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
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        }
    }

    #[test]
    fn poll_validation_bounds() {
        let created = 1_000;
        let poll = || Poll {
            options: vec!["甲".into(), "乙".into()],
            end: created + 60,
            multi: false,
        };
        assert!(poll().valid_at(created));
        assert!(!Poll {
            options: vec!["甲".into()],
            ..poll()
        }
        .valid_at(created));
        assert!(!Poll {
            options: vec![
                "甲".into(),
                "乙".into(),
                "丙".into(),
                "丁".into(),
                "戊".into()
            ],
            ..poll()
        }
        .valid_at(created));
        assert!(!Poll {
            options: vec!["".into(), "乙".into()],
            ..poll()
        }
        .valid_at(created));
        assert!(!Poll {
            options: vec!["x".repeat(POLL_OPTION_MAX_CHARS + 1), "乙".into()],
            ..poll()
        }
        .valid_at(created));
        assert!(!Poll {
            options: vec!["甲".into(), "甲".into()],
            ..poll()
        }
        .valid_at(created));
        assert!(!Poll {
            end: created,
            ..poll()
        }
        .valid_at(created));
        assert!(Poll {
            end: created + POLL_MAX_DURATION_SECS,
            ..poll()
        }
        .valid_at(created));
        assert!(!Poll {
            end: created + POLL_MAX_DURATION_SECS + 1,
            ..poll()
        }
        .valid_at(created));
    }

    #[test]
    fn public_post_poll_encoding_and_lenient_decode() {
        let dk = DeviceKeys::generate(1000);
        let mut post = sample_post(&dk);
        post.poll = Some(Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: post.created_at + 86400,
            multi: true,
        });
        let obj = SignedObject::sign(post, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<PublicPost> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        let poll = decoded.payload.poll.as_ref().unwrap();
        assert_eq!(poll.options, vec!["甲", "乙", "丙"]);
        assert!(poll.multi);

        // 制約に合わない poll は意味づけしないが、署名入力を保つため生値は残る。
        let valid_body = decoded.payload.encode_body().unwrap();
        let invalid_poll = Value::map(vec![
            ("options", Value::Array(vec![Value::text("だけ")])),
            ("end", Value::Uint(1234 + 60)),
            ("multi", Value::Bool(false)),
        ]);
        let entries = valid_body
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                if k == "poll" {
                    (k.clone(), invalid_poll.clone())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        let invalid_body = Value::Map(entries);
        let lenient = <PublicPost as SignedPayload>::decode_body(&invalid_body).unwrap();
        assert!(lenient.poll.is_none());
        assert!(lenient.extra_fields.iter().any(|(k, _)| k == "poll"));
        assert_eq!(lenient.encode_body().unwrap(), invalid_body);

        // 将来の拡張キーつきは現在の形式としては意味づけしない。
        let mut extended = invalid_poll.as_map().unwrap().to_vec();
        extended.push(("future".into(), Value::Uint(1)));
        let entries = valid_body
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                if k == "poll" {
                    (k.clone(), Value::Map(extended.clone()))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        let extended_body = Value::Map(entries);
        let lenient = <PublicPost as SignedPayload>::decode_body(&extended_body).unwrap();
        assert!(lenient.poll.is_none());
        assert_eq!(lenient.encode_body().unwrap(), extended_body);
    }

    #[test]
    fn public_post_cw_encoding_and_lenient_decode() {
        let dk = DeviceKeys::generate(1000);
        // cw が無ければ従来どおり 10 キー。
        let post = sample_post(&dk);
        let body = post.encode_body().unwrap();
        assert_eq!(body.as_map().map(|m| m.len()), Some(10));
        assert!(body.get("cw").is_none());

        // cw つきは署名つきで往復する。
        let mut post = sample_post(&dk);
        post.cw = Some("ネタバレ".into());
        let obj = SignedObject::sign(post, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<PublicPost> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        assert_eq!(decoded.payload.cw.as_deref(), Some("ネタバレ"));

        // 将来の未知キーは意味づけせず読み飛ばせる。必須キーは従来どおり必須。
        let mut entries = body.as_map().unwrap().to_vec();
        entries.push(("future_key".into(), Value::Uint(99)));
        let future_body = Value::Map(entries);
        let decoded_body = <PublicPost as SignedPayload>::decode_body(&future_body).unwrap();
        assert_eq!(decoded_body.extra_fields.len(), 1);
        assert_eq!(decoded_body.extra_fields[0].0, "future_key");
        let without_content = Value::Map(
            body.as_map()
                .unwrap()
                .iter()
                .filter(|(k, _)| k != "content")
                .cloned()
                .collect(),
        );
        assert!(<PublicPost as SignedPayload>::decode_body(&without_content).is_err());
    }

    #[test]
    fn public_post_unknown_keys_preserve_signature_input() {
        // 検証は body の再エンコードに依存する。未知キーを落とすと、将来の
        // クライアントが正しく署名した投稿を古い実装が検証できなくなる。
        let dk = DeviceKeys::generate(1000);
        let mut post = sample_post(&dk);
        post.extra_fields = vec![("future_key".into(), Value::Uint(99))];
        let obj = SignedObject::sign(post, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<PublicPost> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        assert_eq!(decoded.payload.extra_fields.len(), 1);
    }

    #[test]
    fn mod_list_roundtrip_and_bounds() {
        let root = HybridSigningKey::generate();
        let mut list = ModList::empty();
        list.seq = 3;
        list.updated_at = 2000;
        list.add = vec![
            ModTarget::account([4u8; 32]),
            ModTarget::post([5u8; 32]),
            ModTarget::pdq([9u8; 32]),
        ];
        list.del = vec![ModTarget::account([4u8; 32])];
        let obj = SignedObject::sign(list.clone(), &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<ModList> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.version(), 3);
        assert_eq!(decoded.payload.add.len(), 3);
        assert_eq!(decoded.payload.add[2], ModTarget::pdq([9u8; 32]));
        assert!(decoded.payload.add[2].is_known());
        assert_eq!(decoded.payload.del.len(), 1);

        // id は 32 バイト厳格、4096 件上限は超過を拒否する。
        let bad_target = Value::map(vec![
            ("kind", Value::text("account")),
            ("id", Value::bytes(vec![0u8; 31])),
        ]);
        let bad = Value::map(vec![
            ("seq", Value::Uint(1)),
            ("updated_at", Value::Uint(1)),
            ("add", Value::Array(vec![bad_target])),
            ("del", Value::Array(vec![])),
        ]);
        assert!(<ModList as SignedPayload>::decode_body(&bad).is_err());
        let mut full = ModList::empty();
        full.add = (0..MOD_LIST_MAX_TARGETS_PER_VERSION)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&(i as u32).to_be_bytes());
                ModTarget::account(id)
            })
            .collect();
        assert!(<ModList as SignedPayload>::encode_body(&full).is_ok());
        full.del.push(ModTarget::post([1u8; 32]));
        assert!(<ModList as SignedPayload>::encode_body(&full).is_err());
    }

    #[test]
    fn mod_flag_roundtrip_unknowns_and_comment_bound() {
        let dk = DeviceKeys::generate(1000);
        let flag = ModFlag {
            target_kind: ModTargetKind::Post,
            target: [6u8; 32],
            category: MOD_CATEGORY_SPAM,
            created_at: 3000,
            comment: "スパム".into(),
        };
        let obj = SignedObject::sign(flag, dk.signing_key()).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<ModFlag> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&dk.verifying_key()).unwrap();
        assert_eq!(decoded.payload.version(), 1);
        assert_eq!(decoded.payload.comment, "スパム");

        // 未知 kind/category はデコード自体は拒否しない(判定側で落とす)。
        let unknown = Value::map(vec![
            ("target_kind", Value::text("future")),
            ("target", Value::bytes(vec![7u8; 32])),
            ("category", Value::Uint(99)),
            ("created_at", Value::Uint(1)),
            ("comment", Value::text("")),
        ]);
        let decoded = <ModFlag as SignedPayload>::decode_body(&unknown).unwrap();
        assert!(!decoded.target_kind.is_known());
        assert_eq!(decoded.category, 99);

        // 140 字を超えるコメントは作成・デコードともに拒否。切り詰めはしない。
        let long = "あ".repeat(MOD_FLAG_MAX_COMMENT_CHARS + 1);
        let mut flag = ModFlag {
            target_kind: ModTargetKind::Account,
            target: [8u8; 32],
            category: MOD_CATEGORY_OTHER,
            created_at: 1,
            comment: long.clone(),
        };
        assert!(<ModFlag as SignedPayload>::encode_body(&flag).is_err());
        flag.comment = "あ".repeat(MOD_FLAG_MAX_COMMENT_CHARS);
        assert!(<ModFlag as SignedPayload>::encode_body(&flag).is_ok());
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

    #[test]
    fn profile_ext_follow_lists_roundtrip_and_limits() {
        let root = HybridSigningKey::generate();
        let ext = ProfileExt {
            account: [1u8; 32],
            version: 2,
            created_at: 2000,
            header_ref: String::new(),
            pinned: String::new(),
            following: Some(vec![[2u8; 32], [3u8; 32]]),
            followers: Some(Vec::new()),
            operator_nodes: vec![
                "168.138.222.165:9393".to_string(),
                "93.184.216.34:9393".to_string(),
            ],
            legacy_operator_node: false,
        };
        let obj = SignedObject::sign(ext.clone(), &root).unwrap();
        let bytes = obj.encode_envelope().unwrap();
        let decoded: SignedObject<ProfileExt> = SignedObject::decode_envelope(&bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(decoded.payload.following, Some(vec![[2u8; 32], [3u8; 32]]));
        assert_eq!(decoded.payload.followers, Some(Vec::new()));
        assert_eq!(
            decoded.payload.operator_nodes,
            vec![
                "168.138.222.165:9393".to_string(),
                "93.184.216.34:9393".to_string()
            ]
        );

        let private_ext = ProfileExt {
            following: None,
            followers: None,
            operator_nodes: Vec::new(),
            ..ext.clone()
        };
        let p_obj = SignedObject::sign(private_ext, &root).unwrap();
        let p_dec: SignedObject<ProfileExt> =
            SignedObject::decode_envelope(&p_obj.encode_envelope().unwrap()).unwrap();
        p_dec.verify(&root.verifying_key()).unwrap();
        assert_eq!(p_dec.payload.following, None);
        assert_eq!(p_dec.payload.followers, None);
        assert!(p_dec.payload.operator_nodes.is_empty());

        let too_many = ProfileExt {
            account: [1u8; 32],
            version: 3,
            created_at: 3000,
            header_ref: String::new(),
            pinned: String::new(),
            following: Some(vec![[9u8; 32]; PROFILE_EXT_MAX_FOLLOW_ENTRIES + 1]),
            followers: None,
            operator_nodes: Vec::new(),
            legacy_operator_node: false,
        };
        assert!(<ProfileExt as SignedPayload>::encode_body(&too_many).is_err());

        // 運営ノード欄は 64 バイトを超えるとエンコード・デコードとも拒否する。
        let too_long_node = ProfileExt {
            operator_nodes: vec!["1".repeat(PROFILE_EXT_MAX_OPERATOR_NODE + 1)],
            ..ext.clone()
        };
        assert!(<ProfileExt as SignedPayload>::encode_body(&too_long_node).is_err());
        let too_many_nodes = ProfileExt {
            operator_nodes: vec!["1.1.1.1:1".to_string(); PROFILE_EXT_MAX_OPERATOR_NODES + 1],
            ..ext.clone()
        };
        assert!(<ProfileExt as SignedPayload>::encode_body(&too_many_nodes).is_err());
        let bad_body = Value::map(vec![
            ("account", Value::bytes(vec![1u8; 32])),
            ("version", Value::Uint(1)),
            ("created_at", Value::Uint(1)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            (
                "operator_node",
                Value::text("1".repeat(PROFILE_EXT_MAX_OPERATOR_NODE + 1)),
            ),
        ]);
        assert!(<ProfileExt as SignedPayload>::decode_body(&bad_body).is_err());
        // 旧形式(単一文字列フィールドのみ)は配列 1 件として読む。
        let legacy_body = Value::map(vec![
            ("account", Value::bytes(vec![1u8; 32])),
            ("version", Value::Uint(1)),
            ("created_at", Value::Uint(1)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            ("operator_node", Value::text("168.138.222.165:9393".to_string())),
        ]);
        let legacy = <ProfileExt as SignedPayload>::decode_body(&legacy_body).unwrap();
        assert_eq!(legacy.operator_nodes, vec!["168.138.222.165:9393".to_string()]);

        // 不正型・空要素・件数超過のデコードを拒否する。
        let non_text_legacy = Value::map(vec![
            ("account", Value::bytes(vec![1u8; 32])),
            ("version", Value::Uint(1)),
            ("created_at", Value::Uint(1)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            ("operator_node", Value::Uint(42)),
        ]);
        assert!(<ProfileExt as SignedPayload>::decode_body(&non_text_legacy).is_err());

        let non_array_nodes = Value::map(vec![
            ("account", Value::bytes(vec![1u8; 32])),
            ("version", Value::Uint(1)),
            ("created_at", Value::Uint(1)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            ("operator_nodes", Value::text("168.138.222.165:9393".to_string())),
        ]);
        assert!(<ProfileExt as SignedPayload>::decode_body(&non_array_nodes).is_err());

        let empty_entry_nodes = Value::map(vec![
            ("account", Value::bytes(vec![1u8; 32])),
            ("version", Value::Uint(1)),
            ("created_at", Value::Uint(1)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            ("operator_nodes", Value::Array(vec![Value::text(String::new())])),
        ]);
        assert!(<ProfileExt as SignedPayload>::decode_body(&empty_entry_nodes).is_err());

        let too_many_decode = Value::map(vec![
            ("account", Value::bytes(vec![1u8; 32])),
            ("version", Value::Uint(1)),
            ("created_at", Value::Uint(1)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            (
                "operator_nodes",
                Value::Array(
                    (0..=PROFILE_EXT_MAX_OPERATOR_NODES)
                        .map(|i| Value::text(format!("1.1.1.{i}:9393")))
                        .collect(),
                ),
            ),
        ]);
        assert!(<ProfileExt as SignedPayload>::decode_body(&too_many_decode).is_err());
    }

    #[test]
    fn profile_ext_rejects_unknown_field_malleability() {
        let root = HybridSigningKey::generate();
        let ext = ProfileExt {
            account: [1u8; 32],
            version: 5,
            created_at: 100,
            header_ref: String::new(),
            pinned: String::new(),
            following: None,
            followers: None,
            operator_nodes: vec!["168.138.222.165:9393".to_string()],
            legacy_operator_node: false,
        };
        let obj = SignedObject::sign(ext, &root).unwrap();
        let body = <ProfileExt as SignedPayload>::encode_body(&obj.payload).unwrap();
        let Value::Map(mut entries) = body else {
            panic!("profile ext body is map");
        };
        entries.push(("extra".to_string(), Value::Uint(1)));
        let bad_body = Value::map(entries);
        let env = Value::map(vec![
            ("v", Value::Uint(1)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            ("signer", Value::bytes(obj.signer.to_vec())),
            ("sig", Value::bytes(obj.signature.to_bytes())),
            ("body", bad_body),
        ]);
        let bad = kamelio_cbor::encode(&env).unwrap();
        assert!(
            SignedObject::<ProfileExt>::decode_envelope(&bad).is_err(),
            "未知フィールドを足した本体は署名検証の正規化で通ってはいけない"
        );
        // 正規の署名済み本体は引き続き検証できる。
        obj.verify(&root.verifying_key()).unwrap();
    }

    #[test]
    fn profile_ext_verifies_legacy_single_operator_node_signature() {
        let root = HybridSigningKey::generate();
        let account = [1u8; 32];
        let legacy_body = Value::map(vec![
            ("account", Value::bytes(account.to_vec())),
            ("version", Value::Uint(1797433008)),
            ("created_at", Value::Uint(1797433008)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            // 0.2.11 以前の本体は operator_node だけを持ち、operator_nodes を含まない。
            ("operator_node", Value::text("168.138.222.165:9393".to_string())),
        ]);
        let body_bytes = kamelio_cbor::encode(&legacy_body).unwrap();
        let sig = root.sign(labels::LABEL_PROFILE_EXT, &body_bytes).unwrap();
        let envelope = Value::map(vec![
            ("v", Value::Uint(1)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            ("signer", Value::bytes(root.verifying_key().key_id().to_vec())),
            ("sig", Value::bytes(sig.to_bytes())),
            ("body", legacy_body.clone()),
        ]);
        let env_bytes = kamelio_cbor::encode(&envelope).unwrap();
        let decoded = SignedObject::<ProfileExt>::decode_envelope(&env_bytes).unwrap();
        decoded.verify(&root.verifying_key()).unwrap();
        assert_eq!(
            decoded.payload.operator_nodes,
            vec!["168.138.222.165:9393".to_string()]
        );

        // 本体を差し替えた別エンベロープに元の署名を流用しても通らないこと。
        let tampered_body = Value::map(vec![
            ("account", Value::bytes(account.to_vec())),
            ("version", Value::Uint(1797433009)),
            ("created_at", Value::Uint(1797433008)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            ("operator_node", Value::text("168.138.222.165:9393".to_string())),
        ]);
        let tampered_env = Value::map(vec![
            ("v", Value::Uint(1)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            ("signer", Value::bytes(root.verifying_key().key_id().to_vec())),
            ("sig", Value::bytes(sig.to_bytes())),
            ("body", tampered_body),
        ]);
        let tampered_bytes = kamelio_cbor::encode(&tampered_env).unwrap();
        let decoded = SignedObject::<ProfileExt>::decode_envelope(&tampered_bytes).unwrap();
        assert!(decoded.verify(&root.verifying_key()).is_err());

        // 旧形式で署名済みの本体を正規形(operator_nodes 配列つき)へ差し替えた
        // エンベロープは、同じ署名のままでは検証してはならない(逆方向も同じ)。
        let canonical_body = Value::map(vec![
            ("account", Value::bytes(account.to_vec())),
            ("version", Value::Uint(1797433008)),
            ("created_at", Value::Uint(1797433008)),
            ("header", Value::text(String::new())),
            ("pinned", Value::text(String::new())),
            ("operator_node", Value::text("168.138.222.165:9393".to_string())),
            (
                "operator_nodes",
                Value::Array(vec![Value::text("168.138.222.165:9393".to_string())]),
            ),
        ]);
        let rewritten = Value::map(vec![
            ("v", Value::Uint(1)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            ("signer", Value::bytes(root.verifying_key().key_id().to_vec())),
            ("sig", Value::bytes(sig.to_bytes())),
            ("body", canonical_body.clone()),
        ]);
        let rewritten_bytes = kamelio_cbor::encode(&rewritten).unwrap();
        let decoded = SignedObject::<ProfileExt>::decode_envelope(&rewritten_bytes).unwrap();
        assert!(decoded.verify(&root.verifying_key()).is_err());

        // 正規形で署名したものを旧形式へ書き換えても検証しない。
        let canonical_sig = root
            .sign(
                labels::LABEL_PROFILE_EXT,
                &kamelio_cbor::encode(&canonical_body).unwrap(),
            )
            .unwrap();
        let canonical_env = Value::map(vec![
            ("v", Value::Uint(1)),
            ("suite", Value::Uint(SUITE_V1_ID as u64)),
            ("signer", Value::bytes(root.verifying_key().key_id().to_vec())),
            ("sig", Value::bytes(canonical_sig.to_bytes())),
            ("body", legacy_body),
        ]);
        let canonical_env_bytes = kamelio_cbor::encode(&canonical_env).unwrap();
        let decoded = SignedObject::<ProfileExt>::decode_envelope(&canonical_env_bytes).unwrap();
        assert!(decoded.verify(&root.verifying_key()).is_err());
    }
}

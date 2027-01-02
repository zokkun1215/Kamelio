// kamelio メッセージングエンジン: ノード接続・ピア発見・DM 送受信・投稿。
//
// 永続化規律(§15.7)の実装が核心:
// - 送信: 全宛先への暗号化 → export+Vault 永続化 → 預け入れ、の順序を守る
// - 受信: 取得(ack しない) → 復号・記録 → Vault 永続化 → ack、の順序を守る
//   (先に ack するとクラッシュ時にメッセージが永久に失われる)
//
// アプリデータ(ノード設定・連絡先・メッセージ履歴)はクライアントの
// スナップショットと一緒に Vault へ暗号化して保存する(§24)。

use kamelio_client::{Client, PeerDevice};
use kamelio_core::hybrid::HybridVerifyingKey;
use kamelio_core::keys::AccountId;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_core::objects::{Destination, Poll};
use kamelio_crypto::x25519::X25519PublicKey;
use kamelio_net::protocol::mailbox_id_for;
use kamelio_net::BoxedNodeClient;
use kamelio_tor::addr::NodeAddr;
use kamelio_tor::mode::CommMode;
use serde::Serialize;
use unicode_segmentation::UnicodeSegmentation;

use crate::{now, AppState};

// 子モジュールのパスは明示する(ブラウザ版は #[path] でこのファイルを取り込むため、
// 暗黙の探索位置がネイティブと変わる)。
#[path = "engine/devices.rs"]
pub(crate) mod devices;
#[path = "engine/groups.rs"]
pub(crate) mod groups;
#[path = "engine/media.rs"]
pub(crate) mod media;
#[path = "engine/social.rs"]
pub(crate) mod social;
#[path = "engine/spaces.rs"]
pub(crate) mod spaces;

#[path = "engine/extras.rs"]
pub(crate) mod extras;
#[path = "engine/nodes.rs"]
pub(crate) mod nodes;
#[path = "engine/timeline.rs"]
pub(crate) mod timeline;
#[path = "engine/moderation.rs"]
pub(crate) mod moderation;
#[cfg(all(test, not(kamelio_web)))]
#[path = "engine/e2e_tests.rs"]
mod e2e_tests;
pub use social::PostInfo;

// ---------------------------------------------------------------------------
// アプリデータ(Vault 内永続化)
// ---------------------------------------------------------------------------

/// 連絡先の端末情報。検証鍵は受信メッセージの帰属判定に使う。
/// 連絡先ごとに保持する端末の上限。リンクできる端末数 + ディスカバリの
/// ばらつき分。DM の名乗り・追加・復号・転送のすべてでこの上限に揃える
/// (揃っていないと、転送のサイズ上限を超えて端末リンクが壊れる)。
pub(crate) const MAX_CONTACT_DEVICES: usize = kamelio_client::social::MAX_LINKED_DEVICES + 3;

#[derive(Clone, PartialEq, Eq)]
pub struct ContactDevice {
    pub device_id_hex: String,
    pub vk_hex: String,
}

#[derive(Clone)]
pub struct Contact {
    pub account_hex: String,
    pub display_name: String,
    pub devices: Vec<ContactDevice>,
    /// 公開プロフィールの自己紹介・アバター参照(タイムライン同期で更新)。
    pub bio: String,
    pub avatar: String,
    /// タイムラインに投稿を表示する(フォロー中)。外しても DM はできる。
    pub follow: bool,
    /// 相互検証(§14)で照合済みにした端末鍵の指紋(空 = 未検証)。鍵が変わると外れる。
    pub verified_fp: String,
    /// 最後に採用したプロフィールの署名済み版(古い版での巻き戻しを防ぐ)。
    pub profile_version: u64,
}

#[derive(Clone)]
pub struct StoredMessage {
    pub id: String,
    pub peer_hex: String,
    pub from_me: bool,
    pub body: String,
    pub at: u64,
    /// 添付の参照(media.rs の形式。復号鍵を含むので Vault の外に出さない)。
    pub atts: Vec<String>,
    /// 自分の発言がまだ相手のどの端末の配送先にも置けていない。
    /// 受信した発言と旧 Vault の発言は false(送信済みとして表示)で後方互換を保つ。
    pub unsent: bool,
}

/// 通知(手元で導出する。ノードは通知の存在を知らない)。
#[derive(Clone)]
pub struct Notif {
    pub id: String,
    /// "like" / "reply" / "repost" / "group_invite" / "group_removed" /
    /// "device_linked" / "device_revoked"。
    pub kind: String,
    /// 相手のアカウント(16 進。無ければ空)。
    pub actor_hex: String,
    /// 関係する投稿のキー(social.rs の形式。無ければ空)。
    pub post_key: String,
    /// 補足(返信の本文の抜粋・グループ ID など)。
    pub text: String,
    pub at: u64,
    /// 出来事そのものの時刻(反応を乗せた投稿の created_at。0 なら不明)。
    /// at は届いた時刻で未読水位に使うが、OS 通知は「いま起きたこと」だけに
    /// 出したいので、初回同期や復元でまとめて届いた過去の反応を弾く判定にはこちらを使う。
    pub event_at: u64,
}

/// ブックマーク(手元だけ)。キャッシュから消えても表示できるよう内容も持つ。
#[derive(Clone)]
pub struct Bookmark {
    pub key: String,
    pub author_hex: String,
    pub body: String,
    pub at: u64,
    pub atts: Vec<String>,
    pub created_at: u64,
    pub device_sequence: u64,
    pub poll: Option<Poll>,
    /// poll の有無まで保存したか(古い Vault では不明。次回表示時に取り直す)。
    pub poll_known: bool,
}

/// 端末ラベルの最大文字数(UI 表示と Vault 肥大化防止)。
pub(crate) const MAX_DEVICE_LABEL_CHARS: usize = 40;

/// 端末ラベルから除外すべき書式制御文字(BiDi 制御・行/段落区切り・BOM 等)。
fn is_disallowed_label_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// 端末ラベルを正規化する(制御文字・BiDi 書式文字の除去、前後空白除去、文字数/バイト数上限)。
pub(crate) fn sanitize_device_label(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !is_disallowed_label_char(*c)).collect();
    let trimmed = cleaned.trim();
    let mut out = String::new();
    for c in trimmed.chars().take(MAX_DEVICE_LABEL_CHARS) {
        if out.len() + c.len_utf8() > 160 {
            break;
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

/// 同じアカウントにリンクした自分の別端末(§18)。端末リストの組み立てに使う。
#[derive(Clone)]
pub struct OwnDevice {
    pub device_hex: String,
    pub vk_hex: String,
    pub ikx_hex: String,
    pub pq_hex: String,
    pub added: u64,
    /// この端末でリンクを追加した時点の基準版(ノード上の検証済みリストの最大版と
    /// ローカルの公開版の大きい方。旧 Vault の端末は 0)。この端末がその端末を含む
    /// 端末リストを公開するまでは、他の端末が出した新しめのリストに載っていないことを
    /// 解除とみなさない(古い兄弟端末の公開がリンク直後の端末を落とすのを防ぐ)。
    pub added_version: u64,
    /// この端末が最後に成功して公開した端末リストのうち、この端末を含んだ版
    /// (0 = まだ含んで公開していない)。含んで公開した後の欠落は、古い兄弟端末の
    /// 公開ではなく本物の解除として扱う(`merge_devices`)。
    pub published_version: u64,
    /// 利用者が付けた端末名(空なら未設定)。手元管理用。
    pub label: String,
}

/// グループの返信参照(本文に埋め込むスナップショット)。
/// 表示では参照先が手元の履歴にあればそちらを優先する(偽造抜粋対策)。
#[derive(Clone, Debug, PartialEq)]
pub struct GroupReplyRef {
    /// 参照先の送信者(アカウント hex)。
    pub sender: String,
    /// 参照先のメッセージ ID(8 バイトの hex 16 文字)。
    pub mid: String,
    /// 参照先本文の抜粋(140 文字以内)。
    pub excerpt: String,
    /// 参照先の送信時刻。
    pub at: u64,
}

#[derive(Clone)]
pub struct StoredGroupMessage {
    pub id: String,
    pub group_hex: String,
    pub sender_hex: String,
    pub body: String,
    pub at: u64,
    /// エンベロープのメッセージ ID(返信の参照先になる。旧平文には無い)。
    pub mid: Option<String>,
    /// 送信時に埋め込まれた返信参照のスナップショット。
    pub reply: Option<GroupReplyRef>,
}

// --- グループ平文のエンベロープ ---
//
// 先頭 3 バイトが 0xFF 'K' '1' なら版管理つきエンベロープ、valid UTF-8 なら
// 旧来の平文、どちらでもなければ捨てる。エンベロープの内側は CBOR マップ
// `{v:1, t:"msg"|"read", ...}`。攻撃者入力なので、型・長さを全部確かめる。

const GROUP_ENVELOPE_MAGIC: &[u8] = &[0xFF, b'K', b'1'];
const GROUP_REPLY_EXCERPT_CHARS: usize = 140;
/// DM・グループで利用者に見せる本文の上限(書記素クラスタ単位)。
pub(crate) const MAX_MESSAGE_GRAPHEMES: usize = 1000;
/// 暗号化前の平文が無制限に育たないようにする硬い上限(結合絵文字の連鎖対策)。
pub(crate) const MAX_MESSAGE_BYTES: usize = 8192;

#[derive(Clone, Debug, PartialEq)]
enum GroupEnvelope {
    Message {
        mid: String,
        body: String,
        reply: Option<GroupReplyRef>,
    },
    Read {
        wm: u64,
    },
}

fn valid_mid(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn random_mid() -> String {
    let r: [u8; 8] = kamelio_crypto::rng::random_bytes();
    hex_encode(&r)
}

/// 利用者が送る DM・グループ本文の上限。書記素数は UI と同じ拡張書記素クラスタで数え、
/// 結合絵文字の連鎖で平文が異常に大きくなる場合に備えてバイト数も別途締める。
fn validate_message_body(body: &str) -> Result<(), String> {
    if UnicodeSegmentation::graphemes(body, true).count() > MAX_MESSAGE_GRAPHEMES {
        return Err("メッセージが長すぎます(1000 文字まで)".into());
    }
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(
            "メッセージが長すぎます(結合文字が多い場合は 1000 文字未満でも送れないことがあります)"
                .into(),
        );
    }
    Ok(())
}

fn encode_group_envelope(v: &GroupEnvelope) -> Vec<u8> {
    use kamelio_cbor::Value;
    let mut fields = vec![("v", Value::Uint(1))];
    match v {
        GroupEnvelope::Message { mid, body, reply } => {
            fields.push(("t", Value::text("msg")));
            fields.push(("id", Value::text(mid.clone())));
            fields.push(("body", Value::text(body.clone())));
            if let Some(r) = reply {
                fields.push((
                    "re",
                    Value::map(vec![
                        ("s", Value::text(r.sender.clone())),
                        ("id", Value::text(r.mid.clone())),
                        ("x", Value::text(r.excerpt.clone())),
                        ("at", Value::Uint(r.at)),
                    ]),
                ));
            }
        }
        GroupEnvelope::Read { wm } => {
            fields.push(("t", Value::text("read")));
            fields.push(("wm", Value::Uint(*wm)));
        }
    }
    let mut out = GROUP_ENVELOPE_MAGIC.to_vec();
    out.extend(kamelio_cbor::encode(&Value::map(fields)).unwrap_or_default());
    out
}

fn decode_reply_ref(v: &kamelio_cbor::Value) -> Option<GroupReplyRef> {
    let sender = v.get_text("s")?.to_ascii_lowercase();
    let mid = v.get_text("id")?.to_ascii_lowercase();
    if hex_to_account(&sender).is_none() || !valid_mid(&mid) {
        return None;
    }
    let excerpt = v.get_text("x")?;
    if excerpt.chars().count() > GROUP_REPLY_EXCERPT_CHARS {
        return None;
    }
    Some(GroupReplyRef {
        sender,
        mid,
        excerpt: excerpt.to_string(),
        at: v.get_uint("at")?,
    })
}

fn decode_group_envelope(bytes: &[u8]) -> Option<GroupEnvelope> {
    let v = kamelio_cbor::decode_with_limits(bytes, 64 * 1024, 16).ok()?;
    if v.get_uint("v") != Some(1) {
        return None;
    }
    match v.get_text("t") {
        Some("msg") => {
            let mid = v.get_text("id")?.to_ascii_lowercase();
            let body = v.get_text("body")?;
            if !valid_mid(&mid) || body.len() > MAX_MESSAGE_BYTES {
                return None;
            }
            let reply = match v.get("re") {
                None => None,
                Some(r) => Some(decode_reply_ref(r)?),
            };
            Some(GroupEnvelope::Message {
                mid,
                body: body.to_string(),
                reply,
            })
        }
        Some("read") => Some(GroupEnvelope::Read {
            wm: v.get_uint("wm")?,
        }),
        _ => None,
    }
}

/// 復号したグループ平文の解釈。制御・旧平文・新版を混在で扱う。
enum GroupPlaintext {
    Message {
        mid: Option<String>,
        body: String,
        reply: Option<GroupReplyRef>,
    },
    Read {
        wm: u64,
    },
    Drop,
}

/// DM の既読水位を記録する。フォロー外 DM を受け付ける設計なので、
/// 見知らぬ送信者に保存領域を埋めさせないよう、連絡先・確かめ済みの送信者だけを対象にする。
/// `trusted_session_account` は、受信したセッション自体にアカウント帰属がある場合だけ
/// 立てる(開始側が確立時に選んだ相手、または端末リスト検証後に返信した相手。
/// ネットワーク上の名乗りではない)。水位が進んだときだけ true を返す。
fn record_dm_read_impl(
    d: &mut AppData,
    peer_hex: &str,
    wm: u64,
    trusted_session_account: bool,
) -> bool {
    let wm = wm.min(now().saturating_add(MAX_CLOCK_SKEW_SECS));
    if wm == 0 || hex_to_account(peer_hex).is_none() {
        return false;
    }
    let known = trusted_session_account
        || d.contacts.iter().any(|c| c.account_hex == peer_hex)
        || d.sender_map.iter().any(|x| x.account_hex == peer_hex);
    if !known {
        return false;
    }
    let advanced = if let Some(pos) = d.dm_read.iter().position(|(p, _)| p == peer_hex) {
        let (_, old) = d.dm_read.remove(pos);
        // 水位は単調増加。比較だけで、加算はしない。
        let next = old.max(wm);
        d.dm_read.push((peer_hex.to_string(), next));
        next > old
    } else {
        d.dm_read.push((peer_hex.to_string(), wm));
        true
    };
    if d.dm_read.len() > MAX_DM_READ {
        let drop = d.dm_read.len() - MAX_DM_READ;
        d.dm_read.drain(..drop);
    }
    advanced
}

fn record_dm_read(d: &mut AppData, peer_hex: &str, wm: u64) -> bool {
    record_dm_read_impl(d, peer_hex, wm, false)
}

/// セッション帰属を信頼根拠にして水位を記録する(開始側が確立時に選んだ相手。
/// sacct の端末リスト検証を待たないが、名乗りそのものを信用する経路ではない)。
fn record_session_dm_read(d: &mut AppData, peer_hex: &str, wm: u64) -> bool {
    record_dm_read_impl(d, peer_hex, wm, true)
}

/// 送信者の端末鍵をまだ確かめていない DM の既読水位。
/// 名乗り(sacct)だけでは信用せず、DmSender クレームの検証が済んでから `dm_read` に移す。
#[derive(Clone)]
pub struct UnverifiedDmRead {
    /// 送信端末の検証鍵の仮の印("unknown:" + 16 進の先頭)。
    pub tag: String,
    /// 送信者が名乗ったアカウント(hex)。
    pub account_hex: String,
    pub wm: u64,
}

/// 未検証の既読水位を保持する。検証待ちのクレームと同じく Vault に残すが、
/// 相手由来なので件数を有界化する。同じ端末からの分は最大水位だけを残す。
fn record_unverified_dm_read(d: &mut AppData, tag: &str, account_hex: &str, wm: u64) {
    let wm = wm.min(now().saturating_add(MAX_CLOCK_SKEW_SECS));
    if wm == 0 || !is_unknown_peer_tag(tag) || hex_to_account(account_hex).is_none() {
        return;
    }
    if let Some(pos) = d
        .unverified_dm_reads
        .iter()
        .position(|p| p.tag == tag && p.account_hex == account_hex)
    {
        let mut p = d.unverified_dm_reads.remove(pos);
        p.wm = p.wm.max(wm);
        d.unverified_dm_reads.push(p);
    } else {
        d.unverified_dm_reads.push(UnverifiedDmRead {
            tag: tag.to_string(),
            account_hex: account_hex.to_string(),
            wm,
        });
    }
    if d.unverified_dm_reads.len() > MAX_UNVERIFIED_DM_READS {
        let drop = d.unverified_dm_reads.len() - MAX_UNVERIFIED_DM_READS;
        d.unverified_dm_reads.drain(..drop);
    }
}

/// 端末鍵の仮の印が検証鍵(hex)に対応するか。仮の印は先頭 16 文字までの短縮。
fn unknown_tag_matches_vk(tag: &str, vk_hex: &str) -> bool {
    tag.strip_prefix("unknown:").is_some_and(|prefix| {
        !prefix.is_empty() && prefix.len() <= 16 && vk_hex.starts_with(prefix)
    })
}

fn unverified_dm_read_is_verified(d: &AppData, p: &UnverifiedDmRead) -> bool {
    d.sender_map
        .iter()
        .any(|x| x.tag == p.tag && x.account_hex == p.account_hex)
        || d.contacts.iter().any(|c| {
            c.account_hex == p.account_hex
                && c.devices
                    .iter()
                    .any(|dev| unknown_tag_matches_vk(&p.tag, &dev.vk_hex))
        })
}

/// 検証が済んだ送信者の保留水位を `dm_read` に移す。水位が進んだときだけ true。
fn apply_verified_pending_dm_reads(d: &mut AppData) -> bool {
    let mut advanced = false;
    let mut i = 0;
    while i < d.unverified_dm_reads.len() {
        if !unverified_dm_read_is_verified(d, &d.unverified_dm_reads[i]) {
            i += 1;
            continue;
        }
        let p = d.unverified_dm_reads.remove(i);
        if record_dm_read(d, &p.account_hex, p.wm) {
            advanced = true;
        }
    }
    advanced
}

/// グループの既読水位を現在の名簿に揃える。`roster` は自分を除く現在の
/// メンバーのアカウント(hex。重複していてもよい)。名簿から外れた相手の水位を残すと、
/// 32 人の保存枠を使い切ったまま新しいメンバーの水位を覚えられないことがある。
fn prune_group_read_to_roster(d: &mut AppData, group_hex: &str, roster: &[String]) {
    let Some(pos) = d.group_read.iter().position(|(g, _)| *g == group_hex) else {
        return;
    };
    let empty = {
        let (_, ms) = &mut d.group_read[pos];
        ms.retain(|(sender, _)| roster.iter().any(|member| member == sender));
        ms.is_empty()
    };
    if empty {
        d.group_read.remove(pos);
    }
}

fn parse_group_plaintext(bytes: &[u8]) -> GroupPlaintext {
    if bytes.starts_with(GROUP_ENVELOPE_MAGIC) {
        return match decode_group_envelope(&bytes[GROUP_ENVELOPE_MAGIC.len()..]) {
            Some(GroupEnvelope::Message { mid, body, reply }) => GroupPlaintext::Message {
                mid: Some(mid),
                body,
                reply,
            },
            Some(GroupEnvelope::Read { wm }) => GroupPlaintext::Read { wm },
            None => GroupPlaintext::Drop,
        };
    }
    match std::str::from_utf8(bytes) {
        Ok(body) if body.len() <= MAX_MESSAGE_BYTES => GroupPlaintext::Message {
            mid: None,
            body: body.to_string(),
            reply: None,
        },
        _ => GroupPlaintext::Drop,
    }
}

/// Vault にクライアント状態と一緒に保存するアプリ側データ。
/// 容量は利用者の操作でしか増えないが、上限を設けてスナップショットが
/// Vault 上限(16 MiB)を超えないようにする。
/// 連絡先でない DM の送信者として、端末リストで確かめたアカウント。
#[derive(Clone)]
pub struct SenderResolution {
    /// 仮の印("unknown:" + 端末鍵の短縮)。確かめる前に届いたメッセージの移し替えに使う。
    pub tag: String,
    pub account_hex: String,
    /// 確かめた時点の表示名(連絡先でない相手なので、会話一覧はこれで出す)。
    pub name: String,
    pub at: u64,
}

/// sender_map の上限(連投で埋められないように)。
pub const MAX_SENDER_MAP: usize = 64;

/// 検証済みで手元に保持する ModFlag(判定に必要な部分だけ)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredModFlag {
    pub key: String,
    pub author_hex: String,
    /// 署名した端末(device ID の 16 進)。端末がリストから外れたら
    /// その端末の過去のフラグは集計から外すため、検証時に必ず残す。
    pub device_hex: String,
    pub target_kind: String,
    pub target_hex: String,
    pub category: u64,
    pub created_at: u64,
}

/// 購読中 ModList の、ある取得版の現状態(add から del を引いたもの)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredModListState {
    pub account_hex: String,
    pub seq: u64,
    pub targets: Vec<(String, String)>,
}

pub struct AppData {
    pub nodes: Vec<String>,
    pub contacts: Vec<Contact>,
    pub messages: Vec<StoredMessage>,
    /// 通信モード(§5)。既定は standard。
    pub comm_mode: CommMode,
    /// デスクトップ版で Tor(Arti)経由でノードに接続するか(既定 false)。
    /// 通信モードとは別軸。Web/Android では読み込み時に false へ落とす。
    pub tor_enabled: bool,
    /// 端末リストの公開版(単調増加)。ノードは同版の再公開を拒否するため、
    /// 公開のたびに進める。ローカルで管理し、ノードの巻き戻しに騙されない。
    /// 公開に失敗した試行でも進むため、解除の検出や内容の新旧判定には使わない。
    pub device_list_version: u64,
    /// 検証済み・公開済みで内容を取り込んだ端末リストの最大版(旧 Vault は 0)。
    /// `device_list_version` と違い公開失敗の試行では進まない。
    pub device_list_known_version: u64,
    /// リンクされた新しい端末が自分の解除を判定する版の基準(この版より新しい
    /// 自分不在のリストで解除とみなす)。最初の公開に成功するまでの間だけ使う。
    /// 公開失敗の試行(device_list_version)とは独立。
    pub link_baseline_version: u64,
    /// プレキーバンドルの公開 epoch(同じく単調増加が必要)。
    pub bundle_epoch: u64,
    /// 補充したプレキーバンドルをまだ公開できていない(再試行用)。
    pub bundle_dirty: bool,
    /// ピア交換で自動発見したノード(到達確認済みのものだけ)。
    /// 手動設定 nodes とは別に保持し、UI で区別できるようにする。
    pub discovered_nodes: Vec<String>,
    /// ノードごとの接続の記録(順番の決定・落ちたノードを避けるため。`nodes.rs`)。
    pub node_health: Vec<nodes::NodeHealth>,
    /// 最後に公開した表示名・自己紹介(自動再公開に使う)。空なら未公開。
    pub profile_name: String,
    pub profile_bio: String,
    /// 識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を最後に公開した時刻。
    pub last_identity_publish: u64,
    /// 端末解除などで識別情報の再公開が未完了(公開に成功したら下ろす)。
    pub identity_dirty: bool,
    /// 自分の投稿の期限を最後に延長した時刻。
    pub last_post_refresh: u64,
    /// 表示名の取り戻し(自動再公開導入前に公開したアカウント向け)を確認済み。
    pub profile_lookup_done: bool,
    /// 自動再公開を最後に試みた時刻(保存しない。アカウントごとの再試行間隔)。
    pub last_republish_attempt: u64,
    /// 公開情報が期限切れで、自動では出し直せない(利用者の再公開が必要)。
    pub needs_manual_publish: bool,
    /// 投稿の期限延長の続きの位置(この連番以下が未処理。0 = 最新から)。
    pub post_refresh_cursor: u64,
    /// タイムライン同期の位置(著者・端末ごと)。
    pub feed_cursors: Vec<FeedCursor>,
    /// 検証済みの投稿の手元キャッシュ(新しい順に上限まで)。
    pub timeline: Vec<CachedPost>,
    /// ブロックしたアカウント(16 進)。DM は捨て、投稿は表示しない。
    pub blocked: Vec<String>,
    /// 相手を探すときだけ使うノード(招待リンクで相手を見つけた場所)。自分の接続先・
    /// メールボックスの登録先・公開する配送先には使わない。
    pub lookup_nodes: Vec<String>,
    /// ブロックした相手の端末検証鍵の指紋(アカウント, SHA-256(鍵) — どちらも 16 進)。
    /// 連絡先から外した後も DM を捨てるため。解除はアカウント単位で行う。鍵そのもの
    /// (約 2 KB)ではなく固定長の指紋にして、Vault の容量を圧迫しない。
    pub blocked_vks: Vec<(String, String)>,
    /// グループメッセージの履歴(復号済み)。
    pub group_messages: Vec<StoredGroupMessage>,
    /// 招待を受けたが、自分のシード配布がまだのグループ。
    /// メンバーは各自のシードを配布しないと他メンバーに検証してもらえない。
    /// 名簿更新との順序逆転で受信側に捨てられることがあるため、届いても
    /// すぐにはやめず、成功した配布を一定回数重ねてから終える。
    pub pending_seed_groups: Vec<PendingSeedDist>,
    /// 解散通知が未達の相手(手元は破棄済み・再送待ち)。最大 16 件。
    pub pending_group_dissolves: Vec<PendingGroupDissolve>,
    /// 招待を受けたが、まだ承認も拒否もしていないグループ。
    /// 承認するまでシードを配布せず(参加の意思表示はシード配布が兼ねる)、
    /// グループの一覧にも出さない。拒否すれば退出と同じ片付けになる。
    pub pending_group_invites: Vec<PendingGroupInvite>,
    /// 公開プロフィールのアバター参照(空 = なし)。自動再公開でも同じものを出す。
    pub profile_avatar: String,
    /// 通知(新しい順ではなく追加順。上限つき)。
    pub notifications: Vec<Notif>,
    /// 通知を最後に見た時刻(これより新しいものが未読)。
    pub notif_seen_at: u64,
    /// 通知一覧の変更世代(プロセス内のみ。Vault には保存しない)。
    /// 通知の追加・更新・削除のたびに `social::bump_notif_rev` で進め、
    /// フロントへの変更通知とポーリングの検出に使う。
    pub notif_rev: u64,
    /// 最後にフロントへ知らせた(またはポーリングが検出した)通知の変更世代。
    /// フロントへの通知はちょうど 1 回に間引くために使う(保存しない)。
    pub notif_reported_rev: u64,
    /// 期限切れメッセージの消去をメモリには反映したが、Vault への保存が
    /// まだ成功していない(再起動で古い内容が戻らないよう、次の poll で
    /// 保存をやり直す。プロセス内のみで Vault には保存しない)。
    pub expired_purge_dirty: bool,
    /// 通知画面の同期でフォロー中タイムラインを最後に取得した時刻(保存しない)。
    pub last_notif_timeline_sync: u64,
    /// 自分のいいね・リポストの、対象ごとの最終操作(表示の正本。キャッシュが間引かれても残る)。
    /// リンク済みの他端末の操作も同期で届いた自分の投稿からマージする(新しい操作が勝つ)。
    pub my_like_ops: Vec<ReactionOp>,
    pub my_repost_ops: Vec<ReactionOp>,
    /// 自分の投票操作(リンク済み端末の操作もマージする。対象ごとに数件残し、
    /// 削除されたら 1 つ前に戻る)。
    pub my_vote_ops: Vec<VoteOp>,
    pub bookmarks: Vec<Bookmark>,
    /// 自分が公開した添付(投稿・アバター)。保管期限の延長に使う。
    pub own_attachments: Vec<String>,
    pub last_attachment_refresh: u64,
    /// 添付の期限延長を最後に試した時刻(失敗時の再試行間隔用。成功時刻と分ける)。
    pub last_attachment_attempt: u64,
    /// リンク済みの自分の別端末。
    pub own_devices: Vec<OwnDevice>,
    /// この端末自身の表示名(空なら未設定)。
    pub this_device_label: String,
    /// 端末として登録済みだが転送の預け入れが終わっていないリンク。
    pub pending_link_transfers: Vec<PendingLinkTransfer>,
    /// 解除した自分の端末(端末リストを組み直すときに戻さない)。
    pub revoked_devices: Vec<String>,
    /// 解除済み(引退済み)端末の過去投稿検証用情報。DeviceList に載せて公開する。
    pub retired_devices: Vec<kamelio_core::objects::RetiredDevice>,
    /// この端末が最後に公開に成功した端末リストの版(0 = 未公開)。
    pub own_dl_published: u64,
    /// この端末が別の端末から解除された(以後は公開・送信しない)。
    pub device_revoked: bool,
    /// 自分の投稿を「みんなの投稿」に載せる(既定でオン。投稿の visibility を "listed" にする)。
    pub list_publicly: bool,
    /// 「みんなの投稿」で返信を表示しない(手元の表示設定。公開そのものには効かない)。
    pub public_hide_replies: bool,
    /// 連絡先でない相手からの DM を受け付けるか(既定でオン)。
    pub dm_open: bool,
    /// フォロー中一覧をプロフィール拡張(PROFILE_EXT)で公開するか(既定でオン)。
    pub publish_following: bool,
    /// フォロワー一覧をプロフィール拡張(PROFILE_EXT)で公開するか(既定でオン)。
    pub publish_followers: bool,
    /// このアカウントが運営している公開ノードのアドレス一覧(任意・空 = 未設定)。
    pub operator_nodes: Vec<String>,
    /// 既読水位を送るか(既定でオン。オフでも受信水位の記録は行う)。
    pub read_receipts: bool,
    /// OS レベルの通知を出すか(既定でオン)。
    pub notify_os: bool,
    /// OS 通知に本文の抜粋を出すか(既定でオン)。
    pub notify_body: bool,
    /// DM で受け取った既読水位(peer_hex → 時刻)。連絡先・確かめ済みの送信者だけ。
    pub dm_read: Vec<(String, u64)>,
    /// 送信者の端末鍵を確かめるまで保留する既読水位(有界)。
    pub unverified_dm_reads: Vec<UnverifiedDmRead>,
    /// グループで受け取った既読水位(group_hex → member_hex → 時刻)。
    pub group_read: Vec<(String, Vec<(String, u64)>)>,
    /// DM の会話を最後に開いた時刻(peer_hex → 時刻。新しく開いたものが後ろ)。
    pub dm_opened: Vec<(String, u64)>,
    /// グループ会話を最後に開いた時刻(group_hex → 時刻。新しく開いたものが後ろ)。
    pub group_opened: Vec<(String, u64)>,
    /// 自動ロックまでの分数(0=ロックしない。既定 0 分=ロックしない)。操作がない時間が続くとロック。
    pub lock_mins: u64,
    /// 閉じるボタンで隠した時点で即ロックするか(既定 false)。
    pub lock_on_close: bool,
    /// 連絡先でない DM の送信者として確かめたアカウント(新しい順)。
    pub sender_map: Vec<SenderResolution>,
    /// 削除した自分の投稿のキー(期限延長で置き直さない・表示しない)。
    pub deleted_posts: Vec<String>,
    /// 自分をフォローしているアカウント(フォローの通知を確かめたもの。手元だけ)。
    pub followers: Vec<extras::Follower>,
    /// 自分の投稿への反応・自分へのメンション(相手からの通知で確かめた投稿)。
    /// フォローしていない相手の反応も数と返信の表示に使う。
    pub inbound: Vec<CachedPost>,
    /// 確かめた削除の対象の同一性キー(著者一致の dl: 参照を持つ投稿から)。
    /// 削除の投稿自体がキャッシュから押し出されても取消しが巻き戻らないよう、
    /// 対象の同一性だけは有界に永続化する。
    pub inbound_deleted: Vec<String>,
    /// 投機的な削除の記録(対象が手元に無く、著者もフォロー外のもの)。
    /// 本実績のある削除(inbound_deleted)とは分けて小さく抑える — シビルが
    /// 架空の対象への削除を量産しても、実績のある取消しの記録を追い出せない。
    pub inbound_deleted_speculative: Vec<String>,
    /// 固定した自分の投稿のキー(空 = 無し)とヘッダー画像の参照。プロフィールの拡張で公開する。
    pub pinned_post: String,
    pub profile_header: String,
    /// プロフィールの拡張の公開版(単調増加)。
    pub profile_ext_version: u64,
    /// フォロー・フォロワー一覧の変化などでプロフィール拡張の再公開が必要
    /// (公開に成功したら消す。失敗しても次の自動再公開でやり直す)。
    pub profile_ext_dirty: bool,
    /// ミュートした語句・アカウント・スレッド(手元だけ)。
    pub muted_words: Vec<String>,
    pub muted_accounts: Vec<String>,
    pub muted_threads: Vec<String>,
    /// DM の消えるメッセージのタイマー (相手, 秒, 設定した時刻)。
    /// タイマーは DM のメタ情報で相手と送り合い、競合は設定時刻の新しい方を
    /// 採用する(双方向に同じタイマーが効く)。秒の 0 は「オフ」の明示で、項目を
    /// 消すとオフが相手に伝わらないため残す。グループの方はこの端末だけの設定。
    pub dm_disappear_secs: Vec<(String, u64, u64)>,
    pub group_disappear_secs: Vec<(String, u64, u64)>,
    /// リスト(手元だけ。メンバーの投稿も同期する)。
    pub lists: Vec<extras::UserList>,
    /// まだ確かめていない相手からの通知(フォロー・解除・反応)。受信の ack より前に
    /// 永続化するので、1 回の受信で確かめきれなかった分も失わない(上限つき)。
    pub pending_claims: Vec<social::Claim>,
    /// 配布・通知が済んでいない自分の投稿(extras::PendingPost)。
    pub pending_posts: Vec<extras::PendingPost>,
    pub mod_flags: Vec<StoredModFlag>,
    /// 自分が発行した有効な ModFlag(取り消し・一覧表示用。上限 256)。
    pub own_mod_flags: Vec<StoredModFlag>,
    /// アカウント対象フラグで折りたたむしきい値(1〜10、既定 2)。
    pub mod_flag_threshold: u8,
    /// センシティブ(category 3)のみの投稿の表示方針("fold" / "show" / "hide")。
    pub mod_sensitive_mode: String,
    /// ローカル ONNX 画像自動モデレーションを有効にするか(既定 false。2026-12 変更)。
    pub mod_image_safety_enabled: bool,
    /// ローカル AI 判定を有効にしたとき、性的な画像(NSFW)を隠すか(既定 true)。
    pub mod_image_nsfw_enabled: bool,
    /// ローカル AI 判定を有効にしたとき、グロテスク・衝撃的な画像(NSFL)を隠すか(既定 true)。
    pub mod_image_nsfl_enabled: bool,
    /// PDQ 知覚ハッシュのブラックリスト照合を有効にするか(既定 true)。
    pub mod_pdq_enabled: bool,
    /// PDQ ハミング距離しきい値(0〜64、既定 31)。
    pub mod_pdq_threshold: u8,
    pub mod_list_subscriptions: Vec<String>,
    pub mod_list_states: Vec<StoredModListState>,
    pub mod_list_published_seq: u64,
    pub mod_list_pending_publish: bool,
    pub last_mod_list_refresh: u64,
}

/// pending シード配布の発見対象アカウントと端末単位名簿。
type GroupRosterSnapshot = (Vec<AccountId>, Vec<(AccountId, [u8; 16])>);

/// シード配布の再送状態。重複配布は受信側で no-op(チェーンを巻き戻さ
/// ない)なので、再送しても安全。
#[derive(Clone)]
pub struct PendingSeedDist {
    /// グループ ID(hex)。
    pub group_hex: String,
    /// 全メンバーへの配布に成功した回数。この回数だけ重ねたら終える。
    pub rounds: u8,
    /// 最後に配布を試みた時刻(0 = 未試行。初回は即座に試す)。
    pub last_attempt: u64,
    /// 最初に保留が立った時刻。これから一定期間で打ち切る。
    pub started: u64,
}

/// 作成者退出(解散)でまだ解散配布が届いていない相手。
/// 手元のグループ破棄は先に確定させ、未達の相手へだけ後から再送する。
#[derive(Clone)]
pub struct PendingGroupDissolve {
    pub group_hex: String,
    /// 作成者が署名した解散用の名簿更新配布(外側の 1 対 1 暗号は送るたびに行う)。
    pub payload: Vec<u8>,
    /// 未達のメンバーアカウント(16 進)。未達端末が 1 つでも残っている間だけ載る。
    pub accounts: Vec<String>,
    /// 未達の端末キー(`<account_hex>:<device_id_hex>`)。1 台に届いても他の端末へ
    /// 届くまでは再送を続けるため端末単位で持つ(旧データには無いので空になりうる)。
    pub devices: Vec<String>,
    pub started: u64,
    pub last_attempt: u64,
}

/// 承認待ちのグループ招待。暗号状態は配布を受けた時点で端末に届いている
/// (配送は押しつけなので避けられない)が、承認するまで参加の意思表示
/// (シード配布)をせず、一覧にも出さない。拒否すれば作成者に通知が行き、
/// 名簿から外されて以後のメッセージは読めなくなる。
#[derive(Clone)]
pub struct PendingGroupInvite {
    /// グループ ID(hex)。
    pub group_hex: String,
    /// 招待してきたアカウント(hex)。
    pub inviter_hex: String,
    /// 招待者が確かめ済みか(連絡先・関連付け済みの相手、または端末リストで照合済み)。
    /// 未確かなら UI はその旨を警告する(成り済ましの招待を防ぐ)。
    pub verified: bool,
    /// 受けた時刻。
    pub at: u64,
}

/// 端末リンクで登録済みだが、新しい端末への転送を預けきれていないもの。
/// 登録の永続化をコミット点にするため、転送本体と預け入れケイパビリティも
/// 同じ Vault に残し、ロック解除後の poll で再送する。
#[derive(Clone)]
pub struct PendingLinkTransfer {
    pub node: String,
    pub master: zeroize::Zeroizing<[u8; 32]>,
    pub blob: Vec<u8>,
    /// 大容量転送時の 2 チャンク目以降の暗号化済み blob(1 チャンク転送時は空)。
    pub extra_blobs: Vec<Vec<u8>>,
    pub device_hex: String,
    pub started: u64,
    pub last_attempt: u64,
}

/// シード配布の成功ラウンド数(これだけ重ねたら完了とみなす)。
const SEED_DIST_ROUNDS: u8 = 8;
/// シード配布の再試行間隔(秒)。成功ラウンドを重ねている間の再送用。
const SEED_DIST_RETRY_SECS: u64 = 3600;
/// 一度も全員に届いていない間の再試行間隔(秒)。
const SEED_DIST_FIRST_RETRY_SECS: u64 = 900;
/// シード配布を諦めるまでの期間(秒)。この間オンラインに戻らない
/// メンバーはプロトコル上 v1 では回復できない(再招待が必要)。
const SEED_DIST_GIVEUP_SECS: u64 = 7 * 86400;

impl AppData {
    pub fn new() -> Self {
        AppData {
            nodes: Vec::new(),
            contacts: Vec::new(),
            messages: Vec::new(),
            comm_mode: CommMode::Standard,
            tor_enabled: false,
            device_list_version: 0,
            device_list_known_version: 0,
            link_baseline_version: 0,
            bundle_epoch: 0,
            bundle_dirty: false,
            discovered_nodes: Vec::new(),
            node_health: Vec::new(),
            profile_name: String::new(),
            profile_bio: String::new(),
            last_identity_publish: 0,
            identity_dirty: false,
            last_post_refresh: 0,
            profile_lookup_done: false,
            last_republish_attempt: 0,
            needs_manual_publish: false,
            post_refresh_cursor: 0,
            feed_cursors: Vec::new(),
            timeline: Vec::new(),
            blocked: Vec::new(),
            blocked_vks: Vec::new(),
            lookup_nodes: Vec::new(),
            group_messages: Vec::new(),
            pending_seed_groups: Vec::new(),
            pending_group_dissolves: Vec::new(),
            pending_group_invites: Vec::new(),
            profile_avatar: String::new(),
            notifications: Vec::new(),
            notif_seen_at: 0,
            notif_rev: 0,
            notif_reported_rev: 0,
            expired_purge_dirty: false,
            last_notif_timeline_sync: 0,
            my_like_ops: Vec::new(),
            my_repost_ops: Vec::new(),
            my_vote_ops: Vec::new(),
            bookmarks: Vec::new(),
            own_attachments: Vec::new(),
            last_attachment_refresh: 0,
            last_attachment_attempt: 0,
            own_devices: Vec::new(),
            this_device_label: String::new(),
            pending_link_transfers: Vec::new(),
            revoked_devices: Vec::new(),
            retired_devices: Vec::new(),
            own_dl_published: 0,
            device_revoked: false,
            list_publicly: true,
            public_hide_replies: false,
            dm_open: true,
            publish_following: true,
            publish_followers: true,
            operator_nodes: Vec::new(),
            read_receipts: true,
            notify_os: true,
            notify_body: true,
            dm_read: Vec::new(),
            unverified_dm_reads: Vec::new(),
            group_read: Vec::new(),
            dm_opened: Vec::new(),
            group_opened: Vec::new(),
            lock_mins: 0,
            lock_on_close: false,
            sender_map: Vec::new(),
            deleted_posts: Vec::new(),
            followers: Vec::new(),
            inbound: Vec::new(),
            inbound_deleted: Vec::new(),
            inbound_deleted_speculative: Vec::new(),
            pinned_post: String::new(),
            profile_header: String::new(),
            profile_ext_version: 0,
            profile_ext_dirty: false,
            muted_words: Vec::new(),
            muted_accounts: Vec::new(),
            muted_threads: Vec::new(),
            dm_disappear_secs: Vec::new(),
            group_disappear_secs: Vec::new(),
            lists: Vec::new(),
            pending_claims: Vec::new(),
            pending_posts: Vec::new(),
            mod_flags: Vec::new(),
            own_mod_flags: Vec::new(),
            mod_flag_threshold: kamelio_client::moderation::ACCOUNT_FLAG_FOLD_THRESHOLD as u8,
            mod_sensitive_mode: "fold".into(),
            mod_image_safety_enabled: false,
            mod_image_nsfw_enabled: true,
            mod_image_nsfl_enabled: true,
            mod_pdq_enabled: true,
            mod_pdq_threshold: 31,
            mod_list_subscriptions: Vec::new(),
            mod_list_states: Vec::new(),
            mod_list_published_seq: 0,
            mod_list_pending_publish: false,
            last_mod_list_refresh: 0,
        }
    }
}

/// OS 通知へ渡す内容(フロントがプラットフォームごとの通知 API を呼ぶ)。
#[derive(Serialize, Clone)]
pub struct OsNotification {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub at: u64,
    /// 通知クリック時に開くアプリ内パス(HashRouter のパス。例: `/post/<key>`)。
    pub path: String,
}

/// フロントへ渡す OS 通知イベント。受信処理中に別アカウントへ切り替わった
/// 通知を新しいセッションへ出さないよう、集めたアカウントを明示する。
#[derive(Serialize, Clone)]
pub struct OsNotificationsEvent {
    pub account: String,
    pub items: Vec<OsNotification>,
}

/// 通知の保持上限。
pub(crate) const MAX_NOTIFICATIONS: usize = 300;
/// いいね・リポストの記録の上限。
pub(crate) const MAX_REACTIONS: usize = 4000;
/// ブックマークの上限。
pub(crate) const MAX_BOOKMARKS: usize = 500;
/// 期限延長の対象として覚える自分の添付の上限。
pub(crate) const MAX_OWN_ATTACHMENTS: usize = 512;
/// 1 件の投稿・メッセージにつけられる添付の数。
pub(crate) const MAX_ATTS_PER_ITEM: usize = 4;

/// タイムライン同期の位置。キーは著者アカウント・端末ごとに 1 ずつ増える
/// (アプリは device_sequence + 1、CLI は device_sequence を使うが、どちらも
/// 連続なので、キーの順にたどってハッシュ連鎖を確かめればよい)。
#[derive(Clone)]
pub struct FeedCursor {
    pub author_hex: String,
    pub device_hex: String,
    /// 次に取りに行く投稿キーの連番部分。
    pub next_key: u64,
    /// 直前に受理した投稿のハッシュと、次に期待する device_sequence。
    pub last_hash: [u8; 32],
    pub next_seq: u64,
    /// まだ連鎖の起点を受理していない(初回・欠落の後)。
    pub unanchored: bool,
    /// 同じ連番に別内容の署名済み投稿があった(分岐)。この端末の同期を止める。
    pub broken: bool,
    /// 初回の起点探しの途中(0 = 済み)。このキー未満を、新しい方から続けて探す。
    /// 第三者がキーに置いたごみで探索の上限を使い切らされても、次回続きから探せる。
    pub search_below: u64,
}

/// 自分の反応(いいね・リポスト)の、対象 1 件についての最終操作。
/// 操作は公開投稿の参照として署名つきで出るため、リンク済みの他端末の分も
/// 同期で届く。スタンプ(投稿時刻, 端末連番, 端末)の新しい操作が今の状態
/// (ノード側の集計と同じく時刻・連番で決め、同値は端末の順で決めうちにする)。
#[derive(Clone)]
pub struct ReactionOp {
    /// 反応の対象の投稿キー。
    pub target: String,
    /// 最終操作が「つける」なら true(「外す」なら false)。
    pub on: bool,
    pub at: u64,
    pub seq: u64,
    pub dev: String,
}

/// 自分の投票 1 件。同じ対象への操作は数件残し、最後のものが削除・無効なら
/// 1 つ前の有効なものに戻る。スタンプは署名済みの created_at と device_sequence。
#[derive(Clone)]
pub struct VoteOp {
    pub target: String,
    /// この操作を載せた投票投稿のキー(削除を集計に反映するため)。
    pub post_key: String,
    /// 選んだ選択肢(0 始まり、昇順・重複なし)。
    pub choices: Vec<u32>,
    pub at: u64,
    pub seq: u64,
    pub dev: String,
}

#[derive(Clone)]
pub struct CachedPost {
    pub id: String,
    pub author_hex: String,
    /// 署名した端末(端末リストから外れたら表示しない)。
    pub device_hex: String,
    pub body: String,
    /// 表示用の時刻(未来日付を受信側で抑えたもの)。順序づけには使わない。
    pub at: u64,
    /// 署名済みの作成時刻。poll の検証と投票の順序づけに使う。
    pub created_at: u64,
    /// ノード上の投稿キーの連番部分(他の投稿から参照するときに使う)。
    pub key_seq: u64,
    /// 署名済みの端末連番。key_seq はCLI/アプリで 1 ずれることがあるため、
    /// 投票の順序づけにはこちらを使う。
    pub device_sequence: u64,
    /// 投稿の参照(返信先・リポスト・いいね・添付。social.rs の形式)。
    pub refs: Vec<String>,
    /// 投稿者の付けた閲覧注意(空なら None)。
    pub cw: Option<String>,
    /// 有効な投票(制約違反は核心側で None になっている)。
    pub poll: Option<Poll>,
    /// poll の有無が確かめ済みか。ネットワークから検証して入れたものは true。
    /// 投票機能の前の版が保存したキャッシュは false(poll 不明と「poll が無い」を
    /// 区別できない)で、投票の対象確認では確定扱いせず取り直す。
    pub poll_known: bool,
}

/// 使い捨てプレキー(X25519・ML-KEM それぞれ)の在庫。消費されたら補充して
/// バンドルを出し直す(`refresh_bundle_if_consumed`)。
pub(crate) const PREKEY_STOCK: usize = 20;

/// 自動発見ノードの保持上限。
const MAX_DISCOVERED: usize = 32;
/// タイムライン同期の位置の保持上限((連絡先 + 自分 + リストだけのメンバー) × 端末)。
const MAX_FEED_CURSORS: usize =
    (MAX_CONTACTS + 1 + extras::MAX_LIST_ONLY_SYNC) * MAX_DEVICES_PER_AUTHOR;
/// タイムラインで同期する 1 人あたりの端末数の上限。
const MAX_DEVICES_PER_AUTHOR: usize = 8;
/// 手元に保持する投稿の上限(Vault の容量を圧迫しないよう、新しいものから)。
const MAX_TIMELINE_CACHE: usize = 800;
/// 自分の通常投稿・返信のためにタイムライン内で優先保護する最低枠。
/// 他アカウントの投稿・いいね・リポストが流れても自分の古い返信が押し出されないようにする。
const MAX_OWN_TIMELINE_RESERVE: usize = 250;
/// 相手を探すときだけ使うノードの保持上限。
const MAX_LOOKUP_NODES: usize = 16;
/// 手元に保持する投稿本文の合計の上限(バイト)。
const MAX_TIMELINE_BYTES: usize = 2 * 1024 * 1024;

/// タイムラインを新しい順に並べ、自分の投稿・返信を優先保護しながら上限内に収める。
pub(crate) fn trim_timeline(timeline: &mut Vec<CachedPost>, self_hex: &str) {
    let is_own_post = |p: &CachedPost| -> bool {
        if p.author_hex != self_hex {
            return false;
        }
        let pure_reaction = p.body.is_empty()
            && p.refs.iter().any(|r| {
                r.starts_with("lk:")
                    || r.starts_with("ul:")
                    || r.starts_with("rp:")
                    || r.starts_with("ur:")
                    || r.starts_with("dl:")
                    || r.starts_with("vt:")
            });
        !pure_reaction
    };
    timeline.sort_by_key(|p| std::cmp::Reverse(p.at));
    if timeline.len() > MAX_TIMELINE_CACHE {
        let mut keep = vec![false; timeline.len()];
        let mut kept = 0usize;
        let mut own_kept = 0usize;
        for (i, p) in timeline.iter().enumerate() {
            if own_kept < MAX_OWN_TIMELINE_RESERVE && is_own_post(p) {
                keep[i] = true;
                own_kept += 1;
                kept += 1;
            }
        }
        for (i, flag) in keep.iter_mut().enumerate() {
            if kept >= MAX_TIMELINE_CACHE {
                break;
            }
            if !*flag {
                *flag = true;
                kept += 1;
            }
            let _ = i;
        }
        let mut idx = 0usize;
        timeline.retain(|_| {
            let ok = keep[idx];
            idx += 1;
            ok
        });
    }
    // Vault の容量(16 MiB)を圧迫しないよう、本文の合計でも上限を設ける。
    let mut total = 0usize;
    let mut cut = timeline.len();
    for (i, p) in timeline.iter().enumerate() {
        total += p.body.len() + p.refs.iter().map(|r| r.len()).sum::<usize>();
        if total > MAX_TIMELINE_BYTES {
            cut = i;
            break;
        }
    }
    timeline.truncate(cut);
}
/// ブロックの保持上限。
const MAX_BLOCKED: usize = 1000;
/// 保存する表示名・自己紹介の上限(文字数)。
const MAX_PROFILE_CHARS: usize = 1024;
pub(crate) const MAX_MOD_CW_CHARS: usize = 280;
pub(crate) const MAX_MOD_SUBSCRIPTIONS: usize = 32;
pub(crate) const MAX_STORED_MOD_FLAGS: usize = 4096;
pub(crate) const MAX_STORED_MOD_FLAGS_PER_ACCOUNT: usize = 1024;
/// Vault に保持する購読 ModList 対象の総数上限(32 件の購読がすべて
/// プロトコル上限いっぱいでも、Vault の保存上限を破らないようにする)。
pub(crate) const MAX_STORED_MOD_LIST_TARGETS_TOTAL: usize = 8192;

/// ノードアドレスの形式検査(kamelio-delivery::valid_node_addr と同じ規則)。
/// 到達性は別途プローブで確認する。
/// onion(Tor)は廃止した。`.onion:port` を接続先・シード・リンクに使わない
/// (形式としては残っていても、実効ノード・接続・追加のいずれでも拒否する)。
fn is_onion_node_addr(addr: &str) -> bool {
    let Some((host, _)) = addr.rsplit_once(':') else {
        return false;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    host.to_ascii_lowercase().ends_with(".onion")
}

/// 利用者が追加・保存しようとしているノードに廃止済みの `.onion` が含まれていないか。
fn reject_onion_nodes(nodes: &[String]) -> Result<(), String> {
    match nodes.iter().find(|n| is_onion_node_addr(n)) {
        Some(bad) => Err(format!(
            "オニオン(.onion)ノードは廃止されました。クリアネットのノードを指定してください: {bad}"
        )),
        None => Ok(()),
    }
}

fn valid_node_addr(addr: &str) -> bool {
    if addr.len() < 5 || addr.len() > 320 {
        return false;
    }
    if addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (_, port) = match addr.rsplit_once(':') {
        Some(x) => x,
        None => return false,
    };
    if port.parse::<u16>().is_err() {
        return false;
    }
    !addr.split(':').next().unwrap_or("").is_empty()
}

/// 以前の版のアプリ埋め込みノードが自分のアドレスを記録していたファイル(Vault と同じ
/// ディレクトリ)。アプリ埋め込みノードは廃止した(2026-12)が、残っていれば
/// 自分のノードを接続先に使わないよう読み続ける。
const OWN_NODE_FILE: &str = "own-node.txt";

/// 以前にホストしていたノードのアドレス一覧(廃止済み埋め込みノードとの互換)。
fn own_node_addrs(state: &AppState) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let from_file: Vec<String> = if let Ok(mut cache) = state.own_node_cache.lock() {
        if let Some(cached) = cache.as_ref() {
            cached.clone()
        } else {
            let loaded: Vec<String> =
                crate::platform::read_to_string(&state.vault_dir.join(OWN_NODE_FILE))
                    .map(|body| {
                        body.lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
            *cache = Some(loaded.clone());
            loaded
        }
    } else {
        Vec::new()
    };
    for l in from_file {
        if !is_own_node(&l, &out) {
            out.push(l);
        }
    }
    out
}

fn is_own_node(addr: &str, own: &[String]) -> bool {
    own.iter().any(|o| o.eq_ignore_ascii_case(addr.trim()))
}

/// 相手を探すときに当たるノード: 実効ノードの後ろに探索専用のノードを足したもの。
/// 自分の接続先・登録先・配送先には `effective_nodes` を使うこと。
fn search_nodes(d: &AppData, own: &[String]) -> Vec<String> {
    let mut out = effective_nodes(d, own);
    for n in &d.lookup_nodes {
        if !out.contains(n) && !is_own_node(n, own) && !is_onion_node_addr(n) {
            out.push(n.clone());
        }
    }
    out
}

/// 手動 + 自動発見の実効ノード一覧(重複なし、上限つき)。
///
/// 巡回は逐次接続なので、アクティブに使う数は現実的な上限に絞る。
/// 手動設定を優先し、発見分はその後ろに並ぶ(発見リスト自体は
/// 予備として多めに保持する)。
const MAX_EFFECTIVE: usize = 16;
///
/// `own` はこのアプリ自身がホストしているノードのアドレス(`own_node_addrs`)。
/// 自分のノードは手動設定・発見のどちらから来ても除外する。配送先に入ると
/// 公開プロフィールに「このアカウントの配送先 = このオニオンノード」と載り、
/// 分離回路での告知が無意味になる(ノードの稼働時間 = アプリの起動時間 =
/// 利用者のオンライン時間が、アカウント ID を知る誰からでも観測できる)。
fn effective_nodes(d: &AppData, own: &[String]) -> Vec<String> {
    // 優先順位: 手動設定 → 公式シード・自動発見(健康な順)。
    // 手動は利用者の明示的な選択なので最優先(利用者の順のまま)。公式は運用の保守する
    // 既知良好なノード、発見は到達確認済みだが無印のピア。どちらも接続の記録で並べ、
    // 続けてつながらないものは後ろに回す(`nodes::order_effective`)。
    let mut seen: Vec<String> = Vec::new();
    let mut pick = |list: &[String]| -> Vec<String> {
        let mut v = Vec::new();
        for a in list {
            if !seen.contains(a) && !is_own_node(a, own) {
                seen.push(a.clone());
                v.push(a.clone());
            }
        }
        v
    };
    let manual = pick(&d.nodes);
    let seeds = pick(&seed_addrs());
    let discovered = pick(&d.discovered_nodes);
    nodes::order_effective(d, manual, seeds, discovered, MAX_EFFECTIVE)
}

/// メッセージ履歴の上限(全体)。古いものから落とす。
const MAX_MESSAGES: usize = 2000;
/// DM の既読水位の保持上限(連絡先・確かめ済み送信者のみ記録するが、二重の有界化)。
const MAX_DM_READ: usize = 256;
/// 送信者検証待ちの既読水位の保持上限(検証待ちクレームの上限に揃える)。
const MAX_UNVERIFIED_DM_READS: usize = 256;
/// 参加グループ数の上限(クライアントの有界化と同じ)。
const MAX_GROUPS: usize = 16;
/// 会話を開いた記録の上限(LRU。DM・グループそれぞれ)。
const MAX_OPENED: usize = 256;

fn opened_at(items: &[(String, u64)], key: &str) -> u64 {
    items
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, ts)| *ts)
        .unwrap_or(0)
}

/// 開いた時刻を LRU で記録する。古いものから捨て、再び開いた会話は新しい側へ移す。
fn upsert_opened(items: &mut Vec<(String, u64)>, key: &str, ts: u64) {
    if let Some(pos) = items.iter().position(|(k, _)| k == key) {
        items.remove(pos);
    }
    items.push((key.to_string(), ts));
    if items.len() > MAX_OPENED {
        let drop = items.len() - MAX_OPENED;
        items.drain(..drop);
    }
}

/// DM に未読があるか。未読の元になるのは相手からの発言だけで、
/// ブロック・ミュートした相手では立てない。
pub(crate) fn dm_has_unread(d: &AppData, peer: &str) -> bool {
    if d.blocked.iter().any(|x| x == peer) || d.muted_accounts.iter().any(|x| x == peer) {
        return false;
    }
    let opened = opened_at(&d.dm_opened, peer);
    let now_ts = now();
    d.messages.iter().any(|m| {
        m.peer_hex == peer
            && !m.from_me
            && m.at > opened
            && !extras::is_dm_expired(d, peer, m.at, now_ts)
    })
}

/// 会話一覧に出る DM のうち未読のある件数(list_conversations と同じ対象)。
pub(crate) fn unread_dm_count(d: &AppData) -> usize {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut count = 0usize;
    for c in d
        .contacts
        .iter()
        .filter(|c| !d.blocked.contains(&c.account_hex))
    {
        seen.insert(c.account_hex.as_str());
        if dm_has_unread(d, &c.account_hex) {
            count += 1;
        }
    }
    for x in d.sender_map.iter() {
        if d.blocked.contains(&x.account_hex) || !seen.insert(x.account_hex.as_str()) {
            continue;
        }
        if !d.messages.iter().any(|m| m.peer_hex == x.account_hex) {
            continue;
        }
        if dm_has_unread(d, &x.account_hex) {
            count += 1;
        }
    }
    count
}

/// グループに未読があるか。自分の発言では立たず、ブロック・ミュートした
/// メンバーの発言でも立たない。
pub(crate) fn group_has_unread(d: &AppData, group_hex: &str, self_hex: &str) -> bool {
    let opened = opened_at(&d.group_opened, group_hex);
    let now_ts = now();
    d.group_messages.iter().any(|m| {
        m.group_hex == group_hex
            && m.sender_hex != self_hex
            && m.at > opened
            && !d.blocked.contains(&m.sender_hex)
            && !d.muted_accounts.contains(&m.sender_hex)
            && !extras::is_group_msg_expired(d, group_hex, m.at, now_ts)
    })
}

/// 開いた会話を既読にする。`latest` はその会話に届いている相手の最新発言の時刻で、
/// わずかに未来の時刻の発言を開いた直後から未読に戻さないように開いた実時刻と大きい方を取る。
/// 変化があったときだけ Vault に書く(開いている間の定期呼び出しで毎回書かない)。
///
/// 呼び出し側は persist_lock を保持し、`gen` は会話を開いた操作を始めた世代。
/// 世代の再確認・opened の更新・Vault 永続化を同じ critical section に入れる
/// (切り替え後のアカウントへ、切り替え前に開いていた会話の記録を書かない)。
fn note_dm_opened_locked(
    state: &AppState,
    gen: u64,
    peer: &str,
    latest: u64,
) -> Result<(), String> {
    if latest == 0 {
        return Ok(());
    }
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let opened = now().max(latest);
    let changed = with_app_data(state, |d| {
        let cur = opened_at(&d.dm_opened, peer);
        if cur != 0 && latest <= cur {
            return false;
        }
        upsert_opened(&mut d.dm_opened, peer, opened);
        true
    })?;
    if changed {
        crate::persist_vault_locked(state)?;
    }
    Ok(())
}

fn note_group_opened_locked(
    state: &AppState,
    gen: u64,
    group_hex: &str,
    latest: u64,
) -> Result<(), String> {
    if latest == 0 {
        return Ok(());
    }
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let opened = now().max(latest);
    let changed = with_app_data(state, |d| {
        let cur = opened_at(&d.group_opened, group_hex);
        if cur != 0 && latest <= cur {
            return false;
        }
        upsert_opened(&mut d.group_opened, group_hex, opened);
        true
    })?;
    if changed {
        crate::persist_vault_locked(state)?;
    }
    Ok(())
}

const MAX_CONTACTS: usize = 200;
const MAX_NODES: usize = 8;

fn hex_encode(b: &[u8]) -> String {
    // 1 バイトごとに format! するとヒープ確保がバイト数だけ走る。同一性の照合は
    // 描画・同期のたびに繰り返し呼ばれるので、1 回の確保で書き切る。
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for &x in b {
        out.push(HEX[(x >> 4) as usize] as char);
        out.push(HEX[(x & 0xf) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()
}

fn hex_to_account(s: &str) -> Option<AccountId> {
    let b = hex_decode(s)?;
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Some(out)
}

// --- AppData の CBOR ---

fn ad_texts(v: &kamelio_cbor::Value, key: &str) -> Vec<String> {
    match v.get(key) {
        Some(kamelio_cbor::Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_text().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn texts(v: &[String]) -> kamelio_cbor::Value {
    kamelio_cbor::Value::Array(
        v.iter()
            .map(|t| kamelio_cbor::Value::text(t.clone()))
            .collect(),
    )
}

fn reaction_ops_cbor(ops: &[ReactionOp]) -> kamelio_cbor::Value {
    use kamelio_cbor::Value;
    Value::Array(
        ops.iter()
            .map(|o| {
                Value::map(vec![
                    ("t", Value::text(o.target.clone())),
                    ("on", Value::Uint(u64::from(o.on))),
                    ("at", Value::Uint(o.at)),
                    ("sq", Value::Uint(o.seq)),
                    ("dv", Value::text(o.dev.clone())),
                ])
            })
            .collect(),
    )
}

fn reaction_ops_from_cbor(v: &kamelio_cbor::Value, key: &str) -> Vec<ReactionOp> {
    let mut out = Vec::new();
    if let Some(kamelio_cbor::Value::Array(items)) = v.get(key) {
        for i in items.iter().take(MAX_REACTIONS) {
            let Some(t) = i.get_text("t") else { continue };
            out.push(ReactionOp {
                target: t.to_string(),
                on: i.get_uint("on").unwrap_or(0) != 0,
                at: i.get_uint("at").unwrap_or(0),
                seq: i.get_uint("sq").unwrap_or(0),
                dev: i.get_text("dv").unwrap_or("").to_string(),
            });
        }
    }
    out
}

fn vote_ops_cbor(ops: &[VoteOp]) -> kamelio_cbor::Value {
    use kamelio_cbor::Value;
    Value::Array(
        ops.iter()
            .map(|o| {
                Value::map(vec![
                    ("t", Value::text(o.target.clone())),
                    ("pk", Value::text(o.post_key.clone())),
                    (
                        "ch",
                        Value::Array(o.choices.iter().map(|c| Value::Uint(*c as u64)).collect()),
                    ),
                    ("at", Value::Uint(o.at)),
                    ("sq", Value::Uint(o.seq)),
                    ("dv", Value::text(o.dev.clone())),
                ])
            })
            .collect(),
    )
}

fn vote_ops_from_cbor(v: &kamelio_cbor::Value, key: &str) -> Vec<VoteOp> {
    let mut out = Vec::new();
    if let Some(kamelio_cbor::Value::Array(items)) = v.get(key) {
        for i in items.iter().take(MAX_REACTIONS) {
            let (Some(t), Some(pk)) = (i.get_text("t"), i.get_text("pk")) else {
                continue;
            };
            if social::parse_post_key(t).is_none() || social::parse_post_key(pk).is_none() {
                continue;
            }
            let choices: Vec<u32> = match i.get("ch") {
                Some(kamelio_cbor::Value::Array(xs)) => xs
                    .iter()
                    .take(8)
                    .filter_map(|x| x.as_uint().and_then(|n| u32::try_from(n).ok()))
                    .collect(),
                _ => Vec::new(),
            };
            if choices.is_empty() || choices.windows(2).any(|w| w[0] >= w[1]) {
                continue;
            }
            social::merge_vote_op(
                &mut out,
                t,
                pk,
                &choices,
                i.get_uint("at").unwrap_or(0),
                i.get_uint("sq").unwrap_or(0),
                i.get_text("dv").unwrap_or(""),
            );
        }
    }
    out
}

pub(crate) fn poll_to_cbor(poll: &Poll) -> kamelio_cbor::Value {
    use kamelio_cbor::Value;
    Value::map(vec![
        (
            "options",
            Value::Array(
                poll.options
                    .iter()
                    .map(|o| Value::text(o.clone()))
                    .collect(),
            ),
        ),
        ("end", Value::Uint(poll.end)),
        ("multi", Value::Bool(poll.multi)),
    ])
}

pub(crate) fn poll_from_cbor(v: &kamelio_cbor::Value, created_at: u64) -> Option<Poll> {
    let options: Vec<String> = match v.get("options") {
        Some(kamelio_cbor::Value::Array(xs)) => xs
            .iter()
            .map(|x| x.as_text().map(str::to_string))
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let poll = Poll {
        options,
        end: v.get_uint("end")?,
        multi: matches!(v.get("multi"), Some(kamelio_cbor::Value::Bool(true))),
    };
    poll.valid_at(created_at).then_some(poll)
}

/// アプリデータを CBOR バイト列に変換する。
/// 返り値とエンコード中の値ツリーは破棄時にゼロ化される
/// (端末リンク転送の共有秘密を含むため)。
pub fn app_data_to_cbor(d: &AppData) -> zeroize::Zeroizing<Vec<u8>> {
    use kamelio_cbor::Value;
    let operator_nodes = sanitize_operator_nodes(&d.operator_nodes);
    let operator_legacy = operator_nodes.first().cloned().unwrap_or_default();
    let nodes = Value::Array(d.nodes.iter().map(|n| Value::text(n.clone())).collect());
    let contacts = Value::Array(
        d.contacts
            .iter()
            .map(|c| {
                Value::map(vec![
                    ("account", Value::text(c.account_hex.clone())),
                    ("name", Value::text(c.display_name.clone())),
                    ("bio", Value::text(c.bio.clone())),
                    ("av", Value::text(c.avatar.clone())),
                    ("fo", Value::Uint(c.follow as u64)),
                    ("vfp", Value::text(c.verified_fp.clone())),
                    ("pv", Value::Uint(c.profile_version)),
                    (
                        "devices",
                        Value::Array(
                            c.devices
                                .iter()
                                .map(|dev| {
                                    Value::map(vec![
                                        ("id", Value::text(dev.device_id_hex.clone())),
                                        ("vk", Value::text(dev.vk_hex.clone())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    let messages = Value::Array(
        d.messages
            .iter()
            .map(|m| {
                Value::map(vec![
                    ("id", Value::text(m.id.clone())),
                    ("peer", Value::text(m.peer_hex.clone())),
                    ("me", Value::Uint(m.from_me as u64)),
                    ("body", Value::text(m.body.clone())),
                    ("at", Value::Uint(m.at)),
                    ("att", texts(&m.atts)),
                    ("uns", Value::Uint(m.unsent as u64)),
                ])
            })
            .collect(),
    );
    // 自分で構築した値のエンコードは失敗しえないが、パニックは避けて
    // 空バイト列にする(その場合アプリデータが空に戻るだけで、
    // クライアントの暗号状態には影響しない)。
    let mode_text = match d.comm_mode {
        CommMode::Standard => "standard",
        CommMode::Relay => "relay",
    };
    let mut fields: Vec<(&str, Value)> = extras::encode(d);
    fields.extend(vec![
        ("nodes", nodes),
        (
            "dnodes",
            Value::Array(
                d.discovered_nodes
                    .iter()
                    .map(|n| Value::text(n.clone()))
                    .collect(),
            ),
        ),
        ("contacts", contacts),
        ("messages", messages),
        ("mode", Value::text(mode_text)),
        ("tor", Value::Uint(d.tor_enabled as u64)),
        ("dlver", Value::Uint(d.device_list_version)),
        ("dlkn", Value::Uint(d.device_list_known_version)),
        ("dlbl", Value::Uint(d.link_baseline_version)),
        ("bepoch", Value::Uint(d.bundle_epoch)),
        (
            "gmsgs",
            Value::Array(
                d.group_messages
                    .iter()
                    .map(|m| {
                        Value::map(vec![
                            ("id", Value::text(m.id.clone())),
                            ("group", Value::text(m.group_hex.clone())),
                            ("sender", Value::text(m.sender_hex.clone())),
                            ("body", Value::text(m.body.clone())),
                            ("at", Value::Uint(m.at)),
                            ("mid", Value::text(m.mid.clone().unwrap_or_default())),
                            (
                                "re",
                                match &m.reply {
                                    Some(r) => Value::map(vec![
                                        ("s", Value::text(r.sender.clone())),
                                        ("id", Value::text(r.mid.clone())),
                                        ("x", Value::text(r.excerpt.clone())),
                                        ("at", Value::Uint(r.at)),
                                    ]),
                                    None => Value::map(Vec::<(&str, Value)>::new()),
                                },
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "dmread",
            Value::Array(
                d.dm_read
                    .iter()
                    .map(|(p, ts)| {
                        Value::map(vec![
                            ("p", Value::text(p.clone())),
                            ("ts", Value::Uint(*ts)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "udr",
            Value::Array(
                d.unverified_dm_reads
                    .iter()
                    .map(|p| {
                        Value::map(vec![
                            ("t", Value::text(p.tag.clone())),
                            ("a", Value::text(p.account_hex.clone())),
                            ("wm", Value::Uint(p.wm)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "dmopened",
            Value::Array(
                d.dm_opened
                    .iter()
                    .map(|(p, ts)| {
                        Value::map(vec![
                            ("p", Value::text(p.clone())),
                            ("ts", Value::Uint(*ts)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "gopened",
            Value::Array(
                d.group_opened
                    .iter()
                    .map(|(g, ts)| {
                        Value::map(vec![
                            ("g", Value::text(g.clone())),
                            ("ts", Value::Uint(*ts)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "gread",
            Value::Array(
                d.group_read
                    .iter()
                    .map(|(g, ms)| {
                        Value::map(vec![
                            ("g", Value::text(g.clone())),
                            (
                                "ms",
                                Value::Array(
                                    ms.iter()
                                        .map(|(m, ts)| {
                                            Value::map(vec![
                                                ("m", Value::text(m.clone())),
                                                ("ts", Value::Uint(*ts)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "psg",
            Value::Array(
                d.pending_seed_groups
                    .iter()
                    .map(|p| {
                        Value::map(vec![
                            ("g", Value::text(p.group_hex.clone())),
                            ("r", Value::Uint(p.rounds as u64)),
                            ("la", Value::Uint(p.last_attempt)),
                            ("st", Value::Uint(p.started)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "pgd",
            Value::Array(
                d.pending_group_dissolves
                    .iter()
                    .map(|p| {
                        Value::map(vec![
                            ("g", Value::text(p.group_hex.clone())),
                            ("b", Value::Bytes(p.payload.clone())),
                            (
                                "m",
                                Value::Array(
                                    p.accounts
                                        .iter()
                                        .map(|a| Value::text(a.clone()))
                                        .collect(),
                                ),
                            ),
                            (
                                "d",
                                Value::Array(
                                    p.devices
                                        .iter()
                                        .map(|d| Value::text(d.clone()))
                                        .collect(),
                                ),
                            ),
                            ("st", Value::Uint(p.started)),
                            ("la", Value::Uint(p.last_attempt)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "pgi",
            Value::Array(
                d.pending_group_invites
                    .iter()
                    .map(|p| {
                        Value::map(vec![
                            ("g", Value::text(p.group_hex.clone())),
                            ("inv", Value::text(p.inviter_hex.clone())),
                            ("vd", Value::Uint(p.verified as u64)),
                            ("at", Value::Uint(p.at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("pname", Value::text(d.profile_name.clone())),
        ("pbio", Value::text(d.profile_bio.clone())),
        ("idpub", Value::Uint(d.last_identity_publish)),
        ("idirty", Value::Uint(d.identity_dirty as u64)),
        ("bdirty", Value::Uint(d.bundle_dirty as u64)),
        ("postref", Value::Uint(d.last_post_refresh)),
        ("plk", Value::Uint(d.profile_lookup_done as u64)),
        ("nmp", Value::Uint(d.needs_manual_publish as u64)),
        ("prc", Value::Uint(d.post_refresh_cursor)),
        (
            "fcur",
            Value::Array(
                d.feed_cursors
                    .iter()
                    .map(|c| {
                        Value::map(vec![
                            ("a", Value::text(c.author_hex.clone())),
                            ("d", Value::text(c.device_hex.clone())),
                            ("k", Value::Uint(c.next_key)),
                            ("h", Value::bytes(c.last_hash.to_vec())),
                            ("s", Value::Uint(c.next_seq)),
                            ("u", Value::Uint(c.unanchored as u64)),
                            ("b", Value::Uint(c.broken as u64)),
                            ("sb", Value::Uint(c.search_below)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "tl",
            Value::Array(
                d.timeline
                    .iter()
                    .map(|p| {
                        let mut m = vec![
                            ("id", Value::text(p.id.clone())),
                            ("a", Value::text(p.author_hex.clone())),
                            ("d", Value::text(p.device_hex.clone())),
                            ("body", Value::text(p.body.clone())),
                            ("at", Value::Uint(p.at)),
                            ("ca", Value::Uint(p.created_at)),
                            ("k", Value::Uint(p.key_seq)),
                            ("ds", Value::Uint(p.device_sequence)),
                            ("r", texts(&p.refs)),
                            ("cw", Value::text(p.cw.clone().unwrap_or_default())),
                        ];
                        // poll 不明(旧版の保存分)はキー自体を出さない。Null を書くと
                        // 読み直したとき「poll なし確定」に化けて、旧キャッシュの poll に
                        // 二度と投票できなくなる。
                        if p.poll_known {
                            m.push((
                                "poll",
                                p.poll.as_ref().map(poll_to_cbor).unwrap_or(Value::Null),
                            ));
                        }
                        Value::map(m)
                    })
                    .collect(),
            ),
        ),
        (
            "blk",
            Value::Array(d.blocked.iter().map(|b| Value::text(b.clone())).collect()),
        ),
        (
            "idel",
            Value::Array(
                d.inbound_deleted
                    .iter()
                    .map(|b| Value::text(b.clone()))
                    .collect(),
            ),
        ),
        (
            "idels",
            Value::Array(
                d.inbound_deleted_speculative
                    .iter()
                    .map(|b| Value::text(b.clone()))
                    .collect(),
            ),
        ),
        (
            "lkn",
            Value::Array(
                d.lookup_nodes
                    .iter()
                    .map(|n| Value::text(n.clone()))
                    .collect(),
            ),
        ),
        ("nh", nodes::encode(d)),
        (
            "blkvk",
            Value::Array(
                d.blocked_vks
                    .iter()
                    .map(|(a, vk)| {
                        Value::map(vec![
                            ("a", Value::text(a.clone())),
                            ("vk", Value::text(vk.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("pav", Value::text(d.profile_avatar.clone())),
        (
            "ntf",
            Value::Array(
                d.notifications
                    .iter()
                    .map(|n| {
                        Value::map(vec![
                            ("id", Value::text(n.id.clone())),
                            ("k", Value::text(n.kind.clone())),
                            ("a", Value::text(n.actor_hex.clone())),
                            ("p", Value::text(n.post_key.clone())),
                            ("t", Value::text(n.text.clone())),
                            ("at", Value::Uint(n.at)),
                            ("ea", Value::Uint(n.event_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("nsa", Value::Uint(d.notif_seen_at)),
        ("mlo", reaction_ops_cbor(&d.my_like_ops)),
        ("mro", reaction_ops_cbor(&d.my_repost_ops)),
        ("mvo", vote_ops_cbor(&d.my_vote_ops)),
        (
            "bmk",
            Value::Array(
                d.bookmarks
                    .iter()
                    .map(|b| {
                        let mut m = vec![
                            ("k", Value::text(b.key.clone())),
                            ("a", Value::text(b.author_hex.clone())),
                            ("body", Value::text(b.body.clone())),
                            ("at", Value::Uint(b.at)),
                            ("att", texts(&b.atts)),
                            ("ca", Value::Uint(b.created_at)),
                            ("ds", Value::Uint(b.device_sequence)),
                        ];
                        if b.poll_known {
                            m.push((
                                "poll",
                                b.poll.as_ref().map(poll_to_cbor).unwrap_or(Value::Null),
                            ));
                        }
                        Value::map(m)
                    })
                    .collect(),
            ),
        ),
        ("oat", texts(&d.own_attachments)),
        ("latr", Value::Uint(d.last_attachment_refresh)),
        ("laat", Value::Uint(d.last_attachment_attempt)),
        (
            "odev",
            Value::Array(
                d.own_devices
                    .iter()
                    .map(|o| {
                        let mut m = vec![
                            ("d", Value::text(o.device_hex.clone())),
                            ("vk", Value::text(o.vk_hex.clone())),
                            ("ikx", Value::text(o.ikx_hex.clone())),
                            ("pq", Value::text(o.pq_hex.clone())),
                            ("at", Value::Uint(o.added)),
                            ("av", Value::Uint(o.added_version)),
                            ("pv", Value::Uint(o.published_version)),
                        ];
                        if !o.label.is_empty() {
                            m.push(("lb", Value::text(o.label.clone())));
                        }
                        Value::map(m)
                    })
                    .collect(),
            ),
        ),
        ("tdlb", Value::text(d.this_device_label.clone())),
        (
            "plt",
            Value::Array(
                d.pending_link_transfers
                    .iter()
                    .map(|p| {
                        let mut m = vec![
                            ("node", Value::text(p.node.clone())),
                            ("m", Value::bytes(p.master.to_vec())),
                            ("blob", Value::bytes(p.blob.clone())),
                            ("dev", Value::text(p.device_hex.clone())),
                            ("st", Value::Uint(p.started)),
                            ("at", Value::Uint(p.last_attempt)),
                        ];
                        if !p.extra_blobs.is_empty() {
                            m.push((
                                "eb",
                                Value::Array(
                                    p.extra_blobs
                                        .iter()
                                        .map(|b| Value::bytes(b.clone()))
                                        .collect(),
                                ),
                            ));
                        }
                        Value::map(m)
                    })
                    .collect(),
            ),
        ),
        ("rdev", texts(&d.revoked_devices)),
        (
            "rtdev",
            Value::Array(
                d.retired_devices
                    .iter()
                    .map(|r| {
                        Value::map(vec![
                            ("d", Value::bytes(r.device_id.to_vec())),
                            ("vk", Value::bytes(r.verify_key.clone())),
                            ("ms", Value::Uint(r.max_sequence_exclusive)),
                            ("at", Value::Uint(r.retired_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("odp", Value::Uint(d.own_dl_published)),
        ("drv", Value::Uint(d.device_revoked as u64)),
        ("lpub", Value::Uint(d.list_publicly as u64)),
        ("phr", Value::Uint(d.public_hide_replies as u64)),
        ("dmopen", Value::Uint(d.dm_open as u64)),
        ("pfg", Value::Uint(d.publish_following as u64)),
        ("pfr", Value::Uint(d.publish_followers as u64)),
        ("pf2g", Value::Uint(d.publish_following as u64)),
        ("pf2r", Value::Uint(d.publish_followers as u64)),
        ("opnode", Value::text(operator_legacy)),
        (
            "opnodes",
            Value::Array(operator_nodes.iter().map(|n| Value::text(n.clone())).collect()),
        ),
        ("rr", Value::Uint(d.read_receipts as u64)),
        ("nos", Value::Uint(d.notify_os as u64)),
        ("nbd", Value::Uint(d.notify_body as u64)),
        ("lkm", Value::Uint(d.lock_mins)),
        // 自動ロックの既定値変更(15 分 → ロックしない)後の形式であることを示す。
        // 旧 Vault の lkm=15 は明示設定と区別できないため、読み込み時に一度だけ 0 へ移行する。
        ("lk2", Value::Uint(1)),
        ("lco", Value::Uint(d.lock_on_close as u64)),
        (
            "smap",
            Value::Array(
                d.sender_map
                    .iter()
                    .map(|x| {
                        Value::map(vec![
                            ("t", Value::text(x.tag.clone())),
                            ("a", Value::text(x.account_hex.clone())),
                            ("n", Value::text(x.name.clone())),
                            ("at", Value::Uint(x.at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "mfl",
            Value::Array(
                d.mod_flags
                    .iter()
                    .map(|f| {
                        Value::map(vec![
                            ("k", Value::text(f.key.clone())),
                            ("a", Value::text(f.author_hex.clone())),
                            ("d", Value::text(f.device_hex.clone())),
                            ("tk", Value::text(f.target_kind.clone())),
                            ("t", Value::text(f.target_hex.clone())),
                            ("c", Value::Uint(f.category)),
                            ("at", Value::Uint(f.created_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("mlsub", texts(&d.mod_list_subscriptions)),
        (
            "mlst",
            Value::Array(
                d.mod_list_states
                    .iter()
                    .map(|l| {
                        Value::map(vec![
                            ("a", Value::text(l.account_hex.clone())),
                            ("s", Value::Uint(l.seq)),
                            (
                                "ts",
                                Value::Array(
                                    l.targets
                                        .iter()
                                        .map(|(k, id)| {
                                            Value::map(vec![
                                                ("k", Value::text(k.clone())),
                                                ("id", Value::text(id.clone())),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("mlps", Value::Uint(d.mod_list_published_seq)),
        ("mlpn", Value::Uint(d.mod_list_pending_publish as u64)),
        ("mlr", Value::Uint(d.last_mod_list_refresh)),
        (
            "omfl",
            Value::Array(
                d.own_mod_flags
                    .iter()
                    .map(|f| {
                        Value::map(vec![
                            ("k", Value::text(f.key.clone())),
                            ("a", Value::text(f.author_hex.clone())),
                            ("d", Value::text(f.device_hex.clone())),
                            ("tk", Value::text(f.target_kind.clone())),
                            ("t", Value::text(f.target_hex.clone())),
                            ("c", Value::Uint(f.category)),
                            ("at", Value::Uint(f.created_at)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("mfth", Value::Uint(d.mod_flag_threshold as u64)),
        ("msmd", Value::text(d.mod_sensitive_mode.clone())),
        // 旧版とのダウングレード互換のため旧キー "mise" も書き、新版は "mis2" を読む。
        ("mise", Value::Uint(u64::from(d.mod_image_safety_enabled))),
        ("mis2", Value::Uint(u64::from(d.mod_image_safety_enabled))),
        ("minw", Value::Uint(u64::from(d.mod_image_nsfw_enabled))),
        ("minl", Value::Uint(u64::from(d.mod_image_nsfl_enabled))),
        ("mpdq", Value::Uint(u64::from(d.mod_pdq_enabled))),
        ("mpdt", Value::Uint(d.mod_pdq_threshold as u64)),
    ]);
    let root = zeroize::Zeroizing::new(Value::map(fields));
    kamelio_cbor::encode_secret(&root)
        .unwrap_or_else(|_| zeroize::Zeroizing::new(Vec::new()))
}

/// アプリデータの CBOR が Vault に収まるよう、収集物を古い方から間引く。
/// Vault のペイロード(16 MiB)にはクライアントスナップショットも入るので、
/// アプリデータはその半分までに抑える。再取得できるタイムラインキャッシュを
/// まず捨て、次に通知で確かめた投稿、足りなければグループ・DM の古いものを捨てる。
/// (これをしないと、履歴の増えた Vault がデコード上限とシール上限の間で
/// 読めない・書けない状態に陥る)
pub fn enforce_cbor_budget(d: &mut AppData) -> zeroize::Zeroizing<Vec<u8>> {
    const APP_DATA_BUDGET: usize = 8 * 1024 * 1024;
    let mut encoded = app_data_to_cbor(d);
    if encoded.len() <= APP_DATA_BUDGET {
        return encoded;
    }
    loop {
        // timeline は新しい順 — 末尾が古い。messages / group_messages は
        // 追加順 — 先頭が古い。
        if !d.timeline.is_empty() {
            let drop = (d.timeline.len() / 4).max(1);
            let keep = d.timeline.len() - drop;
            d.timeline.truncate(keep);
        } else if !d.inbound.is_empty() {
            // 相手からの通知で確かめた投稿(追加順 — 先頭が古い)。
            let drop = (d.inbound.len() / 4).max(1);
            d.inbound.drain(..drop);
        } else if !d.group_messages.is_empty() {
            let drop = (d.group_messages.len() / 4).max(1);
            d.group_messages.drain(..drop);
        } else if !d.messages.is_empty() {
            let drop = (d.messages.len() / 4).max(1);
            d.messages.drain(..drop);
        } else if d.mod_list_states.iter().any(|s| !s.targets.is_empty()) {
            for st in &mut d.mod_list_states {
                if !st.targets.is_empty() {
                    let drop = (st.targets.len() / 4).max(1);
                    let keep = st.targets.len() - drop;
                    st.targets.truncate(keep);
                }
            }
            // ここから下は会話履歴以外の再取得可能・派生データ。履歴が空でも
            // 8 MiB を超え続けると Vault の 16 MiB 上限を越えて書けなくなるため、
            // 再構築できる項目を古い方から順に間引く。
        } else if !d.mod_flags.is_empty() {
            let drop = (d.mod_flags.len() / 4).max(1);
            d.mod_flags.drain(..drop);
        } else if !d.pending_claims.is_empty() {
            let drop = (d.pending_claims.len() / 4).max(1);
            d.pending_claims.drain(..drop);
        } else if !d.notifications.is_empty() {
            let drop = (d.notifications.len() / 4).max(1);
            d.notifications.drain(..drop);
            social::bump_notif_rev(d);
        } else if !d.bookmarks.is_empty() {
            let drop = (d.bookmarks.len() / 4).max(1);
            d.bookmarks.drain(..drop);
        } else {
            break;
        }
        encoded = app_data_to_cbor(d);
        if encoded.len() <= APP_DATA_BUDGET {
            break;
        }
    }
    encoded
}

/// 連絡先でない相手の仮の印("unknown:" + 端末鍵の 16 進 16 文字まで)。
fn is_unknown_peer_tag(peer: &str) -> bool {
    peer.strip_prefix("unknown:").is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 16 && rest.bytes().all(|c| c.is_ascii_hexdigit())
    })
}

pub fn app_data_from_cbor(bytes: &[u8]) -> AppData {
    use kamelio_cbor::Value;
    let mut out = AppData::new();
    // アプリデータは自分で書いたものだけが来るが、Vault 復号後とはいえ
    // 不正な内容でパニックしないようすべて寛容に読む。
    // Vault に書けるものは読めなければならない。既定の 4 MiB だと、履歴の
    // 増えた Vault が読めずに空のアプリデータで上書きされる(損失)ので、
    // Vault のペイロード上限で読む。
    let Ok(v) = kamelio_cbor::decode_secret_with_limits(
        bytes,
        kamelio_core::vault::MAX_PAYLOAD_LEN,
        64,
    ) else {
        return out;
    };
    out.nodes = ad_texts(&v, "nodes");
    out.nodes.truncate(MAX_NODES);
    out.discovered_nodes = ad_texts(&v, "dnodes");
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("psg") {
        for i in items.iter().take(64) {
            if let Some(g) = i.get("g").and_then(|x| x.as_text()).and_then(hex_to_32) {
                out.pending_seed_groups.push(PendingSeedDist {
                    group_hex: hex_encode(&g),
                    rounds: i.get_uint("r").unwrap_or(0) as u8,
                    last_attempt: i.get_uint("la").unwrap_or(0),
                    started: i.get_uint("st").unwrap_or(0),
                });
            }
        }
    }
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("pgd") {
        for i in items.iter().take(16) {
            let Some(g) = i.get("g").and_then(|x| x.as_text()).and_then(hex_to_32) else {
                continue;
            };
            let payload = i
                .get("b")
                .and_then(|x| x.as_bytes())
                .filter(|b| !b.is_empty() && b.len() <= 16 * 1024)
                .map(|b| b.to_vec());
            let Some(payload) = payload else { continue };
            let mut accounts = ad_texts(i, "m")
                .into_iter()
                .filter_map(|a| hex_to_account(&a).map(|acc| hex_encode(&acc)))
                .collect::<Vec<_>>();
            accounts.sort();
            accounts.dedup();
            let mut devices: Vec<String> = ad_texts(i, "d")
                .into_iter()
                .filter_map(|k| {
                    let (a, dev) = k.split_once(':')?;
                    let acc = hex_to_account(a).map(|acc| hex_encode(&acc))?;
                    let dev_bytes = hex_decode(dev).filter(|b| b.len() == 16)?;
                    Some(format!("{acc}:{}", hex_encode(&dev_bytes)))
                })
                .collect();
            devices.sort();
            devices.dedup();
            if accounts.is_empty() && devices.is_empty() {
                continue;
            }
            out.pending_group_dissolves.push(PendingGroupDissolve {
                group_hex: hex_encode(&g),
                payload,
                accounts,
                devices,
                started: i.get_uint("st").unwrap_or(0),
                last_attempt: i.get_uint("la").unwrap_or(0),
            });
        }
    }
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("pgi") {
        for i in items.iter().take(64) {
            let Some(g) = i.get("g").and_then(|x| x.as_text()).and_then(hex_to_32) else {
                continue;
            };
            let inviter_hex = i
                .get("inv")
                .and_then(|x| x.as_text())
                .and_then(hex_to_account)
                .map(|a| hex_encode(&a))
                .unwrap_or_default();
            out.pending_group_invites.push(PendingGroupInvite {
                group_hex: hex_encode(&g),
                inviter_hex,
                verified: i.get_uint("vd").unwrap_or(0) != 0,
                at: i.get_uint("at").unwrap_or(0),
            });
        }
    }
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("gmsgs") {
        for i in items.iter().take(MAX_MESSAGES) {
            let (Some(id), Some(group), Some(sender), Some(body)) = (
                i.get("id").and_then(|x| x.as_text()),
                i.get("group").and_then(|x| x.as_text()).and_then(hex_to_32),
                i.get("sender")
                    .and_then(|x| x.as_text())
                    .and_then(hex_to_account),
                i.get("body").and_then(|x| x.as_text()),
            ) else {
                continue;
            };
            let mid = i.get_text("mid").unwrap_or("").to_ascii_lowercase();
            let reply = i
                .get("re")
                .filter(|r| !matches!(r, Value::Map(m) if m.is_empty()))
                .and_then(decode_reply_ref);
            out.group_messages.push(StoredGroupMessage {
                id: id.to_string(),
                group_hex: hex_encode(&group),
                sender_hex: hex_encode(&sender),
                body: body.to_string(),
                at: i.get_uint("at").unwrap_or(0),
                mid: if valid_mid(&mid) { Some(mid) } else { None },
                reply,
            });
        }
    }
    out.profile_name = v
        .get_text("pname")
        .unwrap_or("")
        .chars()
        .take(MAX_PROFILE_CHARS)
        .collect();
    out.profile_bio = v
        .get_text("pbio")
        .unwrap_or("")
        .chars()
        .take(MAX_PROFILE_CHARS)
        .collect();
    out.last_identity_publish = v.get_uint("idpub").unwrap_or(0);
    out.identity_dirty = v.get_uint("idirty").unwrap_or(0) != 0;
    out.bundle_dirty = v.get_uint("bdirty").unwrap_or(0) != 0;
    out.last_post_refresh = v.get_uint("postref").unwrap_or(0);
    out.profile_lookup_done = v.get_uint("plk").unwrap_or(0) != 0;
    out.needs_manual_publish = v.get_uint("nmp").unwrap_or(0) != 0;
    out.post_refresh_cursor = v.get_uint("prc").unwrap_or(0);
    if let Some(Value::Array(items)) = v.get("fcur") {
        for c in items.iter().take(MAX_FEED_CURSORS) {
            let (Some(a), Some(dv), Some(k), Some(h), Some(sq)) = (
                c.get_text("a"),
                c.get_text("d"),
                c.get_uint("k"),
                c.get_bytes("h").and_then(|h| <[u8; 32]>::try_from(h).ok()),
                c.get_uint("s"),
            ) else {
                continue;
            };
            out.feed_cursors.push(FeedCursor {
                author_hex: a.to_string(),
                device_hex: dv.to_string(),
                next_key: k,
                last_hash: h,
                next_seq: sq,
                unanchored: c.get_uint("u").unwrap_or(0) != 0,
                broken: c.get_uint("b").unwrap_or(0) != 0,
                search_below: c.get_uint("sb").unwrap_or(0),
            });
        }
    }
    if let Some(Value::Array(items)) = v.get("tl") {
        for p in items.iter().take(MAX_TIMELINE_CACHE) {
            let (Some(id), Some(a), Some(body)) =
                (p.get_text("id"), p.get_text("a"), p.get_text("body"))
            else {
                continue;
            };
            let at = p.get_uint("at").unwrap_or(0);
            let key_seq = p.get_uint("k").unwrap_or(0);
            let created_at = p.get_uint("ca").unwrap_or(at);
            let device_sequence = p
                .get_uint("ds")
                .unwrap_or_else(|| key_seq.saturating_sub(1));
            out.timeline.push(CachedPost {
                id: id.to_string(),
                author_hex: a.to_string(),
                device_hex: p.get_text("d").unwrap_or("").to_string(),
                body: body.to_string(),
                at,
                created_at,
                key_seq,
                device_sequence,
                refs: ad_texts(p, "r"),
                cw: p
                    .get_text("cw")
                    .filter(|x| !x.is_empty())
                    .map(|x| x.chars().take(MAX_MOD_CW_CHARS).collect()),
                poll: if p.get("poll").is_some() {
                    p.get("poll").and_then(|x| poll_from_cbor(x, created_at))
                } else {
                    None
                },
                // 以前の版が保存したキャッシュには poll のキーが無い。無いものは
                // 「poll 不明」として確定扱いしない(投票の対象確認で取り直す)。
                poll_known: p.get("poll").is_some(),
            });
        }
    }
    out.blocked = ad_texts(&v, "blk");
    out.blocked.retain(|b| hex_to_account(b).is_some());
    out.blocked.truncate(MAX_BLOCKED);
    // 削除の記録。形式の合わないものは捨て、上限に収める(いずれも
    // ネットワークから学び直せる知識なので、欠けても安全性は下がるだけ)。
    out.inbound_deleted = ad_texts(&v, "idel");
    out.inbound_deleted
        .retain(|x| social::valid_identity_key(x));
    out.inbound_deleted.truncate(social::MAX_INBOUND_DELETED);
    out.inbound_deleted_speculative = ad_texts(&v, "idels");
    out.inbound_deleted_speculative
        .retain(|x| social::valid_identity_key(x));
    out.inbound_deleted_speculative
        .truncate(social::MAX_INBOUND_DELETED_SPECULATIVE);
    out.lookup_nodes = ad_texts(&v, "lkn");
    out.lookup_nodes
        .retain(|a| valid_node_addr(a) && kamelio_delivery::routable_discovered_addr(a));
    out.lookup_nodes.truncate(MAX_LOOKUP_NODES);
    nodes::decode(&v, &mut out);
    if let Some(Value::Array(items)) = v.get("blkvk") {
        for i in items.iter().take(MAX_BLOCKED * 4) {
            if let (Some(a), Some(vk)) = (i.get_text("a"), i.get_text("vk")) {
                out.blocked_vks.push((a.to_string(), vk.to_string()));
            }
        }
    }
    // 以前の版が保存した、手元のネットワークを指す発見アドレスも読み込み時に捨てる。
    out.discovered_nodes
        .retain(|a| valid_node_addr(a) && kamelio_delivery::routable_discovered_addr(a));
    out.discovered_nodes.truncate(MAX_DISCOVERED);
    out.device_list_version = v.get_uint("dlver").unwrap_or(0);
    out.device_list_known_version = v.get_uint("dlkn").unwrap_or(0);
    out.link_baseline_version = v.get_uint("dlbl").unwrap_or(0);
    out.bundle_epoch = v.get_uint("bepoch").unwrap_or(0);
    // onion(Tor)は廃止した。旧 Onion / Strict(および未知の値)は Standard に読み替える。
    out.comm_mode = match v.get_text("mode") {
        Some("relay") => CommMode::Relay,
        _ => CommMode::Standard,
    };
    // Tor 経由はデスクトップ版だけの機能。他環境(Web/Android)で Vault を持ち込んでも
    // Tor 必須で詰まらないよう、非対応環境では既定(false)として扱う。
    out.tor_enabled = v.get_uint("tor").unwrap_or(0) != 0 && crate::platform::TOR_SUPPORTED;
    if let Some(Value::Array(items)) = v.get("contacts") {
        for c in items.iter().take(MAX_CONTACTS) {
            let account = c.get("account").and_then(|x| x.as_text()).unwrap_or("");
            let name = c.get("name").and_then(|x| x.as_text()).unwrap_or("");
            if hex_to_account(account).is_none() {
                continue;
            }
            let mut devices = Vec::new();
            if let Some(Value::Array(ds)) = c.get("devices") {
                for d in ds.iter().take(MAX_CONTACT_DEVICES) {
                    let id = d.get("id").and_then(|x| x.as_text()).unwrap_or("");
                    let vk = d.get("vk").and_then(|x| x.as_text()).unwrap_or("");
                    if !id.is_empty() && !vk.is_empty() {
                        devices.push(ContactDevice {
                            device_id_hex: id.to_string(),
                            vk_hex: vk.to_string(),
                        });
                    }
                }
            }
            out.contacts.push(Contact {
                account_hex: account.to_string(),
                display_name: name.to_string(),
                devices,
                bio: c
                    .get_text("bio")
                    .unwrap_or("")
                    .chars()
                    .take(MAX_PROFILE_CHARS)
                    .collect(),
                avatar: c.get_text("av").unwrap_or("").to_string(),
                // 以前の版の連絡先はすべてタイムラインに表示していた。
                follow: c.get_uint("fo").unwrap_or(1) != 0,
                verified_fp: c.get_text("vfp").unwrap_or("").to_string(),
                profile_version: c.get_uint("pv").unwrap_or(0),
            });
        }
    }
    out.profile_avatar = v.get_text("pav").unwrap_or("").to_string();
    if let Some(Value::Array(items)) = v.get("ntf") {
        for n in items.iter().take(MAX_NOTIFICATIONS) {
            let (Some(id), Some(k)) = (n.get_text("id"), n.get_text("k")) else {
                continue;
            };
            out.notifications.push(Notif {
                id: id.to_string(),
                kind: k.to_string(),
                actor_hex: n.get_text("a").unwrap_or("").to_string(),
                post_key: n.get_text("p").unwrap_or("").to_string(),
                text: n.get_text("t").unwrap_or("").to_string(),
                at: n.get_uint("at").unwrap_or(0),
                event_at: n.get_uint("ea").unwrap_or(0),
            });
        }
    }
    out.notif_seen_at = v.get_uint("nsa").unwrap_or(0);
    out.my_like_ops = reaction_ops_from_cbor(&v, "mlo");
    out.my_repost_ops = reaction_ops_from_cbor(&v, "mro");
    out.my_vote_ops = vote_ops_from_cbor(&v, "mvo");
    // 移行: 操作の記録が無い頃のキーだけの記録(mlk/mrp)は、時刻 0 の「つけた」操作として
    // 取り込む。同期で届く本物の操作は必ず時刻を持つので、そちらが新しいものとして勝つ。
    for (legacy, ops) in [
        (ad_texts(&v, "mlk"), &mut out.my_like_ops),
        (ad_texts(&v, "mrp"), &mut out.my_repost_ops),
    ] {
        for k in legacy.into_iter().take(MAX_REACTIONS) {
            if !ops.iter().any(|o| o.target == k) {
                ops.push(ReactionOp {
                    target: k,
                    on: true,
                    at: 0,
                    seq: 0,
                    dev: String::new(),
                });
            }
        }
        ops.truncate(MAX_REACTIONS);
    }
    if let Some(Value::Array(items)) = v.get("bmk") {
        for b in items.iter().take(MAX_BOOKMARKS) {
            let (Some(k), Some(a)) = (b.get_text("k"), b.get_text("a")) else {
                continue;
            };
            let at = b.get_uint("at").unwrap_or(0);
            let key_seq = social::parse_post_key(k).map(|x| x.key_seq).unwrap_or(0);
            let created_at = b.get_uint("ca").unwrap_or(at);
            let poll_known = b.get("poll").is_some();
            out.bookmarks.push(Bookmark {
                key: k.to_string(),
                author_hex: a.to_string(),
                body: b.get_text("body").unwrap_or("").to_string(),
                at,
                atts: ad_texts(b, "att"),
                created_at,
                device_sequence: b
                    .get_uint("ds")
                    .unwrap_or_else(|| key_seq.saturating_sub(1)),
                poll: if poll_known {
                    b.get("poll")
                        .and_then(|x| poll_from_cbor(x, created_at))
                } else {
                    None
                },
                poll_known,
            });
        }
    }
    out.own_attachments = ad_texts(&v, "oat");
    out.own_attachments.truncate(MAX_OWN_ATTACHMENTS);
    out.last_attachment_refresh = v.get_uint("latr").unwrap_or(0);
    out.last_attachment_attempt = v.get_uint("laat").unwrap_or(0);
    out.own_dl_published = v.get_uint("odp").unwrap_or(0);
    if let Some(Value::Array(items)) = v.get("odev") {
        for o in items
            .iter()
            .take(kamelio_client::social::MAX_LINKED_DEVICES)
        {
            let (Some(dv), Some(vk), Some(ikx), Some(pq)) = (
                o.get_text("d"),
                o.get_text("vk"),
                o.get_text("ikx"),
                o.get_text("pq"),
            ) else {
                continue;
            };
            let added_version = o.get_uint("av").unwrap_or(0);
            // 旧 Vault には published_version が無い。旧来の判定
            // (own_dl_published > added_version)を後継として引き継ぐ。
            let published_version = match o.get_uint("pv") {
                Some(pv) => pv,
                None if out.own_dl_published > added_version => out.own_dl_published,
                None => 0,
            };
            out.own_devices.push(OwnDevice {
                device_hex: dv.to_string(),
                vk_hex: vk.to_string(),
                ikx_hex: ikx.to_string(),
                pq_hex: pq.to_string(),
                added: o.get_uint("at").unwrap_or(0),
                added_version,
                published_version,
                label: sanitize_device_label(o.get_text("lb").unwrap_or("")),
            });
        }
    }
    out.this_device_label = sanitize_device_label(v.get_text("tdlb").unwrap_or(""));
    if let Some(Value::Array(items)) = v.get("plt") {
        for p in items.iter().take(4) {
            let (Some(node), Some(master), Some(blob), Some(dev)) = (
                p.get_text("node"),
                p.get_bytes("m"),
                p.get_bytes("blob"),
                p.get_text("dev"),
            ) else {
                continue;
            };
            if master.len() != 32 || blob.len() > 1024 * 1024 || dev.len() != 32 {
                continue;
            }
            let mut master_arr = zeroize::Zeroizing::new([0u8; 32]);
            master_arr.copy_from_slice(master);
            let mut extra_blobs = Vec::new();
            if let Some(Value::Array(eb)) = p.get("eb") {
                for b in eb.iter().take(8) {
                    if let Some(raw) = b.as_bytes() {
                        if raw.len() <= 1024 * 1024 {
                            extra_blobs.push(raw.to_vec());
                        }
                    }
                }
            }
            out.pending_link_transfers.push(PendingLinkTransfer {
                node: node.to_string(),
                master: master_arr,
                blob: blob.to_vec(),
                extra_blobs,
                device_hex: dev.to_string(),
                started: p.get_uint("st").unwrap_or(0),
                last_attempt: p.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.revoked_devices = ad_texts(&v, "rdev");
    out.revoked_devices.truncate(64);
    if let Some(Value::Array(items)) = v.get("rtdev") {
        for r in items
            .iter()
            .take(kamelio_core::objects::MAX_RETIRED_DEVICES)
        {
            let (Some(id_b), Some(vk_b), Some(ms)) = (
                r.get_bytes("d"),
                r.get_bytes("vk"),
                r.get_uint("ms"),
            ) else {
                continue;
            };
            let Ok(device_id) = <[u8; 16]>::try_from(id_b) else {
                continue;
            };
            let Ok(vk) = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(vk_b) else {
                continue;
            };
            if ms == 0
                || kamelio_core::keys::device_id_of(&vk) != device_id
                || out.retired_devices.iter().any(|x| x.device_id == device_id)
            {
                continue;
            }
            out.retired_devices.push(kamelio_core::objects::RetiredDevice {
                device_id,
                verify_key: vk_b.to_vec(),
                max_sequence_exclusive: ms,
                retired_at: r.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.device_revoked = v.get_uint("drv").unwrap_or(0) != 0;
    // 旧 Vault は device_list_known_version が無いので、公開成功済みの版から引き継ぐ
    // (device_list_version は失敗した試行でも進むため、既知版には使わない)。
    if out.device_list_known_version == 0 {
        out.device_list_known_version = out.own_dl_published;
    }
    out.device_list_known_version = out.device_list_known_version.max(out.own_dl_published);
    out.list_publicly = v.get_uint("lpub").unwrap_or(1) != 0;
    out.public_hide_replies = v.get_uint("phr").unwrap_or(0) != 0;
    out.dm_open = v.get_uint("dmopen").unwrap_or(1) != 0;
    // 公開の既定はオン。旧キー pfg/pfr は 0.2.5/6 が既定(オフ)を利用者の操作なしに
    // 書き込んでいたため参照しない — 明示的な操作と区別できず、既定の変更が届かない。
    // 新キー pf2g/pf2r はこのバージョン以降の明示的な状態として扱う。
    out.publish_following = v.get_uint("pf2g").unwrap_or(1) != 0;
    out.publish_followers = v.get_uint("pf2r").unwrap_or(1) != 0;
    out.operator_nodes = if let Some(Value::Array(items)) = v.get("opnodes") {
        let raw: Vec<String> = items
            .iter()
            .filter_map(|x| x.as_text().map(str::to_string))
            .collect();
        sanitize_operator_nodes(&raw)
    } else {
        v.get_text("opnode")
            .and_then(|s| normalize_operator_node(s).ok())
            .filter(|s| !s.is_empty())
            .map(|s| vec![s])
            .unwrap_or_default()
    };
    out.read_receipts = v.get_uint("rr").unwrap_or(1) != 0;
    out.notify_os = v.get_uint("nos").unwrap_or(1) != 0;
    out.notify_body = v.get_uint("nbd").unwrap_or(1) != 0;
    if let Some(Value::Array(items)) = v.get("dmread") {
        for x in items.iter().take(MAX_DM_READ) {
            let Some(peer) = x.get_text("p").and_then(hex_to_account) else {
                continue;
            };
            out.dm_read
                .push((hex_encode(&peer), x.get_uint("ts").unwrap_or(0)));
        }
    }
    if let Some(Value::Array(items)) = v.get("udr") {
        for x in items.iter().take(MAX_UNVERIFIED_DM_READS) {
            let tag = x
                .get("t")
                .and_then(|y| y.as_text())
                .unwrap_or("")
                .to_ascii_lowercase();
            let account = x
                .get("a")
                .and_then(|y| y.as_text())
                .unwrap_or("")
                .to_ascii_lowercase();
            if is_unknown_peer_tag(&tag) && hex_to_account(&account).is_some() {
                out.unverified_dm_reads.push(UnverifiedDmRead {
                    tag,
                    account_hex: account,
                    wm: x.get_uint("wm").unwrap_or(0),
                });
            }
        }
    }
    if let Some(Value::Array(items)) = v.get("dmopened") {
        for x in items.iter().take(MAX_OPENED) {
            let Some(peer) = x.get_text("p").and_then(hex_to_account) else {
                continue;
            };
            out.dm_opened
                .push((hex_encode(&peer), x.get_uint("ts").unwrap_or(0)));
        }
    }
    if let Some(Value::Array(items)) = v.get("gopened") {
        for x in items.iter().take(MAX_OPENED) {
            let Some(group) = x.get_text("g").and_then(hex_to_32) else {
                continue;
            };
            out.group_opened
                .push((hex_encode(&group), x.get_uint("ts").unwrap_or(0)));
        }
    }
    if let Some(Value::Array(items)) = v.get("gread") {
        for x in items.iter().take(MAX_GROUPS) {
            let Some(group) = x.get_text("g").and_then(hex_to_32) else {
                continue;
            };
            let mut members: Vec<(String, u64)> = Vec::new();
            if let Some(Value::Array(ms)) = x.get("ms") {
                for m in ms.iter().take(32) {
                    if let Some(member) = m.get_text("m").and_then(hex_to_account) {
                        members.push((hex_encode(&member), m.get_uint("ts").unwrap_or(0)));
                    }
                }
            }
            out.group_read.push((hex_encode(&group), members));
        }
    }
    out.lock_mins = v.get_uint("lkm").unwrap_or(0).min(43200);
    // 旧版の既定(15 分)は明示操作と区別できない。新形式の印が無い Vault では
    // 15 分を既定値とみなして「ロックしない」へ一度だけ移行する(新形式で明示的に
    // 選ばれた 15 分は lk2 があるためそのまま維持される)。
    if v.get("lk2").is_none() && out.lock_mins == 15 {
        out.lock_mins = 0;
    }
    out.lock_on_close = v.get_uint("lco").unwrap_or(0) != 0;
    if let Some(Value::Array(items)) = v.get("smap") {
        for x in items.iter().take(MAX_SENDER_MAP) {
            let tag = x
                .get("t")
                .and_then(|y| y.as_text())
                .unwrap_or("")
                .to_ascii_lowercase();
            let account = x
                .get("a")
                .and_then(|y| y.as_text())
                .unwrap_or("")
                .to_ascii_lowercase();
            // 形の合わないものは捨てる(相手由来ではないが、壊れた Vault で panic しない)。
            if is_unknown_peer_tag(&tag) && hex_to_account(&account).is_some() {
                out.sender_map.push(SenderResolution {
                    tag,
                    account_hex: account,
                    name: x
                        .get("n")
                        .and_then(|y| y.as_text())
                        .unwrap_or("")
                        .chars()
                        .take(MAX_PROFILE_CHARS)
                        .collect(),
                    at: x.get("at").and_then(|y| y.as_uint()).unwrap_or(0),
                });
            }
        }
    }
    if let Some(Value::Array(items)) = v.get("mfl") {
        for f in items.iter().take(MAX_STORED_MOD_FLAGS) {
            let (Some(key), Some(author), Some(device), Some(kind), Some(target)) = (
                f.get_text("k"),
                f.get_text("a").and_then(hex_to_account),
                f.get_text("d"),
                f.get_text("tk"),
                f.get_text("t").and_then(hex_to_32),
            ) else { continue };
            if key.len() != 128 || !key.bytes().all(|c| c.is_ascii_hexdigit()) { continue; }
            if device.len() != 32 || !device.bytes().all(|c| c.is_ascii_hexdigit()) { continue; }
            if !matches!(kind, "account" | "post") { continue; }
            out.mod_flags.push(StoredModFlag {
                key: key.to_string(),
                author_hex: hex_encode(&author),
                device_hex: device.to_string(),
                target_kind: kind.to_string(),
                target_hex: hex_encode(&target),
                category: f.get_uint("c").unwrap_or(0),
                created_at: f.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.mod_list_subscriptions = ad_texts(&v, "mlsub");
    out.mod_list_subscriptions.retain(|a| hex_to_account(a).is_some());
    out.mod_list_subscriptions.truncate(MAX_MOD_SUBSCRIPTIONS);
    if let Some(Value::Array(items)) = v.get("mlst") {
        for l in items.iter().take(MAX_MOD_SUBSCRIPTIONS) {
            let Some(account) = l.get_text("a").and_then(hex_to_account) else { continue };
            let mut targets = Vec::new();
            if let Some(Value::Array(ts)) = l.get("ts") {
                for t in ts.iter().take(kamelio_core::objects::MOD_LIST_MAX_TARGETS_PER_VERSION) {
                    let (Some(kind), Some(id)) = (t.get_text("k"), t.get_text("id").and_then(hex_to_32)) else { continue };
                    if matches!(kind, "account" | "post" | "pdq") {
                        targets.push((kind.to_string(), hex_encode(&id)));
                    }
                }
            }
            out.mod_list_states.push(StoredModListState {
                account_hex: hex_encode(&account),
                seq: l.get_uint("s").unwrap_or(0),
                targets,
            });
        }
    }
    moderation::enforce_mod_list_states_budget(&mut out.mod_list_states);
    out.mod_list_published_seq = v.get_uint("mlps").unwrap_or(0);
    out.mod_list_pending_publish = v.get_uint("mlpn").unwrap_or(0) != 0;
    out.last_mod_list_refresh = v.get_uint("mlr").unwrap_or(0);
    if let Some(Value::Array(items)) = v.get("omfl") {
        for f in items.iter().take(256) {
            let (Some(key), Some(author), Some(device), Some(kind), Some(target)) = (
                f.get_text("k"),
                f.get_text("a").and_then(hex_to_account),
                f.get_text("d"),
                f.get_text("tk"),
                f.get_text("t").and_then(hex_to_32),
            ) else { continue };
            if key.len() != 128 || !key.bytes().all(|c| c.is_ascii_hexdigit()) { continue; }
            if device.len() != 32 || !device.bytes().all(|c| c.is_ascii_hexdigit()) { continue; }
            if !matches!(kind, "account" | "post") { continue; }
            out.own_mod_flags.push(StoredModFlag {
                key: key.to_string(),
                author_hex: hex_encode(&author),
                device_hex: device.to_string(),
                target_kind: kind.to_string(),
                target_hex: hex_encode(&target),
                category: f.get_uint("c").unwrap_or(0),
                created_at: f.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.mod_flag_threshold = v
        .get_uint("mfth")
        .map(|n| n.clamp(1, 10) as u8)
        .unwrap_or(kamelio_client::moderation::ACCOUNT_FLAG_FOLD_THRESHOLD as u8);
    out.mod_sensitive_mode = match v.get_text("msmd") {
        Some("show") => "show".into(),
        Some("hide") => "hide".into(),
        _ => "fold".into(),
    };
    // AI 画像モデレーションは既定オフ。旧キー "mise" は旧版が既定オンを利用者の操作
    // なしに書き込んでいたため、明示的な選択と区別できない(公開フォロー設定の pfg/pfr と
    // 同じ扱い)。新キー "mis2" だけを見て、無ければオフとする。
    out.mod_image_safety_enabled = v.get_uint("mis2").map(|n| n != 0).unwrap_or(false);
    out.mod_image_nsfw_enabled = v.get_uint("minw").map(|n| n != 0).unwrap_or(true);
    out.mod_image_nsfl_enabled = v.get_uint("minl").map(|n| n != 0).unwrap_or(true);
    out.mod_pdq_enabled = v.get_uint("mpdq").map(|n| n != 0).unwrap_or(true);
    out.mod_pdq_threshold = v
        .get_uint("mpdt")
        .map(|n| n.min(64) as u8)
        .unwrap_or(31);
    extras::decode(&v, &mut out);
    if let Some(Value::Array(items)) = v.get("messages") {
        for m in items.iter().take(MAX_MESSAGES) {
            let id = m.get("id").and_then(|x| x.as_text()).unwrap_or("");
            let peer = m.get("peer").and_then(|x| x.as_text()).unwrap_or("");
            let body = m.get("body").and_then(|x| x.as_text()).unwrap_or("");
            let from_me = m.get("me").and_then(|x| x.as_uint()) == Some(1);
            let at = m.get("at").and_then(|x| x.as_uint()).unwrap_or(0);
            // 相手はアカウント ID か、連絡先でない相手の仮の印("unknown:" + 端末鍵の短縮)。
            // 仮の印を捨てると、連絡先に足す前に届いた DM が再起動で消える。
            if !id.is_empty() && (hex_to_account(peer).is_some() || is_unknown_peer_tag(peer)) {
                out.messages.push(StoredMessage {
                    id: id.to_string(),
                    peer_hex: peer.to_string(),
                    from_me,
                    body: body.to_string(),
                    at,
                    atts: ad_texts(m, "att"),
                    unsent: m.get("uns").and_then(|x| x.as_uint()) == Some(1),
                });
            }
        }
    }
    // 通知の重複(旧形式 ID の併存や、解除→再反応で増えた同じ相手・同じ投稿への
    // いいね/リポスト通知)を整理する。既存利用者の Vault に残った重複もここで直る。
    let _ = social::dedupe_notifications(&mut out.notifications);
    out
}

// --- Vault エンベロープ ---
//
// 形式: CBOR 配列 [1, client_snapshot_bytes, app_data_bytes]。
// 旧形式はクライアントスナップショットのマップが直接入っている。
// トップレベルが配列かマップかで確実に見分けられる。

pub fn wrap_envelope(client_snapshot: &[u8], app_data: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    use kamelio_cbor::Value;
    let val = zeroize::Zeroizing::new(Value::Array(vec![
        Value::Uint(1),
        Value::bytes(client_snapshot.to_vec()),
        Value::bytes(app_data.to_vec()),
    ]));
    kamelio_cbor::encode_secret(&val).unwrap_or_else(|_| zeroize::Zeroizing::new(Vec::new()))
}

/// エンベロープを開く。戻り値は (client_snapshot, app_data)。
/// 旧形式(クライアントのみ)なら app_data は空。
pub fn unwrap_envelope(payload: &[u8]) -> Result<(zeroize::Zeroizing<Vec<u8>>, AppData), String> {
    use kamelio_cbor::Value;
    let v = kamelio_cbor::decode_secret_with_limits(
        payload,
        kamelio_client::snapshot::MAX_SNAPSHOT_LEN,
        kamelio_cbor::DEFAULT_MAX_DEPTH,
    )
    .map_err(|_| "bad vault payload")?;
    if let Value::Array(items) = &*v {
        if items.len() == 3 && items[0].as_uint() == Some(1) {
            let client =
                zeroize::Zeroizing::new(items[1].as_bytes().ok_or("bad envelope client")?.to_vec());
            let app = items[2].as_bytes().ok_or("bad envelope app")?;
            return Ok((client, app_data_from_cbor(app)));
        }
    }
    // 旧形式: payload 全体がクライアントスナップショット。
    // 先頭バイトがマップ(0xa0-0xbf 系)であることを確認し、配列なら不正とする。
    if matches!(&*v, Value::Map(_)) {
        return Ok((zeroize::Zeroizing::new(payload.to_vec()), AppData::new()));
    }
    Err("bad vault payload".into())
}

// ---------------------------------------------------------------------------
// ノード接続ヘルパー
// ---------------------------------------------------------------------------

/// 1 回の操作で使う通信経路(Tor 経由か)のスナップショット。
///
/// 操作の途中でロック・アカウント切り替え・Tor 設定の変更が起きても、その操作が
/// 途中から直通接続へ化けないよう、操作開始時に確定した経路だけを使う。
#[derive(Clone, Copy, Debug)]
pub(crate) struct NetRoute {
    tor: bool,
}

impl NetRoute {
    pub(crate) fn from_data(d: &AppData) -> Self {
        NetRoute { tor: d.tor_enabled }
    }

    pub(crate) fn capture(state: &AppState) -> Result<Self, String> {
        state
            .app_data
            .lock()
            .map(|d| Self::from_data(&d))
            .map_err(|_| "lock poisoned".to_string())
    }

    pub(crate) fn via_tor(self, addr: &str) -> bool {
        is_onion_node_addr(addr) || self.tor
    }
}

/// 操作の経路スナップショットと現在の設定のどちらかが Tor を要求しているか。
/// 判定できない(ロックが壊れている)ときは安全側に倒す。
fn route_requires_tor(state: &AppState, route: NetRoute) -> bool {
    route.tor
        || state
            .app_data
            .lock()
            .map(|d| d.tor_enabled)
            .unwrap_or(true)
}

/// このアドレスが `.onion` か、または操作が Tor 経由接続を使うか。
/// `.onion` ノード自体は廃止済み(接続はエラー)。Tor モードでは通常の clearnet ノードも
/// Tor 経由になるため、配布・取得の一部は「Tor 経由ノード」として扱われる。
fn routes_via_tor(route: NetRoute, addr: &str) -> bool {
    route.via_tor(addr)
}

/// 通信モードの送信遅延(§5/§10)を接続の前にかける。
///
/// 観測者が利用者の操作と通信のタイミングを結びつけにくくするため、
/// 0..=max の一様乱数だけ眠る。読み書きどちらの接続にも一律にかける
/// (送信だけ遅らせると、遅延の有無で操作種別が分かってしまう)。
/// 暗号学的な乱数は不要(タイミングのばらつきが目的)。wasm では
/// スレッドの眠りが使えないので何もしない(ゲートウェイ経由で
/// そもそも経路が異なる)。
fn apply_mode_delay(mode: CommMode) {
    let max = mode.delay_level().max_millis();
    if max == 0 {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = max;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::sync::{Mutex, OnceLock};
        static RNG: OnceLock<Mutex<u64>> = OnceLock::new();
        let s = RNG.get_or_init(|| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
                .unwrap_or(0x9e3779b97f4a7c15);
            Mutex::new(t ^ 0x2545f4914f6cdd1d)
        });
        let ms = {
            let mut x = match s.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            // xorshift64
            *x ^= *x << 13;
            *x ^= *x >> 7;
            *x ^= *x << 17;
            *x % (max + 1)
        };
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// ノードに接続する(通常は clearnet TCP 直通。Tor 接続が有効なら組み込み Tor 経由)。
///
/// 続けてつながらなかったノードは、間隔が明けるまで接続せずにすぐ断る(`nodes.rs`)。
/// 落ちたノードで受信・投稿を毎回待たせない)。結果はノードの記録に残す。
/// Tor の起動待ち・Tor 自体の失敗はノードの失敗として数えない(末尾の経路が異なるだけ)。
fn connect_node(state: &AppState, addr: &str, route: NetRoute) -> Result<BoxedNodeClient, String> {
    connect_node_with_health(state, addr, route, true, false)
}

/// 接続結果を健康状態へ記録せず、バックオフ中でも試す `connect_node`。
/// 結果の記録を世代確認後にまとめて行う呼び出し側(`retry_node_connections`)が使う。
fn connect_node_unrecorded(
    state: &AppState,
    addr: &str,
    route: NetRoute,
) -> Result<BoxedNodeClient, String> {
    connect_node_with_health(state, addr, route, false, true)
}

fn connect_node_with_health(
    state: &AppState,
    addr: &str,
    route: NetRoute,
    record_health: bool,
    ignore_backoff: bool,
) -> Result<BoxedNodeClient, String> {
    if is_onion_node_addr(addr) {
        return Err("オニオン(.onion)ノードは廃止されました".into());
    }
    NodeAddr::parse(addr).map_err(|_| "invalid node address".to_string())?;
    let (mode, backed_off, current_tor) = state
        .app_data
        .lock()
        .map(|d| (d.comm_mode, nodes::backed_off(&d, addr, now()), d.tor_enabled))
        .unwrap_or((CommMode::Standard, false, true));
    if backed_off && !ignore_backoff {
        return Err("node unreachable".into());
    }
    // 操作の経路スナップショットと現在の設定のどちらかが Tor を要求していれば Tor のみを使う
    // (古い操作が設定変更・切り替え後に直通へ化けない / 現在 Tor 有効なら直通しない)。
    let use_tor = route.tor || current_tor;
    apply_mode_delay(mode);
    let started = crate::platform::monotonic_ms();
    let r = if use_tor {
        if crate::platform::TOR_SUPPORTED {
            crate::platform::connect_tor(addr, &state.vault_dir)
        } else {
            // 非対応環境で直接接続に落ちると Tor 期待の IP 秘匿が破れるため、接続しない。
            Err(crate::platform::TOR_UNAVAILABLE.to_string())
        }
    } else {
        crate::platform::connect_clearnet(addr)
    };
    let elapsed = crate::platform::monotonic_ms()
        .saturating_sub(started)
        .max(1);
    // ブラウザ版の接続は最初の要求まで通信しないので、成功は要求が通ったときに記録する
    // (ここで記録すると、つながらないノードの失敗の数が毎回 0 に戻る)。
    if record_health {
        match &r {
            Ok(_) if !crate::platform::CONNECT_IS_LAZY => {
                nodes::record(state, addr, nodes::Event::Connected(elapsed))
            }
            Ok(_) => {}
            Err(e)
                if use_tor
                    && (e == crate::platform::TOR_NOT_READY
                        || e == crate::platform::TOR_UNAVAILABLE) =>
            {
                // Tor の準備待ち・Tor 自体の不通。ノードのせいではないので失敗に数えない。
            }
            Err(_) => nodes::record(state, addr, nodes::Event::ConnectFailed),
        }
    }
    r
}

const ROOT_VK_CACHE_CAP: usize = 512;
const DEVICE_LIST_CACHE_CAP: usize = 256;
// 定期同期(30〜60 秒間隔)のたびに全著者の端末リストを取り直さないよう 5 分間保持する。
// キャッシュに無い新端末からの投稿が来た場合は個別に取り直すため追随性は落ちない。
const DEVICE_LIST_CACHE_TTL_SECS: u64 = 300;
/// 端末リストを全ノードから取得できなかったアカウントを再問い合わせしない期間(秒)。
/// 通知の再試行間隔(最短 60 秒)より短くし、あとから公開された端末リストは
/// 次の再試行で通常どおり取得できるようにする。
const DEVICE_LIST_MISS_TTL_SECS: u64 = 45;

fn missing_device_list_cached(state: &AppState, account: &AccountId) -> bool {
    if cfg!(test) {
        return false;
    }
    let Ok(mut miss) = state.missing_device_lists.lock() else {
        return false;
    };
    let t = now();
    match miss.get(account).copied() {
        Some(at) if t.saturating_sub(at) < DEVICE_LIST_MISS_TTL_SECS => true,
        Some(_) => {
            miss.remove(account);
            false
        }
        None => false,
    }
}

fn note_missing_device_list(state: &AppState, account: &AccountId) {
    if cfg!(test) {
        return;
    }
    let Ok(mut miss) = state.missing_device_lists.lock() else {
        return;
    };
    let t = now();
    if miss.len() >= DEVICE_LIST_CACHE_CAP && !miss.contains_key(account) {
        miss.retain(|_, at| t.saturating_sub(*at) < DEVICE_LIST_MISS_TTL_SECS);
        if miss.len() >= DEVICE_LIST_CACHE_CAP {
            miss.clear();
        }
    }
    miss.insert(*account, t);
}

/// 端末リストを取得できたので「欠落」の記憶を消す。
pub(crate) fn clear_missing_device_list(state: &AppState, account: &AccountId) {
    if let Ok(mut miss) = state.missing_device_lists.lock() {
        miss.remove(account);
    }
}

/// ルート検証鍵を取得する(セッション内キャッシュつき)。
/// アカウント ID = SHA-256(ルート検証鍵) の自己証明なので、一度検証できた鍵は不変。
pub(crate) fn cached_root_key(
    state: &AppState,
    conn: &mut BoxedNodeClient,
    account: &AccountId,
) -> kamelio_client::ClientResult<Option<HybridVerifyingKey>> {
    if let Ok(cache) = state.root_vk_cache.lock() {
        if let Some(vk) = cache.get(account) {
            return Ok(Some(vk.clone()));
        }
    }
    let Some(vk) = Client::fetch_root_key(conn, account)? else {
        return Ok(None);
    };
    if let Ok(mut cache) = state.root_vk_cache.lock() {
        if cache.len() >= ROOT_VK_CACHE_CAP && !cache.contains_key(account) {
            cache.clear();
        }
        cache.insert(*account, vk.clone());
    }
    Ok(Some(vk))
}

/// 端末リストのキャッシュだけを調べる(ネットワークには出ない)。
/// 巻き戻しゲート・ルート鍵検証はキャッシュ投入時に済んでいる。
fn device_list_cache_hit(
    state: &AppState,
    account: &AccountId,
) -> Option<(kamelio_core::objects::DeviceList, HybridVerifyingKey)> {
    let rv = state.root_vk_cache.lock().ok()?.get(account)?.clone();
    let dl = state.device_list_cache.lock().ok()?;
    let (at, list) = dl.get(account)?;
    if now().saturating_sub(*at) >= DEVICE_LIST_CACHE_TTL_SECS {
        return None;
    }
    Some((list.clone(), rv))
}

/// 端末リストを必ずネットワークから取得し、クライアントロック外で署名検証したうえで
/// 巻き戻しゲートに通してキャッシュを更新する。
pub(crate) fn fetch_device_list_fresh(
    state: &AppState,
    conn: &mut BoxedNodeClient,
    account: &AccountId,
    expect_gen: u64,
) -> Result<Option<(kamelio_core::objects::DeviceList, HybridVerifyingKey)>, String> {
    let Some(root_vk) =
        cached_root_key(state, conn, account).map_err(|_| "fetch failed".to_string())?
    else {
        return Ok(None);
    };
    let Some((list, hash)) = Client::fetch_device_list_with_root_raw(conn, account, &root_vk)
        .map_err(|_| "fetch failed".to_string())?
    else {
        return Ok(None);
    };
    // ネットワーク待ちのあと、アカウント切替と競合しないよう persist_lock の下で
    // 世代を確認してから巻き戻しゲート・キャッシュ更新を行う(別アカウントのゲート
    // 状態を進めたりキャッシュを汚染したりしない)。
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(state, expect_gen)?;
    with_client(state, |c| {
        c.accept_device_list_gate(account, list.version, hash)
            .map_err(|_| "fetch failed".to_string())
    })?;
    if !cfg!(test) {
        if let Ok(mut cache) = state.device_list_cache.lock() {
            if cache.len() >= DEVICE_LIST_CACHE_CAP && !cache.contains_key(account) {
                let t = now();
                cache.retain(|_, (at, _)| t.saturating_sub(*at) < DEVICE_LIST_CACHE_TTL_SECS);
                if cache.len() >= DEVICE_LIST_CACHE_CAP {
                    cache.clear();
                }
            }
            cache.insert(*account, (now(), list.clone()));
        }
    }
    clear_missing_device_list(state, account);
    Ok(Some((list, root_vk)))
}

/// 端末リストを短期キャッシュ経由で取得する(タイムライン・公開投稿・通知検証用)。
/// `require_device` がキャッシュ内のリストに無ければネットワークから取り直す。
pub(crate) fn cached_device_list(
    state: &AppState,
    conn: &mut BoxedNodeClient,
    account: &AccountId,
    require_device: Option<&[u8; 16]>,
) -> Result<Option<(kamelio_core::objects::DeviceList, HybridVerifyingKey)>, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    if !cfg!(test) {
        let hit = (|| {
            let rv = state.root_vk_cache.lock().ok()?.get(account)?.clone();
            let dl = state.device_list_cache.lock().ok()?;
            let (at, list) = dl.get(account)?;
            if now().saturating_sub(*at) >= DEVICE_LIST_CACHE_TTL_SECS {
                return None;
            }
            if let Some(req) = require_device {
                if !list.devices.iter().any(|d| d.device_id == *req)
                    && !list.retired_devices.iter().any(|r| r.device_id == *req)
                {
                    return None;
                }
            }
            Some((list.clone(), rv))
        })();
        if let Some(res) = hit {
            return Ok(Some(res));
        }
        // 直前に全ノードから取得できなかった相手は、同じ通知処理の中で何度も
        // 問い合わせ直さない(拒否されたアカウントの通知対策)。
        if missing_device_list_cached(state, account) {
            return Ok(None);
        }
    }
    fetch_device_list_fresh(state, conn, account, gen)
}

/// 自分のメールボックスをノードに登録する(冪等)。
/// あるノードでのメールボックス登録に必要な値(ID とケイパビリティ)。
/// クライアントのロック下で導き、ネットワーク処理はロックを手放してから行う。
struct MailboxRegistration {
    addr: String,
    mbox: Vec<u8>,
    read: zeroize::Zeroizing<[u8; 32]>,
    ack: zeroize::Zeroizing<[u8; 32]>,
    delete: zeroize::Zeroizing<[u8; 32]>,
}

fn mailbox_registration(client: &Client, addr: &str) -> Result<MailboxRegistration, String> {
    let master = client.account().device().mailbox_master();
    let node_id = addr.as_bytes();
    let mbox = mailbox_id_for(master, node_id).to_vec();
    let cap = |op| {
        mailbox::derive_capability(master, node_id, &mbox, op)
            .map(|c| zeroize::Zeroizing::new(*c))
            .map_err(|_| "capability".to_string())
    };
    Ok(MailboxRegistration {
        addr: addr.to_owned(),
        read: cap(MailboxOp::Read)?,
        ack: cap(MailboxOp::Ack)?,
        delete: cap(MailboxOp::Delete)?,
        mbox,
    })
}

/// 登録をノードに送る(クライアントのロックは持たずに呼ぶ)。
fn register_mailbox_at(
    state: &AppState,
    reg: &MailboxRegistration,
    route: NetRoute,
) -> Result<(), String> {
    let mut conn = connect_node(state, &reg.addr, route)?;
    conn.register(&reg.mbox, &reg.read, &reg.ack, &reg.delete)
        .map_err(|_| "register failed".to_string())
}

/// 自分の配送先リスト(プロフィール公開用)。
/// 配送先として公開するノードの上限。送信者は全配送先へ並行して預け入れる
/// ため、増やしすぎると送信コストが跳ねる。手動設定が先頭に来るので、
/// 利用者の選んだノードが必ず優先される。
const MAX_DESTINATIONS: usize = 4;

fn own_destinations(client: &Client, nodes: &[String]) -> Vec<Destination> {
    let master = client.account().device().mailbox_master();
    let device_id = client.account().device().device_id();
    nodes
        .iter()
        .take(MAX_DESTINATIONS)
        .map(|addr| Destination {
            node_id: addr.as_bytes().to_vec(),
            mailbox_id: mailbox_id_for(master, addr.as_bytes()).to_vec(),
            device_id,
        })
        .collect()
}

fn with_client<R>(
    state: &AppState,
    f: impl FnOnce(&mut Client) -> Result<R, String>,
) -> Result<R, String> {
    let mut guard = state.client.lock().map_err(|_| "lock poisoned")?;
    let client = guard.as_mut().ok_or("locked")?;
    f(client)
}

fn with_app_data<R>(state: &AppState, f: impl FnOnce(&mut AppData) -> R) -> Result<R, String> {
    let mut guard = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(f(&mut guard))
}

// ---------------------------------------------------------------------------
// Tauri コマンド
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn get_comm_mode(state: tauri::State<AppState>) -> String {
    let mode = state
        .app_data
        .lock()
        .map(|d| d.comm_mode)
        .unwrap_or(CommMode::Standard);
    match mode {
        CommMode::Standard => "standard",
        CommMode::Relay => "relay",
    }
    .to_string()
}

/// 通信モードを変更する(§5)。onion(Tor)は廃止したため Standard / Relay のみ。
/// 旧 Onion / Strict の値は明示的に拒否する(黙って Standard に落とさない)。
#[tauri::command(async)]
pub fn set_comm_mode(mode: String, state: tauri::State<AppState>) -> Result<(), String> {
    let parsed = match mode.as_str() {
        "standard" => CommMode::Standard,
        "relay" => CommMode::Relay,
        "onion" | "strict" => {
            return Err("オニオン・ストリクトモードは廃止されました。スタンダードかリレーを使ってください".into());
        }
        _ => return Err("unknown mode".into()),
    };
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        d.comm_mode = parsed;
        Ok(((), true))
    })
}

/// 組み込み Tor 接続の有効状態(UI 表示・更新確認の停止判定用)。
#[derive(Clone, Serialize)]
pub struct TorStatusInfo {
    pub supported: bool,
    pub enabled: bool,
    /// "disabled" / "starting" / "bootstrapping" / "ready" / "failed" / "unsupported"
    pub phase: String,
    pub percent: u8,
}

/// Tor 経由接続が有効か(設定値。Tor の準備完了とは別)。
///
/// 更新確認の停止判定に使う。ロック中は設定を読めない(アプリデータを破棄する)
/// ため、判定できないときは安全側(Tor 有効扱い)を返して直接通信させない。
/// アカウント差し替え・ロックと同じ persist_lock の下で確定する。
#[tauri::command(async)]
pub fn get_tor_enabled(state: tauri::State<AppState>) -> bool {
    get_tor_enabled_core(&state)
}

pub(crate) fn get_tor_enabled_core(state: &AppState) -> bool {
    if !crate::platform::TOR_SUPPORTED {
        return false;
    }
    let _persist = match state.persist_lock.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let unlocked = state.client.lock().map(|c| c.is_some()).unwrap_or(false);
    if !unlocked {
        return true;
    }
    state.app_data.lock().map(|d| d.tor_enabled).unwrap_or(true)
}

/// 更新のインストール後にアプリを再起動する。
/// Linux の .deb / .rpm / AppImage はインストール完了後にプロセスを再起動しないと
/// 新しいバイナリが反映されないため、フロントから呼ぶ。
#[tauri::command]
pub fn restart_app(app: tauri::AppHandle) {
    #[cfg(not(kamelio_web))]
    {
        app.restart();
    }
    #[cfg(kamelio_web)]
    {
        let _ = app;
    }
}

/// Tor 接続の状態を返す。有効ならクライアントの起動(初回はブートストラップ開始)も促す。
/// persist_lock を取るため async にして UI スレッドを止めない。
#[tauri::command(async)]
pub fn get_tor_status(state: tauri::State<AppState>) -> TorStatusInfo {
    // set_tor_enabled / アンロック処理と同じロックを取って、設定の読み取りから
    // 起動判断までを直列化する。
    let _persist = match state.persist_lock.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let enabled = state.app_data.lock().map(|d| d.tor_enabled).unwrap_or(false);
    if !enabled {
        return TorStatusInfo {
            supported: crate::platform::TOR_SUPPORTED,
            enabled: false,
            phase: "disabled".into(),
            percent: 0,
        };
    }
    if !crate::platform::TOR_SUPPORTED {
        return TorStatusInfo {
            supported: false,
            enabled,
            phase: "unsupported".into(),
            percent: 0,
        };
    }
    crate::platform::tor_warmup(&state.vault_dir);
    let st = crate::platform::tor_status();
    TorStatusInfo {
        supported: true,
        enabled: true,
        phase: st.phase,
        percent: st.percent,
    }
}

/// Tor 経由接続を切り替える。設定を Vault に永続化してから起動/停止する。
/// オフにすると Tor のバックグラウンド通信も止める。
#[tauri::command(async)]
pub fn set_tor_enabled(enabled: bool, state: tauri::State<AppState>) -> Result<(), String> {
    if enabled && !crate::platform::TOR_SUPPORTED {
        return Err("tor unsupported".into());
    }
    let dir = state.vault_dir.clone();
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.client.lock().map_err(|_| "lock poisoned")?.is_none() {
            return Err("locked".into());
        }
        let mut saved_health: Option<Vec<nodes::NodeHealth>> = None;
        let prev = with_app_data(&state, |d| {
            let prev = d.tor_enabled;
            if prev != enabled {
                d.tor_enabled = enabled;
                // 経路が変わるので、旧経路の接続失敗の記録(バックオフ)を引き継がない。
                saved_health = Some(std::mem::take(&mut d.node_health));
            }
            prev
        })?;
        if let Err(e) = crate::persist_vault_locked(&state) {
            let _ = with_app_data(&state, |d| {
                d.tor_enabled = prev;
                if let Some(h) = saved_health.take() {
                    d.node_health = h;
                }
            });
            return Err(e);
        }
        // 設定の書き込みと同じ persist_lock 下で起動/停止を確定する(状態確認や
        // アンロック処理と競合して、無効化直後に再起動されないように)。
        if enabled {
            crate::platform::tor_warmup(&dir);
        } else {
            crate::platform::tor_stop();
        }
        // Tor 接続へ切り替えた時点で進行中の更新チェック・ダウンロードを中断する
        // (Tor 有効化後も旧経路の直接 HTTPS 通信が続くのを防ぐ)。設定と同じ
        // persist_lock 下で世代を進め、更新チェックの許可確認と競合させない。
        #[cfg(not(any(kamelio_web, target_os = "android", target_os = "ios")))]
        if enabled {
            crate::updater::clear_pending();
        }
    }
    Ok(())
}

/// 運営者検証キャッシュの有効期間(秒)。
pub(crate) const OPERATOR_CACHE_TTL_SECS: u64 = 10 * 60;
const OPERATOR_CACHE_MAX: usize = 512;
const OPERATOR_BATCH_MAX_ACCOUNTS: usize = 64;
#[cfg(target_arch = "wasm32")]
const OPERATOR_BATCH_MAX_CHECKS: usize = 4;
#[cfg(not(target_arch = "wasm32"))]
const OPERATOR_BATCH_MAX_CHECKS: usize = 16;

#[derive(Clone, Serialize, Default)]
pub struct OperatorNodeStatus {
    pub address: String,
    pub verified: bool,
    /// `/kamelio-node.json` に到達できたか。
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub verified_at: u64,
    /// ノードが告知しているアドレス(不一致の確認用)。
    pub advertise: Option<String>,
    /// `/kamelio-node.json` の `operator`(64 桁 16 進、未設定なら None)。
    pub operator: Option<String>,
    /// ノードの `operator` がこのアカウントと一致するか。
    pub operator_matches: bool,
    /// ノードの `advertise` が登録アドレスと一致するか。
    pub advertise_matches: bool,
}

#[derive(Clone, Serialize, Default)]
pub struct OperatorAccountStatus {
    pub account: String,
    pub verified: bool,
    pub nodes: Vec<OperatorNodeStatus>,
    pub checked_at: u64,
}

#[derive(Clone, Serialize)]
pub struct OperatorDirectoryEntry {
    pub account: String,
    pub name: String,
    pub avatar: String,
    pub address: String,
    pub latency_ms: Option<u64>,
    pub verified_at: u64,
    pub connected: bool,
}

/// 公開ノードのアドレス(グローバル IP:ポート)を検査し、標準形へ正規化する。
/// 空文字は未設定として許す。プロフィール拡張・ノード追加・接続検証で同じ規則を使う。
pub(crate) fn normalize_operator_node(addr: &str) -> Result<String, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64 {
        return Err("ノードアドレスが長すぎます".into());
    }
    let sa: std::net::SocketAddr = trimmed
        .parse()
        .map_err(|_| "ノードアドレスは IP:ポート 形式で指定してください".to_string())?;
    if sa.port() == 0 {
        return Err("ノードアドレスのポートが不正です".into());
    }
    let canonical = match sa {
        std::net::SocketAddr::V4(sa) => format!("{}:{}", sa.ip(), sa.port()),
        std::net::SocketAddr::V6(sa) => format!("[{}]:{}", sa.ip(), sa.port()),
    };
    if !kamelio_delivery::routable_discovered_addr(&canonical) {
        return Err("公開ノードのアドレス(グローバル IP:ポート)を指定してください".into());
    }
    Ok(canonical)
}

/// 複数の運営ノードアドレスを検査・正規化する(空は無視、重複除去、上限あり)。
pub(crate) fn normalize_operator_nodes(addrs: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for addr in addrs {
        let normalized = normalize_operator_node(addr)?;
        if normalized.is_empty() {
            continue;
        }
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    if out.len() > kamelio_core::objects::PROFILE_EXT_MAX_OPERATOR_NODES {
        return Err(format!(
            "登録できる運営ノードは最大 {} 件です",
            kamelio_core::objects::PROFILE_EXT_MAX_OPERATOR_NODES
        ));
    }
    Ok(out)
}

/// 相手由来のアドレス一覧から妥当なものだけを取り出す(不正は黙って捨てる)。
pub(crate) fn sanitize_operator_nodes(addrs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for addr in addrs {
        if let Ok(normalized) = normalize_operator_node(addr) {
            if !normalized.is_empty() && !out.contains(&normalized) {
                out.push(normalized);
                if out.len() >= kamelio_core::objects::PROFILE_EXT_MAX_OPERATOR_NODES {
                    break;
                }
            }
        }
    }
    out
}

/// ノードの告知内容が「このアカウントの運営」と「プロフィールに登録したアドレス」に一致するか。
pub(crate) fn node_info_matches_operator(
    addr: &str,
    account_hex: &str,
    info: &kamelio_net::http::NodeInfo,
) -> bool {
    let Ok(normalized) = normalize_operator_node(addr) else {
        return false;
    };
    let Ok(sock) = normalized.parse::<std::net::SocketAddr>() else {
        return false;
    };
    let Some(op) = info.operator.as_deref() else {
        return false;
    };
    if !op.eq_ignore_ascii_case(account_hex) {
        return false;
    }
    let Some(advertise) = info.advertise.as_deref() else {
        return false;
    };
    let Ok(adv) = normalize_operator_node(advertise) else {
        return false;
    };
    adv.parse::<std::net::SocketAddr>().ok() == Some(sock)
}

fn check_operator_node(state: &AppState, addr: &str, account_hex: &str, route: NetRoute) -> OperatorNodeStatus {
    let canonical = normalize_operator_node(addr).unwrap_or_default();
    if canonical.is_empty() {
        return OperatorNodeStatus {
            address: addr.to_string(),
            ..Default::default()
        };
    }
    let started = crate::platform::monotonic_ms();
    let info = if route_requires_tor(state, route) {
        crate::platform::fetch_node_info_tor(&canonical, &state.vault_dir)
    } else {
        crate::platform::fetch_node_info(&canonical)
    };
    let elapsed = crate::platform::monotonic_ms().saturating_sub(started);
    let reachable = info.is_some();
    let operator = info.as_ref().and_then(|i| i.operator.clone());
    let advertise = info.as_ref().and_then(|i| i.advertise.clone());
    let operator_matches = operator
        .as_deref()
        .is_some_and(|op| op.eq_ignore_ascii_case(account_hex));
    let advertise_matches = advertise
        .as_deref()
        .and_then(|a| normalize_operator_node(a).ok())
        .filter(|a| !a.is_empty())
        == normalize_operator_node(&canonical).ok().filter(|a| !a.is_empty());
    let verified = info
        .as_ref()
        .is_some_and(|i| node_info_matches_operator(&canonical, account_hex, i));
    OperatorNodeStatus {
        address: canonical,
        verified,
        reachable,
        latency_ms: reachable.then_some(elapsed),
        verified_at: if verified { now() } else { 0 },
        advertise,
        operator,
        operator_matches,
        advertise_matches,
    }
}

fn cache_operator_status(state: &AppState, status: OperatorAccountStatus) {
    let Ok(mut cache) = state.operator_cache.lock() else {
        return;
    };
    if cache.len() >= OPERATOR_CACHE_MAX && !cache.contains_key(&status.account) {
        if let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, s)| s.checked_at)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
    }
    cache.insert(status.account.clone(), status);
}

/// アカウントの運営者検証キャッシュを無効化する(自分のプロフィールを更新したとき)。
pub(crate) fn invalidate_operator_cache(state: &AppState, account_hex: &str) {
    if let Ok(mut cache) = state.operator_cache.lock() {
        cache.remove(&account_hex.to_ascii_lowercase());
    }
}

/// 一時的な到達失敗(タイムアウト等)の短い負キャッシュ TTL。
const OPERATOR_UNREACHABLE_TTL_SECS: u64 = 120;
/// ブラウザ版(シングルスレッド同期 XHR)での 1 回の検証あたり時間上限(ms)。
#[cfg(target_arch = "wasm32")]
const WASM_OPERATOR_CHECK_BUDGET_MS: u64 = 4_000;

fn operator_checked_at_for(verified: bool, checks: &[OperatorNodeStatus]) -> u64 {
    let ts = now();
    if !verified && checks.iter().any(|n| !n.reachable) {
        ts.saturating_sub(OPERATOR_CACHE_TTL_SECS.saturating_sub(OPERATOR_UNREACHABLE_TTL_SECS))
    } else {
        ts
    }
}

fn check_operator_nodes_batch(
    state: &AppState,
    tasks: &[(String, String)],
    route: NetRoute,
) -> Vec<OperatorNodeStatus> {
    #[cfg(target_arch = "wasm32")]
    {
        let started = crate::platform::monotonic_ms();
        let mut out = Vec::with_capacity(tasks.len());
        for (acc, addr) in tasks {
            if crate::platform::monotonic_ms().saturating_sub(started)
                >= WASM_OPERATOR_CHECK_BUDGET_MS
            {
                let canonical = normalize_operator_node(addr).unwrap_or_else(|_| addr.clone());
                out.push(OperatorNodeStatus {
                    address: canonical,
                    ..Default::default()
                });
                continue;
            }
            out.push(check_operator_node(state, addr, acc, route));
        }
        out
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        nodes::par_map(tasks, |(acc, addr)| check_operator_node(state, addr, acc, route))
    }
}

/// 既に取得したプロフィール拡張の宣言ノードを使って検証する(キャッシュが同じノードなら再利用)。
pub(crate) fn verify_declared_operator_nodes(
    state: &AppState,
    account_hex: &str,
    addrs: &[String],
    route: NetRoute,
) -> OperatorAccountStatus {
    let account_hex = account_hex.to_ascii_lowercase();
    let normalized = sanitize_operator_nodes(addrs);
    let now_ts = now();
    if let Ok(cache) = state.operator_cache.lock() {
        if let Some(st) = cache.get(&account_hex) {
            let cached_addrs: Vec<String> = st.nodes.iter().map(|n| n.address.clone()).collect();
            if st.checked_at > 0
                && now_ts.saturating_sub(st.checked_at) < OPERATOR_CACHE_TTL_SECS
                && cached_addrs == normalized
            {
                return st.clone();
            }
        }
    }
    if normalized.is_empty() {
        let status = OperatorAccountStatus {
            account: account_hex,
            verified: false,
            nodes: Vec::new(),
            checked_at: now(),
        };
        cache_operator_status(state, status.clone());
        return status;
    }
    let tasks: Vec<(String, String)> = normalized
        .iter()
        .map(|addr| (account_hex.clone(), addr.clone()))
        .collect();
    let checks = check_operator_nodes_batch(state, &tasks, route);
    let verified = checks.iter().any(|n| n.verified);
    let checked_at = operator_checked_at_for(verified, &checks);
    let status = OperatorAccountStatus {
        account: account_hex,
        verified,
        nodes: checks,
        checked_at,
    };
    cache_operator_status(state, status.clone());
    status
}

/// 複数アカウントの運営者状態を解決する(プロフィール拡張をバッチ取得し、ノードを確認する)。
pub(crate) fn resolve_operator_accounts(
    state: &AppState,
    accounts: &[String],
    force: bool,
    route: NetRoute,
) -> Vec<OperatorAccountStatus> {
    let now_ts = now();
    let mut requested: Vec<String> = Vec::new();
    for a in accounts {
        let a = a.trim().to_ascii_lowercase();
        if hex_to_account(&a).is_some() && !requested.contains(&a) {
            requested.push(a);
            if requested.len() >= OPERATOR_BATCH_MAX_ACCOUNTS {
                break;
            }
        }
    }
    if requested.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Option<OperatorAccountStatus>> = vec![None; requested.len()];
    let mut missing: Vec<usize> = Vec::new();
    if let Ok(cache) = state.operator_cache.lock() {
        for (i, account) in requested.iter().enumerate() {
            if !force {
                if let Some(st) = cache.get(account) {
                    if st.checked_at > 0
                        && now_ts.saturating_sub(st.checked_at) < OPERATOR_CACHE_TTL_SECS
                    {
                        out[i] = Some(st.clone());
                        continue;
                    }
                }
            }
            missing.push(i);
        }
    } else {
        missing.extend(0..requested.len());
    }
    if missing.is_empty() {
        return out.into_iter().map(|s| s.unwrap_or_default()).collect();
    }
    for &i in &missing {
        out[i] = Some(OperatorAccountStatus {
            account: requested[i].clone(),
            ..Default::default()
        });
    }
    let own = own_node_addrs(state);
    let search_list = state
        .app_data
        .lock()
        .map(|d| search_nodes(&d, &own))
        .unwrap_or_default();
    if search_list.is_empty() {
        return out.into_iter().map(|s| s.unwrap_or_default()).collect();
    }
    let conns = NodeConns::new(state, &search_list, route);
    // ブラウザ版は単一 Worker で動くため、運営者バッジ・ディレクトリの裏側取得が
    // 到達不能ノードの中継タイムアウト(最大 14 秒 × ノード数)をノード数ぶん回し続けないよう、
    // ルート鍵・プロフィール拡張の取得全体に時間予算を設ける。
    #[cfg(kamelio_web)]
    let mut conns = conns.with_budget_ms(WASM_OPERATOR_CHECK_BUDGET_MS);
    #[cfg(not(kamelio_web))]
    let mut conns = conns;
    let mut idx_acc: Vec<(usize, AccountId)> = Vec::new();
    let mut acc_ids: Vec<AccountId> = Vec::new();
    for &i in &missing {
        if let Some(acc) = hex_to_account(&requested[i]) {
            acc_ids.push(acc);
            idx_acc.push((i, acc));
        }
    }
    let roots = timeline::fetch_root_keys_batch(state, &mut conns, &acc_ids);
    let keys: Vec<Vec<u8>> = acc_ids.iter().map(|a| a.to_vec()).collect();
    let (profiles, incomplete) = conns.fetch_objects_verified(
        kamelio_net::protocol::objkind::PROFILE_EXT,
        &keys,
        &|key, bytes| {
            let account = <[u8; 32]>::try_from(key).ok()?;
            let root_vk = roots.get(&account)?;
            let signed: kamelio_core::objects::SignedObject<kamelio_core::objects::ProfileExt> =
                kamelio_core::objects::SignedObject::decode_envelope(bytes).ok()?;
            signed.verify(root_vk).ok()?;
            if signed.payload.account != account {
                return None;
            }
            Some(signed.payload)
        },
    );
    let mut pending: Vec<(usize, String, Vec<String>)> = Vec::new();
    for (i, account) in idx_acc {
        let account_hex = &requested[i];
        match profiles.get(account.as_slice()) {
            Some(ext) => {
                let list = sanitize_operator_nodes(&ext.operator_nodes);
                if list.is_empty() {
                    let status = OperatorAccountStatus {
                        account: account_hex.clone(),
                        verified: false,
                        nodes: Vec::new(),
                        checked_at: now(),
                    };
                    cache_operator_status(state, status.clone());
                    out[i] = Some(status);
                } else {
                    pending.push((i, account_hex.clone(), list));
                }
            }
            None => {
                if !incomplete && roots.contains_key(&account) {
                    // ノードがすべて応答し、プロフィール拡張が無いことを確かめられた。
                    let status = OperatorAccountStatus {
                        account: account_hex.clone(),
                        verified: false,
                        nodes: Vec::new(),
                        checked_at: now(),
                    };
                    cache_operator_status(state, status.clone());
                    out[i] = Some(status);
                } else if !incomplete {
                    // ルート鍵がまだ公開されていない(または取得できなかった)。
                    // 短期だけ負キャッシュして毎回の一斉照会を避ける。
                    let status = OperatorAccountStatus {
                        account: account_hex.clone(),
                        verified: false,
                        nodes: Vec::new(),
                        checked_at: now().saturating_sub(OPERATOR_CACHE_TTL_SECS - 120),
                    };
                    cache_operator_status(state, status.clone());
                    out[i] = Some(status);
                }
            }
        }
    }
    let mut budget = OPERATOR_BATCH_MAX_CHECKS;
    let mut chosen: Vec<(usize, String, Vec<String>)> = Vec::new();
    for item in pending {
        if item.2.len() <= budget {
            budget -= item.2.len();
            chosen.push(item);
        }
    }
    let tasks: Vec<(String, String)> = chosen
        .iter()
        .flat_map(|(_, acc, list)| list.iter().map(move |addr| (acc.clone(), addr.clone())))
        .collect();
    let results = check_operator_nodes_batch(state, &tasks, route);
    let mut pos = 0usize;
    for (i, account_hex, list) in chosen {
        let checks: Vec<OperatorNodeStatus> = results[pos..pos + list.len()].to_vec();
        pos += list.len();
        let verified = checks.iter().any(|n| n.verified);
        let checked_at = operator_checked_at_for(verified, &checks);
        let status = OperatorAccountStatus {
            account: account_hex,
            verified,
            nodes: checks,
            checked_at,
        };
        cache_operator_status(state, status.clone());
        out[i] = Some(status);
    }
    // 途中の通信失敗・時間予算切れ(incomplete)で未確定のまま残った相手は、結果を
    // キャッシュしないとバッジ表示や運営者ディレクトリの呼び出しごとに全ノードを
    // 取り直し、単一 Worker を占有し続ける。短い期間(120 秒)だけ負キャッシュして
    // 連続照会を防ぐ(長期の「運営者ではない」確定キャッシュとは区別する)。
    let short_checked_at =
        now().saturating_sub(OPERATOR_CACHE_TTL_SECS.saturating_sub(120));
    for &i in &missing {
        if out[i].as_ref().is_some_and(|s| !s.verified && s.checked_at == 0) {
            let status = OperatorAccountStatus {
                account: requested[i].clone(),
                verified: false,
                nodes: Vec::new(),
                checked_at: short_checked_at,
            };
            cache_operator_status(state, status.clone());
            out[i] = Some(status);
        }
    }
    out.into_iter().map(|s| s.unwrap_or_default()).collect()
}

/// 自分が運営している公開ノードのアドレス一覧を取得する。
#[tauri::command]
pub fn get_operator_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.operator_nodes.clone())
        .unwrap_or_default()
}

/// 旧クライアント互換: 先頭の 1 件を返す。
#[tauri::command]
pub fn get_operator_node(state: tauri::State<AppState>) -> String {
    state
        .app_data
        .lock()
        .map(|d| d.operator_nodes.first().cloned().unwrap_or_default())
        .unwrap_or_default()
}

fn publish_operator_nodes(
    state: &AppState,
    app: &tauri::AppHandle,
    addrs: Vec<String>,
) -> Result<Vec<String>, String> {
    let normalized = normalize_operator_nodes(&addrs)?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    extras::publish_profile_ext_with(
        state,
        Some(extras::ExtChange::OperatorNodes(normalized.clone())),
        Some(app),
        Some(gen),
    )?;
    if let Ok(self_hex) = with_client(state, |c| Ok(hex_encode(&c.account().account_id()))) {
        invalidate_operator_cache(state, &self_hex);
    }
    Ok(normalized)
}

/// 自分が運営している公開ノードのアドレス一覧を設定・公開する(空配列で解除)。
/// ノード側を `--operator <自分のアカウントID>` 付きで動かし、`--advertise` を
/// 登録するアドレスと同じにすると相互検証済みバッジが付く。
#[tauri::command(async)]
pub fn set_operator_nodes(
    addrs: Vec<String>,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<Vec<String>, String> {
    publish_operator_nodes(&state, &app, addrs)
}

/// 旧クライアント互換: 1 件だけ登録する。
#[tauri::command(async)]
pub fn set_operator_node(
    addr: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<String, String> {
    let saved = publish_operator_nodes(&state, &app, vec![addr])?;
    Ok(saved.into_iter().next().unwrap_or_default())
}

/// 複数アカウントの運営者バッジ状態を解決する(タイムライン・検索・通知の名前横バッジ用)。
#[tauri::command(async)]
pub fn resolve_operator_badges(
    accounts: Vec<String>,
    force: bool,
    state: tauri::State<AppState>,
) -> Result<Vec<OperatorAccountStatus>, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let route = NetRoute::capture(&state)?;
    let out = resolve_operator_accounts(&state, &accounts, force, route);
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    Ok(out)
}

/// このクライアントで稼働を確認できた運営ノードの一覧(連絡先・フォロワー・閲覧済みから)。
/// 中央の一覧は持たず、各クライアントが確認できたものだけを返す。
#[tauri::command(async)]
pub fn list_operator_directory(
    force: bool,
    state: tauri::State<AppState>,
) -> Result<Vec<OperatorDirectoryEntry>, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let route = NetRoute::capture(&state)?;
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let mut candidates: Vec<String> = vec![self_hex.clone()];
    let manual_nodes: Vec<String>;
    {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        manual_nodes = d.nodes.clone();
        if let Ok(cache) = state.operator_cache.lock() {
            for (account, st) in cache.iter() {
                if st.verified && !d.blocked.contains(account) && !candidates.contains(account) {
                    candidates.push(account.clone());
                    if candidates.len() >= 16 {
                        break;
                    }
                }
            }
        }
        for c in &d.contacts {
            if !d.blocked.contains(&c.account_hex) && !candidates.contains(&c.account_hex) {
                candidates.push(c.account_hex.clone());
                if candidates.len() >= 52 {
                    break;
                }
            }
        }
        for f in &d.followers {
            if !d.blocked.contains(&f.account_hex) && !candidates.contains(&f.account_hex) {
                candidates.push(f.account_hex.clone());
                if candidates.len() >= OPERATOR_BATCH_MAX_ACCOUNTS {
                    break;
                }
            }
        }
    }
    let statuses = resolve_operator_accounts(&state, &candidates, force, route);
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut out: Vec<OperatorDirectoryEntry> = Vec::new();
    for st in statuses.iter().filter(|s| s.verified) {
        let (name, avatar, _) = social::identity_of(&d, &st.account, &self_hex);
        for node in st.nodes.iter().filter(|n| n.verified) {
            let connected = manual_nodes.iter().any(|n| {
                n == &node.address
                    || normalize_operator_node(n).ok().as_deref() == Some(node.address.as_str())
            });
            out.push(OperatorDirectoryEntry {
                account: st.account.clone(),
                name: name.clone(),
                avatar: avatar.clone(),
                address: node.address.clone(),
                latency_ms: node.latency_ms,
                verified_at: node.verified_at,
                connected,
            });
        }
    }
    out.sort_by(|a, b| {
        b.verified_at
            .cmp(&a.verified_at)
            .then_with(|| a.address.cmp(&b.address))
    });
    Ok(out)
}

/// 指定ノード(公開 clearnet IP:ポート)を自分の接続先ノード一覧へ 1 件追加し、
/// メールボックスを登録する。既に登録済みなら `false`、新しく追加したら `true`。
#[tauri::command(async)]
pub fn add_node(addr: String, state: tauri::State<AppState>) -> Result<bool, String> {
    let canonical = normalize_operator_node(&addr)?;
    if canonical.is_empty() {
        return Err("ノードアドレスは IP:ポート 形式で指定してください".into());
    }
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let route = NetRoute::capture(&state)?;
    let has_node = |nodes: &[String]| {
        nodes
            .iter()
            .any(|n| n == &canonical || normalize_operator_node(n).ok().as_deref() == Some(canonical.as_str()))
    };
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let (already, full) = with_app_data(&state, |d| {
            (has_node(&d.nodes), d.nodes.len() >= MAX_NODES)
        })?;
        if already {
            return Ok(false);
        }
        if full {
            return Err(format!("接続先ノードが上限({MAX_NODES}件)に達しています"));
        }
        // 利用者が明示的に追加したノードは、過去の失敗記録に関係なくすぐ試す。
        with_app_data(&state, |d| nodes::forgive(d, &canonical))?;
    }
    // メールボックス登録はネットワーク I/O なのでロックを手放して行う。
    let reg = with_client(&state, |c| mailbox_registration(c, &canonical))?;
    register_mailbox_at(&state, &reg, route)?;
    let added = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let changed = with_app_data(&state, |d| -> Result<bool, String> {
            if has_node(&d.nodes) {
                return Ok(false);
            }
            if d.nodes.len() >= MAX_NODES {
                return Err(format!("接続先ノードが上限({MAX_NODES}件)に達しています"));
            }
            d.nodes.push(canonical.clone());
            nodes::forgive(d, &canonical);
            Ok(true)
        })??;
        if changed {
            crate::persist_vault_locked(&state)?;
        }
        changed
    };
    Ok(added)
}

#[tauri::command]
pub fn get_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.nodes.clone())
        .unwrap_or_default()
}

/// OS がオンライン復帰を検知したとき(スマホの回線切替・圏外復帰)、ノードの一時的な
/// 失敗記録とバックオフを解除する。次のポーリングから待ち時間なしで接続を試す。
#[tauri::command(async)]
pub fn notify_network_restored(state: tauri::State<AppState>) -> Result<(), String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let changed = with_app_data(&state, |d| nodes::note_network_restored(d, now()))?;
    if changed {
        crate::persist_vault_locked(&state)?;
    }
    Ok(())
}

/// 接続診断に出すノード情報(応答速度・最終成否)。
#[derive(Serialize, Default)]
pub struct NodeDiagnostic {
    pub addr: String,
    pub manual: bool,
    pub effective: bool,
    pub rtt_ms: Option<u32>,
    pub last_ok: u64,
    pub last_fail: u64,
    pub fails: u32,
    pub hung: bool,
    pub backoff_remaining_secs: u64,
}

/// Web 版の接続診断と送信待ちの件数。
#[derive(Serialize, Default)]
pub struct ConnectionDiagnostics {
    pub nodes: Vec<NodeDiagnostic>,
    pub pending_posts: usize,
    pub unsent_dms: usize,
    pub pending_seed_groups: usize,
    pub pending_link_transfers: usize,
    pub pending_total: usize,
    pub last_identity_publish: u64,
    pub last_post_refresh: u64,
}

/// 「再確認」ボタン用: 実際に試したノードのバックオフを解除したうえで問い合わせ、
/// 応答があったかどうかを記録する。問い合わせ後の診断情報を返す。
///
/// 失敗・バックオフ中のノード(まだ今回の再確認で試していないもの)を優先して試す
/// (実効ノードの健康順の先頭は健康なノードで、それだけを再確認しても詰まったノードの
/// 回復にならない)。Web は単一 Worker の同期 XHR なので、1 回の再確認で試すのは
/// 最大 3 件・時間予算内に留め、前回再確認した時刻が古いノードから順に試す。
static WEB_PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static WEB_PROBE_SEEN: std::sync::Mutex<Vec<(String, u64)>> =
    std::sync::Mutex::new(Vec::new());

#[tauri::command(async)]
pub fn retry_node_connections(state: tauri::State<AppState>) -> Result<ConnectionDiagnostics, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let own = own_node_addrs(&state);
    let probe_limit = if cfg!(kamelio_web) { 3 } else { 16 };
    let seq = if cfg!(kamelio_web) {
        WEB_PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    } else {
        0
    };
    let seen: std::collections::HashMap<String, u64> = if cfg!(kamelio_web) {
        WEB_PROBE_SEEN
            .lock()
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default()
    } else {
        Default::default()
    };
    let (addrs, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        ensure_generation_locked(&state, gen)?;
        with_app_data(&state, |d| {
            let now_ts = now();
            let mut candidates = effective_nodes(d, &own);
            candidates.sort_by_key(|addr| {
                let last_probe = seen.get(addr).copied().unwrap_or(0);
                let h = nodes::health(d, addr);
                let unhealthy = h.is_some_and(|h| {
                    h.fails > 0 || h.hung || nodes::backoff_remaining(d, addr, now_ts) > 0
                });
                // 0: 未確認の失敗・バックオフ中、1: 今回すでに再確認で試した失敗中、
                // 2: 健康。失敗中を常に健康より先に並べ(一巡しても健康なノードの後ろへ
                // 追いやらない)、同じ群では前回再確認が古い順、さらに最後の失敗が古い順。
                let group = if unhealthy {
                    if last_probe == 0 {
                        0u8
                    } else {
                        1u8
                    }
                } else {
                    2u8
                };
                (group, last_probe, h.map(|h| h.last_fail).unwrap_or(0))
            });
            let addrs: Vec<String> = candidates.into_iter().take(probe_limit).collect();
            (addrs, NetRoute::from_data(d))
        })?
    };
    // プローブは永続化ロックを手放して行い、健康状態への記録も含めて結果の適用は
    // 世代を確かめてから一括する(プローブ中にアカウントが切り替わったら旧アカウントの
    // 記録を書き込まない)。接続失敗と接続後応答なしは別の事象として 1 回ずつ記録する。
    let results: Vec<(String, ProbeOutcome)> = {
        #[cfg(kamelio_web)]
        {
            let started = crate::platform::monotonic_ms();
            let mut out = Vec::new();
            for addr in &addrs {
                // 速い応答なら最大 3 ノード試す。1 ノードのタイムアウト(最大 14 秒)後は
                // 次の再確認へ回し、単一 Worker を長時間塞がない。
                if !out.is_empty()
                    && crate::platform::monotonic_ms().saturating_sub(started) >= 2_500
                {
                    break;
                }
                out.push((addr.clone(), probe_node_once(&state, addr, route)));
            }
            out
        }
        #[cfg(not(kamelio_web))]
        {
            addrs
                .iter()
                .zip(nodes::par_map(&addrs, |addr| probe_node_once(&state, addr, route)))
                .map(|(addr, outcome)| (addr.clone(), outcome))
                .collect()
        }
    };
    if cfg!(kamelio_web) && !results.is_empty() {
        if let Ok(mut seen) = WEB_PROBE_SEEN.lock() {
            for (addr, _) in &results {
                if let Some(e) = seen.iter_mut().find(|(a, _)| a == addr) {
                    e.1 = seq;
                } else {
                    seen.push((addr.clone(), seq));
                }
            }
            if seen.len() > 64 {
                seen.sort_by_key(|(_, s)| *s);
                let drop = seen.len() - 64;
                seen.drain(..drop);
            }
        }
    }
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if ensure_generation_locked(&state, gen).is_ok() && !results.is_empty() {
            // 実際に結果を得たノードだけ、以前のバックオフを解除したうえで結果を
            // 1 回分として記録する(Skipped はノードの失敗ではないので触らない)。
            let mut recorded = false;
            for (addr, outcome) in &results {
                let ev = match outcome {
                    ProbeOutcome::Answered => nodes::Event::Answered,
                    ProbeOutcome::NoAnswer => nodes::Event::NoAnswer,
                    ProbeOutcome::ConnectFailed => nodes::Event::ConnectFailed,
                    ProbeOutcome::Skipped => continue,
                };
                nodes::record_probe(&state, addr, ev);
                recorded = true;
            }
            if recorded {
                crate::persist_vault_locked(&state)?;
            }
        }
    }
    Ok(get_connection_diagnostics(state))
}

fn probe_node_once(state: &AppState, addr: &str, route: NetRoute) -> ProbeOutcome {
    if !crate::platform::node_route_available(addr) {
        // ゲートウェイ未確定などで通信経路自体が無い。ノードの失敗ではないので
        // 記録対象にしない(正常な通信経路でも同じ失敗は記録しない)。
        return ProbeOutcome::Skipped;
    }
    let mut conn = match connect_node_unrecorded(state, addr, route) {
        Ok(c) => c,
        Err(e)
            if e == crate::platform::TOR_NOT_READY
                || e == crate::platform::TOR_UNAVAILABLE =>
        {
            // Tor の準備待ち・Tor 自体の不通はノードの失敗に数えない。
            return ProbeOutcome::Skipped;
        }
        Err(_) => return ProbeOutcome::ConnectFailed,
    };
    match conn.list_nodes() {
        Ok(_) => ProbeOutcome::Answered,
        Err(ref e) if kamelio_net::client::relay_denied(e) => ProbeOutcome::Skipped,
        Err(ref e) if kamelio_net::client::relay_transient(e) => ProbeOutcome::ConnectFailed,
        Err(_) => ProbeOutcome::NoAnswer,
    }
}

#[derive(Clone, Copy, Default)]
enum ProbeOutcome {
    Answered,
    NoAnswer,
    ConnectFailed,
    #[default]
    Skipped,
}

/// 接続中ノードの応答状況・未送信件数・最終公開時刻をまとめて返す(設定画面の診断用)。
#[tauri::command]
pub fn get_connection_diagnostics(state: tauri::State<AppState>) -> ConnectionDiagnostics {
    let own = own_node_addrs(&state);
    let Ok(d) = state.app_data.lock() else {
        return ConnectionDiagnostics::default();
    };
    let effective = effective_nodes(&d, &own);
    let manual = d.nodes.clone();
    let mut addrs: Vec<String> = Vec::new();
    for a in manual.iter().chain(effective.iter()) {
        if !addrs.contains(a) {
            addrs.push(a.clone());
        }
    }
    for h in &d.node_health {
        if !addrs.contains(&h.addr) {
            addrs.push(h.addr.clone());
        }
    }
    addrs.truncate(64);
    let nodes_out = addrs
        .into_iter()
        .map(|addr| {
            let h = nodes::health(&d, &addr);
            NodeDiagnostic {
                effective: effective.contains(&addr),
                manual: manual.contains(&addr),
                addr: addr.clone(),
                rtt_ms: h.and_then(|h| (h.rtt_ms > 0).then_some(h.rtt_ms)),
                last_ok: h.map(|h| h.last_ok).unwrap_or(0),
                last_fail: h.map(|h| h.last_fail).unwrap_or(0),
                fails: h.map(|h| h.fails).unwrap_or(0),
                hung: h.is_some_and(|h| h.hung),
                backoff_remaining_secs: nodes::backoff_remaining(&d, &addr, now()),
            }
        })
        .collect();
    let pending_posts = d.pending_posts.len();
    let unsent_dms = d
        .messages
        .iter()
        .filter(|m| m.from_me && m.unsent)
        .count();
    let pending_seed_groups = d.pending_seed_groups.len();
    let pending_link_transfers = d.pending_link_transfers.len();
    ConnectionDiagnostics {
        nodes: nodes_out,
        pending_posts,
        unsent_dms,
        pending_seed_groups,
        pending_link_transfers,
        pending_total: pending_posts
            + unsent_dms
            + pending_seed_groups
            + pending_link_transfers,
        last_identity_publish: d.last_identity_publish,
        last_post_refresh: d.last_post_refresh,
    }
}
/// 自動発見したノード一覧(読み取り専用。手動 nodes とは別管理)。
#[tauri::command]
pub fn get_discovered_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.discovered_nodes.clone())
        .unwrap_or_default()
}

/// ノードを設定し、各ノードにメールボックスを登録する。
/// 接続できないノードがあっても登録できたものは残し、最初の失敗を報告する。
#[tauri::command(async)]
pub fn set_nodes(nodes: Vec<String>, state: tauri::State<AppState>) -> Result<(), String> {
    let nodes: Vec<String> = nodes
        .into_iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .take(MAX_NODES)
        .collect();
    reject_onion_nodes(&nodes)?;
    // ノードは clearnet の IP リテラル:ポート のみ。ホスト名・不正文字列を
    // そのまま保存して配送先や接続試行へ混入させない。
    for n in &nodes {
        if NodeAddr::parse(n).is_err() {
            return Err(format!("ノードのアドレス形式が正しくありません: {n}"));
        }
    }
    // メールボックス登録はクライアントの読み取りだけでできる。登録値はロック下で
    // 導き、ネットワーク処理はロックを手放してから行う(受信・送信を止めない)。
    let (gen, route, regs) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let route = NetRoute::capture(&state)?;
        // 利用者が明示的に設定したノードは、記録に関係なくすぐに試す。
        with_app_data(&state, |d| {
            for n in &nodes {
                nodes::forgive(d, n);
            }
        })?;
        let regs: Vec<MailboxRegistration> = with_client(&state, |c| {
            nodes
                .iter()
                .map(|addr| mailbox_registration(c, addr))
                .collect()
        })?;
        (gen, route, regs)
    };
    let mut first_err: Option<String> = None;
    for reg in &regs {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        if let Err(e) = register_mailbox_at(&state, reg, route) {
            if first_err.is_none() {
                first_err = Some(format!("{}: {e}", reg.addr));
            }
        }
    }
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    with_app_data(&state, |d| d.nodes = nodes)?;
    crate::persist_vault_locked(&state)?;
    match first_err {
        Some(e) => Err(format!("一部のノードに接続できません: {e}")),
        None => Ok(()),
    }
}

/// 公式標準ノード。バイナリに焼き込まれるシードで、利用者が何も設定しなくても
/// ネットワークに参加できるようにする。真正性はバイナリ(インストーラ)の
/// 真正性に紐づく — 利用者が自分で足す seeds.txt より強い根拠になる。
///
/// 運用者のサーバーが決まったらここにアドレスを追加する。
/// 形式は host:port(IP リテラル。.onion は廃止したので使わない)。
const BUILTIN_SEEDS: &[&str] = &[
    "168.138.222.165:9393",
    "34.4.210.94:9393",
    "220.145.130.173:9393",
];

/// 公式シードのアドレス一覧(有効な形式のものだけ)。
/// 検証用の分離モード(`KAMELIO_DATA_DIR`)とテストでは使わない(公式ノードを汚さない)。
fn builtin_seeds() -> Vec<String> {
    if cfg!(test) || crate::isolated_mode() {
        return Vec::new();
    }
    BUILTIN_SEEDS
        .iter()
        .filter(|a| valid_node_addr(a))
        .map(|s| s.to_string())
        .collect()
}

/// 組み込みシードに加えて、ブラウザ版の配信元ノードなど実行環境が渡すシード。
/// 形式の正しい clearnet アドレスだけを重複なく返す。
fn seed_addrs() -> Vec<String> {
    let mut out = builtin_seeds();
    for raw in crate::platform::extra_seeds() {
        let a = raw.trim();
        if valid_node_addr(a) && !is_onion_node_addr(a) && !out.iter().any(|x| x == a) {
            out.push(a.to_string());
        }
    }
    out
}

/// seeds.txt(Vault と同じディレクトリ)からブートストラップシードを読む。
/// 1 行 1 アドレス、空行と '#' で始まる行は無視。手動設定ノードと同じく、
/// 発見の最初の足がかりになる(BitTorrent のルータノード相当)。
fn read_seed_file(state: &AppState) -> Vec<String> {
    let path = state.vault_dir.join("seeds.txt");
    let mut out: Vec<String> = crate::platform::read_to_string(&path)
        .map(|body| {
            body.lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .filter(|l| valid_node_addr(l) && !is_onion_node_addr(l))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    // ブラウザ版は配信元のノードもシードにする(そこから到達確認して採用する)。
    for s in crate::platform::extra_seeds() {
        if valid_node_addr(&s) && !is_onion_node_addr(&s) && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// 自分の識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を全ノードに公開する。
///
/// プレキーを補充した場合は publish 前に永続化する(公開されたバンドルの
/// 秘密鍵をクラッシュで失わないため)。アバターは保存済みのものを引き継ぐ。
#[tauri::command(async)]
pub fn publish_identity(
    display_name: String,
    bio: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    publish_identity_with(
        &state,
        Some(ProfileInput {
            name: display_name,
            bio: Some(bio),
            avatar: None,
        }),
        Some(&app),
    )?;
    extras::publish_profile_ext_if_set(&state, Some(&app));
    Ok(())
}

/// 利用者が入力したプロフィール。`avatar` が None なら保存済みのアバターを使う
/// (空文字ならアバターを外す)。
pub(crate) struct ProfileInput {
    pub name: String,
    /// None なら保存済み/ノード上の最新の自己紹介を引き継ぐ(復元時の表示名設定)。
    pub bio: Option<String>,
    pub avatar: Option<String>,
}

/// 開始時のアカウントのまま `f` を実行する。途中で別アカウントへ切り替わって
/// いたら中断する(client の差し替えより先に世代番号が増えるので、client ロック
/// の下で照合すれば、旧アカウントの client か、中断かのどちらかになる)。
fn with_same_client<R>(
    state: &AppState,
    gen: u64,
    f: impl FnOnce(&mut Client) -> Result<R, String>,
) -> Result<R, String> {
    with_client(state, |c| {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        f(c)
    })
}

/// 呼び出し側が persist_lock を保持しているときの世代確認。
/// アカウント差し替えは同じロックを取るため、これが通れば critical section の
/// 途中で別アカウントへ切り替わらない。
fn ensure_generation_locked(state: &AppState, gen: u64) -> Result<(), String> {
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    Ok(())
}

/// 設定などのアプリデータ変更を、開始時のアカウント世代のまま persist_lock の下で
/// 行い、変更があれば同じ critical section で Vault に永続化する。
/// ロック外で変更してから persist すると、差し替えと競合して別アカウントの状態へ
/// 混ざったり更新が失われたりする。
fn update_app_data_for_gen<R>(
    state: &AppState,
    gen: u64,
    f: impl FnOnce(&mut AppData) -> Result<(R, bool), String>,
) -> Result<R, String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(state, gen)?;
    let (out, changed) = with_app_data(state, |d| f(d))??;
    if changed {
        crate::persist_vault_locked(state)?;
    }
    Ok(out)
}

/// 送信系操作の共通ゲート。呼び出し側は persist_lock を保持していること。
/// 解除済み端末からは公開・送信をせず、接続先の無いときはネットワーク発見を始めない。
fn send_gate_locked(state: &AppState, own: &[String]) -> Result<Vec<String>, String> {
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    if d.device_revoked {
        return Err("device revoked".into());
    }
    let nodes = effective_nodes(&d, own);
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    Ok(nodes)
}

/// ネットワーク送信の直前に、永続化したアカウントのままかを確認する。
fn ensure_generation_current(state: &AppState, gen: u64) -> Result<(), String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(state, gen)
}

/// 識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を全ノードに公開する。
///
/// `profile` が None なら保存済みの表示名・自己紹介・アバターで出し直す(自動再公開)。
/// 内容の確定と版の前進は publish_lock で直列化し、保存済みの内容はロックの
/// 内側で読む(手動の変更を自動再公開の古い内容が上書きしないように)。
/// 開始後に別アカウントへ切り替わったら中断する。
///
/// 複数端末(§18): ノード上の自分の端末リスト・プロフィールを読み、他の端末の項目と
/// 配送先を引き継ぐ(devices.rs)。自分が外された新しいリストがあれば公開をやめる。
pub(crate) fn publish_identity_core(
    state: &AppState,
    profile: Option<ProfileInput>,
) -> Result<(), String> {
    publish_identity_with_expected(state, profile, None, None)
}

pub(crate) fn publish_identity_with(
    state: &AppState,
    profile: Option<ProfileInput>,
    app: Option<&tauri::AppHandle>,
) -> Result<(), String> {
    publish_identity_with_expected(state, profile, app, None)
}

/// 識別情報・バンドルのネットワーク公開フェーズを状態ごとに直列化する。
///
/// 版の確定は publish_lock で直列化しているが、ネットワーク送信はロックを
/// 手放してから行う(設定操作を待たせないため)。確定した順と逆に送信されると、
/// 古い版の put がノードに VersionRollback で拒否され、公開全体が失敗したように
/// 見えてメールボックス登録まで飛ばしてしまう。送信フェーズだけをこのロックで
/// 直列化し、確定した版の順に届くようにする。
///
/// ロック順は publish_net → publish_lock → persist_lock。publish_lock を保持した
/// ままこのロックを取る経路を作らないこと(デッドロックする)。
fn publish_net_mutex(state: &AppState) -> &'static std::sync::Mutex<()> {
    static LOCKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<usize, &'static std::sync::Mutex<()>>>,
    > = std::sync::OnceLock::new();
    let key = state as *const AppState as usize;
    let map = LOCKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(key).or_insert_with(|| -> &'static std::sync::Mutex<()> {
        Box::leak(Box::new(std::sync::Mutex::new(())))
    })
}

fn lock_publish_net(state: &AppState) -> std::sync::MutexGuard<'static, ()> {
    publish_net_mutex(state)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn try_lock_publish_net(state: &AppState) -> Option<std::sync::MutexGuard<'static, ()>> {
    match publish_net_mutex(state).try_lock() {
        Ok(guard) => Some(guard),
        Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// ノードが版の巻き戻り(同版の別内容を含む)で put を拒否したか。
/// ノードは DeliveryError を Debug 表記のままエラー文字列にする。
fn is_version_rollback(err: &kamelio_net::client::NetError) -> bool {
    matches!(
        err,
        kamelio_net::client::NetError::NodeError(msg) if msg.as_str() == "VersionRollback"
    )
}

pub(crate) fn publish_identity_with_expected(
    state: &AppState,
    profile: Option<ProfileInput>,
    app: Option<&tauri::AppHandle>,
    expected_gen: Option<u64>,
) -> Result<(), String> {
    // 世代・保存済みの内容・接続先は、アカウント差し替えと同じ persist_lock の下で
    // 一緒に読む(新しい世代と古いアカウントのデータを組み合わせないように)。
    let own = own_node_addrs(state);
    let (gen, nodes, revoked, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        if expected_gen.is_some_and(|expected| gen != expected) {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let (nodes, revoked, route) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| {
                (
                    effective_nodes(&d, &own),
                    d.device_revoked,
                    NetRoute::from_data(&d),
                )
            })?;
        (gen, nodes, revoked, route)
    };
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    if let Some(p) = &profile {
        if p.name.trim().is_empty() {
            return Err("display name required".into());
        }
        if p.name.chars().count() > MAX_PROFILE_CHARS
            || p.bio
                .as_deref()
                .is_some_and(|b| b.chars().count() > MAX_PROFILE_CHARS)
        {
            return Err("profile too long".into());
        }
    }

    // 1. 版の計算: 到達できる全ノードの現行版を観測して最大を取り、
    //    ローカル記録と大きい方に +1(§17。ノード間の版の偏りでも単調性を保つ)。
    //    同時に、自分の端末リスト・プロフィール(他の端末が出したものかもしれない)を読む。
    let now = now();
    let mut observed: Option<u64> = None;
    let mut seen_profile: Option<kamelio_core::objects::Profile> = None;
    let mut seen_list: Option<kamelio_core::objects::DeviceList> = None;
    let (own_aid, own_rvk, own_dev) = with_same_client(state, gen, |c| {
        Ok((
            c.account().account_id(),
            c.account().root().verifying_key(),
            c.account().device().device_id(),
        ))
    })?;
    let (via_tor, direct): (Vec<String>, Vec<String>) = nodes
        .iter()
        .cloned()
        .partition(|a| routes_via_tor(route, a));
    let mut direct_checked = false;
    for addr in direct.iter().chain(via_tor.iter()) {
        // Standard/Relay モードでは、直通ノードで現行版を観測できたら .onion 接続を待たない。
        if direct_checked && !direct.is_empty() && via_tor.contains(addr) {
            break;
        }
        if let Ok(mut conn) = connect_node(state, addr, route) {
            if let Ok(Some(p)) = Client::fetch_profile_full(&mut conn, &own_aid, &own_rvk) {
                direct_checked |= !via_tor.contains(addr);
                observed = Some(observed.map_or(p.version, |cur| cur.max(p.version)));
                if seen_profile.as_ref().is_none_or(|s| p.version > s.version) {
                    seen_profile = Some(p);
                }
            }
            if let Ok(Some(l)) = Client::fetch_device_list(&mut conn, &own_aid, &own_rvk) {
                direct_checked |= !via_tor.contains(addr);
                if seen_list.as_ref().is_none_or(|s| l.version > s.version) {
                    seen_list = Some(l);
                }
            }
        }
    }

    // 2. 状態変更をまとめて行う: プレキー補充 + プロフィール版の前進 +
    //    端末リスト版の前進。公開前に必ず永続化する(§15.7)。
    //    永続化前に公開すると、クラッシュ後に同じ版で別内容を署名しかねない。
    //    公開の直列化(publish_lock)はこの区間だけ: 公開する内容はここで確定し、
    //    後から確定した方がより大きな版を持つので、手動の変更を自動が上書きしない。
    //    差し替えと同じ persist_lock の下で、世代を確かめてから行う。
    //    送信フェーズは publish_net で直列化し、確定した順にネットワークへ出す
    //    (バンドル補充の並行公開が先に届いて VersionRollback になるのを防ぐ)。
    let _publish_net = lock_publish_net(state);
    let (profile_version, dl_version, bundle_epoch, display_name, bio, avatar, others, retired) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let local_profile_version = with_same_client(state, gen, |c| Ok(c.profile_version()))?;
        let (display_name, bio, avatar) = {
            let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
            match &profile {
                Some(p) => {
                    let bio = match &p.bio {
                        Some(b) => b.trim().to_owned(),
                        None => {
                            // 表示名だけを設定する経路(復元時)では、既存の自己紹介を
                            // 空で上書きせず、ノード上のより新しい版か手元の値を残す。
                            let newer = seen_profile.as_ref().filter(|sp| {
                                sp.version > local_profile_version
                                    && !sp.display_name.trim().is_empty()
                            });
                            newer
                                .map(|sp| sp.bio.clone())
                                .unwrap_or_else(|| d.profile_bio.clone())
                        }
                    };
                    (
                        p.name.trim().to_owned(),
                        bio,
                        p.avatar.clone().unwrap_or_else(|| d.profile_avatar.clone()),
                    )
                }
                None => {
                    // 別の端末がより新しい版で編集していれば引き継ぐ。引き継がないと、
                    // 片方の端末での編集が、もう片方の端末の自動再公開(3 日ごと)で
                    // 古い内容に巻き戻る。明示的な編集(Some)はこの分岐に入らないので、
                    // 利用者の操作が常に勝つ。
                    let newer = seen_profile.as_ref().filter(|sp| {
                        sp.version > local_profile_version && !sp.display_name.trim().is_empty()
                    });
                    if let Some(sp) = newer {
                        (
                            sp.display_name.clone(),
                            sp.bio.clone(),
                            sp.avatar_ref.clone().unwrap_or_default(),
                        )
                    } else {
                        (
                            d.profile_name.clone(),
                            d.profile_bio.clone(),
                            d.profile_avatar.clone(),
                        )
                    }
                }
            }
        };
        if display_name.is_empty() {
            return Err("display name required".into());
        }
        // 他の端末を引き継ぐ。自分が外されていたら公開しない(状態だけ保存する)。
        let merged = with_app_data(state, |d| {
            devices::merge_devices(d, &own_dev, seen_list.as_ref())
        })?;
        let Ok(others) = merged else {
            crate::persist_vault_locked(state)?;
            return Err("device revoked".into());
        };
        let profile_version = with_same_client(state, gen, |c| {
            c.ensure_prekey_stock(PREKEY_STOCK, PREKEY_STOCK)
                .map_err(|_| "prekey replenish failed".to_string())?;
            c.advance_profile_version(observed)
                .map_err(|_| "profile version overflow".to_string())
        })?;
        let seen_version = seen_list.as_ref().map_or(0, |l| l.version);
        let (dl_version, bundle_epoch, retired) = with_app_data(state, |d| {
            d.device_list_version = d.device_list_version.max(seen_version).saturating_add(1);
            d.device_list_known_version = d.device_list_known_version.max(seen_version);
            d.bundle_epoch = d.bundle_epoch.saturating_add(1);
            // この公開がバンドルを含む。ネットワーク送信・クラッシュで完了しなければ
            // 次の補充/再公開で出し直せるよう、試行前に dirty を永続化しておく。
            d.bundle_dirty = true;
            // 自動再公開で同じ内容を出し直せるよう、公開する内容も保存しておく。
            d.profile_name = display_name.clone();
            d.profile_bio = bio.clone();
            d.profile_avatar = avatar.clone();
            if !avatar.is_empty() {
                media::remember_own_attachments(d, std::slice::from_ref(&avatar));
            }
            d.needs_manual_publish = false;
            (d.device_list_version, d.bundle_epoch, d.retired_devices.clone())
        })?;
        crate::persist_vault_locked(state)?;
        // アカウント切り替え一覧に出す表示名を Vault と同時に(persist_lock 下で)同期する。
        crate::sync_registry_name(state, &display_name);
        (
            profile_version,
            dl_version,
            bundle_epoch,
            display_name,
            bio,
            avatar,
            others,
            retired,
        )
    };

    let expires = now + OBJECT_TTL_SECS;
    // 署名済みオブジェクトとメールボックス登録情報をクライアントロック下で 1 回だけ作成し、
    // ネットワーク送信中は client ロックを持たない(他コマンドをブロックせず署名も重複させない)。
    let avatar_ref = (!avatar.is_empty()).then(|| avatar.clone());
    struct SignedIdentity {
        aid: AccountId,
        root_vk_bytes: Vec<u8>,
        dl_obj: Vec<u8>,
        dl_version: u64,
        prof_obj: Vec<u8>,
        profile_version: u64,
        bundle_key: Vec<u8>,
        bundle_obj: Vec<u8>,
        bundle_epoch: u64,
        now: u64,
        expires: u64,
    }
    let (signed_id, direct_regs, tor_regs) = with_same_client(state, gen, |c| {
        use kamelio_core::objects::{Profile, SignedObject};
        let aid = c.account().account_id();
        let root_vk_bytes = c.account().root().verifying_key().to_bytes();
        let dl = c.device_list_with_retired(
            &others,
            &retired,
            dl_version,
            now,
            DEVICE_LIST_TTL_SECS,
        );
        let dl_obj = SignedObject::sign(dl, c.account().root().signing_key())
            .and_then(|s| s.encode_envelope())
            .map_err(|_| "device list publish failed".to_string())?;
        let destinations = devices::merge_destinations(
            seen_profile.as_ref(),
            &others,
            own_destinations(c, &nodes),
        );
        let prof = Profile {
            account: aid,
            version: profile_version,
            created_at: now,
            display_name: display_name.clone(),
            bio: bio.clone(),
            avatar_ref: avatar_ref.clone().filter(|r| !r.is_empty()),
            destinations,
        };
        let prof_obj = SignedObject::sign(prof, c.account().root().signing_key())
            .and_then(|s| s.encode_envelope())
            .map_err(|_| "profile publish failed".to_string())?;
        let bundle = c
            .issue_bundle(bundle_epoch, now, expires)
            .map_err(|_| "bundle publish failed".to_string())?;
        let bundle_obj = bundle
            .encode()
            .map_err(|_| "bundle publish failed".to_string())?;
        let mut bundle_key = Vec::with_capacity(48);
        bundle_key.extend_from_slice(&aid);
        bundle_key.extend_from_slice(&c.account().device().device_id());
        let direct_regs = direct
            .iter()
            .map(|a| mailbox_registration(c, a))
            .collect::<Result<Vec<_>, String>>()?;
        let tor_regs = via_tor
            .iter()
            .map(|a| mailbox_registration(c, a))
            .collect::<Result<Vec<_>, String>>()?;
        Ok((
            SignedIdentity {
                aid,
                root_vk_bytes,
                dl_obj,
                dl_version,
                prof_obj,
                profile_version,
                bundle_key,
                bundle_obj,
                bundle_epoch,
                now,
                expires,
            },
            direct_regs,
            tor_regs,
        ))
    })?;
    let published_device_ids: Vec<[u8; 16]> = others.iter().map(|e| e.device_id).collect();
    let signed_id = std::sync::Arc::new(signed_id);
    let publish_batch = move |state: &AppState,
                              regs: &[MailboxRegistration],
                              id: &SignedIdentity|
          -> (usize, Option<String>, bool) {
        use kamelio_net::protocol::objkind;
        let mut ok = 0usize;
        let mut first_err: Option<String> = None;
        let mut bundle_rollback = false;
        for reg in regs {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                break;
            }
            let r = (|| -> Result<(), String> {
                let mut conn = connect_node(state, &reg.addr, route)?;
                // 端末リスト・プロフィール等の公開をメールボックス登録(PoW あり)より先に行う。
                // スマホ等での PoW が長引いたり失敗しても、新しい端末の DeviceList が
                // 確実にノードへ届き、他ユーザーから投稿が見えるようにする。
                conn.put_object(
                    objkind::ROOT_KEY,
                    &id.aid,
                    id.now,
                    &id.root_vk_bytes,
                    id.expires,
                )
                .map_err(|_| "root key publish failed".to_string())?;
                conn.put_object(
                    objkind::DEVICE_LIST,
                    &id.aid,
                    id.dl_version,
                    &id.dl_obj,
                    id.expires,
                )
                .map_err(|_| "device list publish failed".to_string())?;
                conn.put_object(
                    objkind::PROFILE,
                    &id.aid,
                    id.profile_version,
                    &id.prof_obj,
                    id.expires,
                )
                .map_err(|_| "profile publish failed".to_string())?;
                match conn.put_object(
                    objkind::BUNDLE,
                    &id.bundle_key,
                    id.bundle_epoch,
                    &id.bundle_obj,
                    id.expires,
                ) {
                    Ok(()) => {}
                    // 新しい epoch のバンドルが既に置かれている(並行する補充・再公開、
                    // または旧 epoch の遅れて届いた送信)。バンドルだけが新しい版で
                    // 上書きされているので、登録・識別情報の成功は妨げない。dirty は
                    // 残るため、必要なら次の補充/再公開が次の epoch で追いつく。
                    Err(e) if is_version_rollback(&e) => bundle_rollback = true,
                    Err(_) => return Err("bundle publish failed".to_string()),
                }
                conn.register(&reg.mbox, &reg.read, &reg.ack, &reg.delete)
                    .map_err(|_| "mailbox register failed".to_string())?;
                Ok(())
            })();
            match r {
                Ok(()) => ok += 1,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(format!("{}: {e}", reg.addr));
                    }
                }
            }
        }
        (ok, first_err, bundle_rollback)
    };
    let (mut published, mut first_err, mut bundle_rollback) =
        publish_batch(state, &direct_regs, &signed_id);
    if !tor_regs.is_empty() {
        match app {
            Some(app) if published > 0 => {
                // 直通ノードへの公開が成功したため、.onion への公開は裏で進める(UI を待たせない)。
                let app = app.clone();
                let id_bg = std::sync::Arc::clone(&signed_id);
                crate::platform::spawn("kamelio-id-tor", move || {
                    use tauri::Manager;
                    let state = app.state::<AppState>();
                    // 後から確定した公開と送信が前後しないよう、送信フェーズの
                    // ロックを取ってから送る。
                    let _publish_net = lock_publish_net(&state);
                    let _ = publish_batch(&state, &tor_regs, &id_bg);
                });
            }
            _ => {
                let (tor_ok, tor_err, tor_rollback) =
                    publish_batch(state, &tor_regs, &signed_id);
                published += tor_ok;
                bundle_rollback |= tor_rollback;
                if first_err.is_none() {
                    first_err = tor_err;
                }
            }
        }
    }
    if published == 0 {
        return Err(format!(
            "どのノードにも公開できませんでした: {}",
            first_err.unwrap_or_default()
        ));
    }
    if let Ok(mut dl_cache) = state.device_list_cache.lock() {
        dl_cache.remove(&own_aid);
    }
    // 公開時刻・公開した端末リストの版の記録(自動再公開と解除の検出の基準)。
    // dirty は、この公開が確定させた版のまま進んでいないときだけ下ろす
    // (並行する端末解除・バンドル補充を古い公開の完了で消さない)。
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
            && with_app_data(state, |d| {
                d.last_identity_publish = now;
                d.own_dl_published = d.own_dl_published.max(dl_version);
                d.device_list_known_version = d.device_list_known_version.max(dl_version);
                // この公開リストに含まれた端末を記録する。以後の検証済みリストから
                // その端末が欠けたら本物の解除として扱う。
                for o in d.own_devices.iter_mut() {
                    if published_device_ids
                        .iter()
                        .any(|id| hex_encode(id) == o.device_hex)
                    {
                        o.published_version = o.published_version.max(dl_version);
                    }
                }
                if d.device_list_version == dl_version {
                    d.identity_dirty = false;
                }
                if d.bundle_epoch == bundle_epoch && !bundle_rollback {
                    d.bundle_dirty = false;
                }
            })
            .is_ok()
        {
            let _ = crate::persist_vault_locked(state);
        }
    }
    Ok(())
}

/// 公開情報の状態(設定画面の表示用)。
#[derive(serde::Serialize)]
pub struct PublishStatus {
    /// 公開情報が期限切れで、利用者の再公開が必要。
    pub needs_manual_publish: bool,
    /// 最後に公開した時刻(UNIX 秒、未公開なら 0)。
    pub last_publish: u64,
}

#[tauri::command(async)]
pub fn get_publish_status(state: tauri::State<AppState>) -> PublishStatus {
    state
        .app_data
        .lock()
        .map(|d| PublishStatus {
            needs_manual_publish: d.needs_manual_publish,
            last_publish: d.last_identity_publish,
        })
        .unwrap_or(PublishStatus {
            needs_manual_publish: false,
            last_publish: 0,
        })
}

/// 公開オブジェクト(投稿・削除の印・プロフィール・端末リスト・添付など)をノードに
/// 要求する保管期限。ノード側の上限 `MAX_OBJECT_TTL_SECS` は 90 日で、
/// `expires_at - now > MAX_OBJECT_TTL_SECS` の put は拒否されるため、クライアントの
/// 時計がノードより進んでいても拒否されないよう 1 日の余裕を引いた 89 日を指定する
/// (利用者から見た保管期間は約 90 日)。
pub(crate) const OBJECT_TTL_SECS: u64 = 89 * 86400;

/// 端末リストの署名上の有効期限。ノードの保管期限(約 90 日)と同じにする。
/// プロフィール・バンドルもノード上で約 90 日で消えるので、これより短くすると
/// 「しばらくアプリを開いていない相手に DM できない」期間が無意味に延びる。
/// 公開中は 3 日ごとに出し直すので、失効(削除済み端末)の反映もこの周期で進む。
const DEVICE_LIST_TTL_SECS: u64 = OBJECT_TTL_SECS;

/// 識別情報の再公開間隔。端末リストの署名有効期限・ノードの保管期限(約 90 日)より
/// 十分短くし、数日アプリを開かなくても切れないようにする。
const IDENTITY_REFRESH_SECS: u64 = 3 * 86400;
/// 自分の投稿の期限延長の間隔(ノードの保管期限 約 90 日に対して)。
const POST_REFRESH_SECS: u64 = 7 * 86400;
/// 自動再公開の失敗時に、次に試すまでの最短間隔(ポーリングごとの再試行を防ぐ)。
const REPUBLISH_RETRY_SECS: u64 = 600;
/// 添付の期限延長に失敗したときの再試行間隔。1 件でも取り戻せない添付があると
/// 期限延長は毎回失敗するため、10 分間隔で全添付を読み直し続けないよう日単位にする。
const MEDIA_RETRY_SECS: u64 = 86400;
/// 自動再公開の実行中(バックグラウンドで 1 つだけ走らせる)。
static REPUBLISH_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 期限切れ前の自動再公開が必要なら、バックグラウンドで始める(ポーリングから呼ぶ)。
///
/// 最終公開時刻は Vault に保存されるので、アプリを長く閉じていた場合も起動後の
/// 最初のポーリングで追いつく。ネットワーク処理は長くかかりうるので、ポーリング
/// (受信)を待たせないよう別スレッドで行う。試行間隔はアカウントごとに管理する。
fn republish_maybe(app: &tauri::AppHandle, state: &AppState) {
    let now = now();
    // 実行中なら何もしない(試行時刻も進めない — 進めると、切り替え後のアカウントの
    // 期限切れ前の再公開が無駄に遅れる)。
    if REPUBLISH_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let due = with_app_data(state, |d| {
        if now.saturating_sub(d.last_republish_attempt) < REPUBLISH_RETRY_SECS {
            return false;
        }
        // 一度も公開していない(表示名が無く、取り戻しの確認も済んだ)アカウントは対象外。
        let never_published = d.profile_name.is_empty() && d.profile_lookup_done;
        let id_due = !never_published
            && !d.device_revoked
            && (d.identity_dirty
                || now.saturating_sub(d.last_identity_publish) >= IDENTITY_REFRESH_SECS);
        let posts_due =
            !d.device_revoked && now.saturating_sub(d.last_post_refresh) >= POST_REFRESH_SECS;
        // フォロー・フォロワー一覧の変化などで保留になったプロフィール拡張の再公開。
        let ext_due = d.profile_ext_dirty
            && (d.publish_following || d.publish_followers)
            && d.last_identity_publish > 0
            && !d.device_revoked;
        // 添付の期限延長と未公開の ModList も、identity/posts の周期を待たずに再試行する。
        // 添付は失敗時の再試行を試行時刻で日単位に抑える(1 件の欠落で 10 分ごとに
        // 全添付を読み直し続けない)。
        let media_due = !d.device_revoked
            && now.saturating_sub(d.last_attachment_refresh) >= POST_REFRESH_SECS
            && now.saturating_sub(d.last_attachment_attempt) >= MEDIA_RETRY_SECS;
        let modlist_due = !d.device_revoked
            && (d.mod_list_pending_publish
                || (d.last_mod_list_refresh > 0
                    && now.saturating_sub(d.last_mod_list_refresh) >= POST_REFRESH_SECS));
        if id_due || posts_due || ext_due || media_due || modlist_due {
            d.last_republish_attempt = now;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if !due {
        REPUBLISH_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    }
    let app = app.clone();
    let spawned = crate::platform::spawn("kamelio-republish", move || {
        use tauri::Manager;
        let state = app.state::<AppState>();
        run_republish(&state);
        REPUBLISH_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    });
    if !spawned {
        REPUBLISH_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn run_republish(state: &AppState) {
    let now = now();
    // 世代とアプリデータは、差し替えと同じ persist_lock の下で一緒に読む。
    let Ok((gen, (name_empty, lookup_done, last_id, last_posts, revoked, id_dirty))) = state
        .persist_lock
        .lock()
        .map_err(|_| ())
        .and_then(|_persist| {
            let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
            state
                .app_data
                .lock()
                .map(|d| {
                    (
                        gen,
                        (
                            d.profile_name.is_empty(),
                            d.profile_lookup_done,
                            d.last_identity_publish,
                            d.last_post_refresh,
                            d.device_revoked,
                            d.identity_dirty,
                        ),
                    )
                })
                .map_err(|_| ())
        })
    else {
        return;
    };
    let mut ext_republished = false;
    if id_dirty || now.saturating_sub(last_id) >= IDENTITY_REFRESH_SECS {
        if name_empty && !lookup_done {
            // 自動再公開の導入前に公開したアカウントは表示名が保存されていない。
            // ノード上の自分のプロフィール(署名検証済み)から一度だけ取り戻す。
            // どのノードからも応答が無ければ(オフライン・Tor 準備中)、確認済みに
            // しない(次の機会にもう一度確かめる)。
            if let Ok(found) = own_published_profile(state, gen) {
                if let Ok(_persist) = state.persist_lock.lock() {
                    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                        && with_app_data(state, |d| {
                            d.profile_lookup_done = true;
                            match &found {
                                Some((n, b)) => {
                                    d.profile_name = n.clone();
                                    d.profile_bio = b.clone();
                                }
                                // 以前に公開した(端末リストの版が進んでいる)のに、ノード上の
                                // プロフィールが既に期限切れで取り戻せない。自動では出し直せない
                                // ので、画面で手動の再公開を促す。
                                None if d.device_list_version > 0 => d.needs_manual_publish = true,
                                None => {}
                            }
                        })
                        .is_ok()
                    {
                        let _ = crate::persist_vault_locked(state);
                    }
                }
            }
        }
        // 表示名が無い(未公開・手動の再公開待ち)なら出し直さない(無駄な通信をしない)。
        // 保存済みの内容は publish_identity_core がロックの内側で読み直す。
        let has_name = state
            .app_data
            .lock()
            .map(|d| !d.profile_name.is_empty())
            .unwrap_or(false);
        if has_name {
            let _ = publish_identity_core(state, None);
            let _ = extras::publish_profile_ext_core(state);
            ext_republished = true;
        }
    }
    // フォロー・フォロワー一覧の変化などで保留になっているプロフィール拡張を、
    // 識別情報の再公開周期を待たずに裏で反映する(失敗したら印が残るので次回再試行)。
    if !ext_republished {
        let ext_dirty = state
            .app_data
            .lock()
            .map(|d| d.profile_ext_dirty && (d.publish_following || d.publish_followers))
            .unwrap_or(false);
        if ext_dirty {
            let _ = extras::publish_profile_ext_core(state);
        }
    }
    if !revoked
        && now.saturating_sub(last_posts) >= POST_REFRESH_SECS
        && matches!(refresh_own_posts(state), Ok(true))
    {
        if let Ok(_persist) = state.persist_lock.lock() {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                && with_app_data(state, |d| d.last_post_refresh = now).is_ok()
            {
                let _ = crate::persist_vault_locked(state);
            }
        }
    }
    // 自分の添付(投稿の画像・アバター)の期限も同じ周期で延ばす。失敗時は
    // last_attachment_attempt を進めて日単位で再試行する(成功時刻 latr とは分ける)。
    let (last_media, last_media_try) = state
        .app_data
        .lock()
        .map(|d| (d.last_attachment_refresh, d.last_attachment_attempt))
        .unwrap_or((0, 0));
    if !revoked
        && now.saturating_sub(last_media) >= POST_REFRESH_SECS
        && now.saturating_sub(last_media_try) >= MEDIA_RETRY_SECS
    {
        let media_ok = media::refresh_own_media(state, gen).is_ok();
        if let Ok(_persist) = state.persist_lock.lock() {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                && with_app_data(state, |d| {
                    d.last_attachment_attempt = now;
                    if media_ok {
                        d.last_attachment_refresh = now;
                    }
                })
                .is_ok()
            {
                let _ = crate::persist_vault_locked(state);
            }
        }
    }
    // 自分の ModList も投稿と同じ周期で TTL を更新する。未公開の変更も
    // 現状態全体を載せた新版で追いつかせる。
    let modlist_due = state
        .app_data
        .lock()
        .map(|d| {
            d.mod_list_pending_publish
                || (d.last_mod_list_refresh > 0
                    && now.saturating_sub(d.last_mod_list_refresh) >= POST_REFRESH_SECS)
        })
        .unwrap_or(false);
    if !revoked && modlist_due {
        let _ = moderation::refresh_own_mod_list(state);
    }
}

/// ノード上の自分のプロフィール(ルート鍵で検証)の表示名・自己紹介。
/// どのノードからも応答が無ければ Err(公開の有無を判断できない)。
fn own_published_profile(state: &AppState, gen: u64) -> Result<Option<(String, String)>, ()> {
    let own = own_node_addrs(state);
    let (nodes, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| ())?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(());
        }
        state
            .app_data
            .lock()
            .map(|d| (effective_nodes(&d, &own), NetRoute::from_data(&d)))
            .map_err(|_| ())?
    };
    let (aid, rvk) = with_same_client(state, gen, |c| {
        Ok((c.account().account_id(), c.account().root().verifying_key()))
    })
    .map_err(|_| ())?;
    let mut answered = false;
    let mut best: Option<(u64, String, String)> = None;
    for addr in &nodes {
        let Ok(mut conn) = connect_node(state, addr, route) else {
            continue;
        };
        match Client::fetch_profile(&mut conn, &aid, &rvk) {
            Ok(Some((v, name, bio))) => {
                answered = true;
                if best.as_ref().is_none_or(|(bv, _, _)| v > *bv) {
                    best = Some((v, name, bio));
                }
            }
            Ok(None) => answered = true,
            Err(_) => {}
        }
    }
    if !answered {
        return Err(());
    }
    Ok(best
        .filter(|(_, n, _)| !n.trim().is_empty())
        .map(|(_, n, b)| {
            (
                n.chars().take(MAX_PROFILE_CHARS).collect(),
                b.chars().take(MAX_PROFILE_CHARS).collect(),
            )
        }))
}

/// 1 回の期限延長で扱う投稿数(新しい順)。残りは続きの位置から次の機会に行う。
const MAX_REFRESH_POSTS: u64 = 4096;

/// 自分(この端末)の投稿をノードから集め、検証したうえで全ノードに置き直す。
///
/// ノードは同じ内容の再 put を期限の延長として受理する。持っていないノードには
/// 新規に置かれる(ノード間の複製を兼ねる)。ノードが返したバイト列は自分の
/// 端末鍵の署名とキーの対応を検証してから使う(偽物を広めない)。
/// 戻り値: Ok(true) = 全件を延長し終えた、Ok(false) = 今回の分は済んだが続きがある
/// (続きは `post_refresh_cursor` から次の機会に行う)。
fn refresh_own_posts(state: &AppState) -> Result<bool, String> {
    refresh_own_posts_impl(state, || {})
}

fn refresh_own_posts_impl(
    state: &AppState,
    before_commit: impl Fn(),
) -> Result<bool, String> {
    use kamelio_core::objects::{PublicPost, SignedObject};
    // 世代と接続先は、アカウント差し替えと同じ persist_lock の下で一緒に読む
    // (別アカウントのノードへ投稿を置かないように)。
    let own = own_node_addrs(state);
    let (gen, nodes, cursor, deleted, route, revoked) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (nodes, cursor, deleted, route, revoked) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| {
                (
                    effective_nodes(&d, &own),
                    d.post_refresh_cursor,
                    extras::own_deleted_keys(&d),
                    NetRoute::from_data(&d),
                    d.device_revoked,
                )
            })?;
        (gen, nodes, cursor, deleted, route, revoked)
    };
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let (account, device_id, device_vk, next_seq) = with_same_client(state, gen, |c| {
        Ok((
            c.account().account_id(),
            c.account().device().device_id(),
            c.account().device().verifying_key(),
            c.feed_sequence().0,
        ))
    })?;
    if next_seq == 0 {
        return Ok(true); // まだ投稿していない
    }
    /// ノードごとの接続状態。
    struct Slot {
        addr: String,
        conn: Option<BoxedNodeClient>,
        /// 期限延長に対応していないとみなした(自分が返した内容そのものの再公開を
        /// 拒否した)。以後は置きに行かない。
        rejects_puts: bool,
        /// 接続できなかった。この回の残りでは使わない(Tor の接続待ちを何千回も
        /// 繰り返さない)。
        dead: bool,
    }
    /// 1 回の要求。通信の失敗(Io など)のときだけ 1 度張り直して再試行する。
    /// ノードの拒否(NodeError)では張り直さない(無駄な Tor 回路を作らない)。
    fn call<R>(
        state: &AppState,
        slot: &mut Slot,
        route: NetRoute,
        mut f: impl FnMut(&mut BoxedNodeClient) -> Result<R, kamelio_net::client::NetError>,
    ) -> Result<R, kamelio_net::client::NetError> {
        if slot.dead {
            return Err(kamelio_net::client::NetError::BadResponse);
        }
        if slot.conn.is_none() {
            slot.conn = connect_node(state, &slot.addr, route).ok();
            slot.dead = slot.conn.is_none();
        }
        let Some(c) = slot.conn.as_mut() else {
            return Err(kamelio_net::client::NetError::BadResponse);
        };
        match f(c) {
            Err(kamelio_net::client::NetError::Io(_))
            | Err(kamelio_net::client::NetError::BadResponse) => {
                slot.conn = connect_node(state, &slot.addr, route).ok();
                slot.dead = slot.conn.is_none();
                let c = slot
                    .conn
                    .as_mut()
                    .ok_or(kamelio_net::client::NetError::BadResponse)?;
                f(c)
            }
            other => other,
        }
    }
    let mut slots: Vec<Slot> = nodes
        .iter()
        .map(|addr| {
            let conn = connect_node(state, addr, route).ok();
            Slot {
                addr: addr.clone(),
                dead: conn.is_none(),
                conn,
                rejects_puts: false,
            }
        })
        .collect();
    if slots.iter().all(|s| s.dead) {
        return Err("no node reachable".into());
    }
    // タイムラインの検証は連番 0 からのハッシュ連鎖をたどるので、古い投稿が
    // 1 件でも消えると以降がすべて表示されなくなる。古いものも含めて全件を
    // 延長する。1 回に扱うのは MAX_REFRESH_POSTS 件までで、残りは続きの位置
    // (cursor)を保存して次の機会(再試行間隔後)に続ける。キーは投稿確定後の
    // 連番(= device_sequence + 1)で置かれている(publish_post_cmd)。CLI 由来の
    // device_sequence と同じキーも許す。
    let top = if cursor == 0 || cursor > next_seq {
        next_seq
    } else {
        cursor
    };
    let lowest = top.saturating_sub(MAX_REFRESH_POSTS.saturating_sub(1));
    let expires = now() + OBJECT_TTL_SECS;
    // 削除した投稿のキー連番(投稿は置き直さない。代わりに削除の印を置き直す — 削除の
    // 時点でつながらなかったノードにも、元の投稿の代わりに印が届くように)。
    let deleted_seqs: std::collections::HashSet<u64> = deleted
        .iter()
        .filter_map(|k| social::parse_post_key(k))
        .filter(|k| k.author == account && k.device == device_id)
        .map(|k| k.key_seq)
        .collect();
    // 削除の照合は post_id でも行う。連番の表記が位置とずれて記録されると
    // (エイリアス表記で消した場合)、連番だけの照合では削除したはずの投稿を
    // 延々と置き直してしまう。post_id は署名された中身なので位置に依らない。
    let deleted_post_ids: std::collections::HashSet<[u8; 32]> = deleted
        .iter()
        .filter_map(|k| social::parse_post_key(k))
        .filter(|k| k.author == account && k.device == device_id)
        .map(|k| k.post_id)
        .collect();
    // 置き直せなかった投稿: (拒否したノード, 通信の失敗があったか)。
    let mut unstored: Vec<(Vec<usize>, bool)> = Vec::new();
    for key_seq in (lowest..=top).rev() {
        // 途中でアカウントが切り替わったら中断する(別アカウントの通信に混ぜない)。
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        if slots.iter().all(|s| s.dead) {
            return Err("no node reachable".into());
        }
        let key = kamelio_client::social::post_key(&account, &device_id, key_seq);
        if deleted_seqs.contains(&key_seq) {
            // 削除マーカーも署名済み投稿と同じくアカウントに結びつく公開操作。
            // ネットワーク読み込みの後ではないが、投入の境界では同じ世代確認を通す。
            // 通常の投稿と同じく失敗を記録し、未投入なら期限延長の完了時刻を
            // 進めない(削除時に落ちていたノードへ次の再試行で届けるため)。
            let mut stored = 0usize;
            let mut rejected_by: Vec<usize> = Vec::new();
            let mut transport_failed = false;
            for (i, slot) in slots.iter_mut().enumerate() {
                if slot.rejects_puts || slot.dead {
                    continue;
                }
                if stored == 0 {
                    before_commit();
                    ensure_generation_current(state, gen)?;
                }
                match call(state, slot, route, |c| {
                    c.put_object(
                        kamelio_net::protocol::objkind::POST,
                        &key,
                        extras::DELETED_MARKER_VERSION,
                        extras::DELETED_MARKER,
                        expires,
                    )
                }) {
                    Ok(()) => stored += 1,
                    Err(kamelio_net::client::NetError::NodeError(_)) => rejected_by.push(i),
                    Err(_) => transport_failed = true,
                }
            }
            if stored == 0 {
                unstored.push((rejected_by, transport_failed));
            }
            continue;
        }
        // どれかのノードから、検証できる本物を 1 つ得る。
        let mut bytes: Option<Vec<u8>> = None;
        let mut source: Option<usize> = None;
        let mut lookup_transport_failed = false;
        for (si, slot) in slots.iter_mut().enumerate() {
            // 接続できなかったノードは飛ばす(通信の失敗としては数えない — 数えると、
            // どこにも無い投稿のたびに失敗になり、延長がいつまでも完了しない)。
            if slot.dead {
                continue;
            }
            let b = match call(state, slot, route, |c| {
                c.get_object(kamelio_net::protocol::objkind::POST, &key)
            }) {
                Ok(Some((_v, b))) => b,
                Ok(None) | Err(kamelio_net::client::NetError::NodeError(_)) => continue,
                Err(_) => {
                    lookup_transport_failed = true;
                    continue;
                }
            };
            let Ok(signed) = SignedObject::<PublicPost>::decode_envelope(&b) else {
                continue;
            };
            let p = &signed.payload;
            let key_ok =
                key_seq == p.device_sequence.saturating_add(1) || key_seq == p.device_sequence;
            if signed.verify(&device_vk).is_ok()
                && p.author_id == account
                && p.device_id == device_id
                && key_ok
            {
                // 削除済みの投稿(連番の表記ずれで pre-check をすり抜けたもの)は
                // 延長せず期限切れに任せる(ノードは dl: に書かれた正確な位置以外に
                // 印を受け付けないので、ここで印を置くことはできない)。
                if deleted_post_ids.contains(&p.post_id) {
                    bytes = None;
                    source = None;
                    // 消すものなので、通信の失敗として数えない。
                    lookup_transport_failed = false;
                    break;
                }
                bytes = Some(b);
                source = Some(si);
                break;
            }
        }
        let Some(bytes) = bytes else {
            // 通信の失敗で確かめられなかった投稿は、未延長として数える(全ノードで
            // 本当に見つからない=既に消えた投稿は、延長しようがないので数えない)。
            if lookup_transport_failed {
                unstored.push((Vec::new(), true));
            }
            continue;
        };
        let mut stored = 0usize;
        let mut rejected_by: Vec<usize> = Vec::new();
        let mut transport_failed = false;
        for (i, slot) in slots.iter_mut().enumerate() {
            if slot.rejects_puts || slot.dead {
                continue;
            }
            if stored == 0 {
                // 検証のための取得でネットワーク待ちをした後なので、最初の投入の
                // 直前にもう一度世代を確かめる。一度投入が成功したらコミット境界を
                // 越えており、残りの複製を中断しても半端な状態が増えるだけである。
                before_commit();
                ensure_generation_current(state, gen)?;
            }
            match call(state, slot, route, |c| {
                c.put_object(
                    kamelio_net::protocol::objkind::POST,
                    &key,
                    1,
                    &bytes,
                    expires,
                )
            }) {
                Ok(()) => stored += 1,
                Err(kamelio_net::client::NetError::NodeError(_)) => {
                    // そのノード自身が返した内容と同じものの再公開を拒否したなら、期限延長
                    // (同一内容の再公開)に対応していない。他ノードの拒否は、そのキーだけの
                    // 事情(第三者による差し替え・容量など)かもしれないので未延長に数える。
                    if source == Some(i) {
                        slot.rejects_puts = true;
                    }
                    rejected_by.push(i);
                }
                Err(_) => transport_failed = true,
            }
        }
        if stored == 0 {
            unstored.push((rejected_by, transport_failed));
        }
    }
    // 置き直せなかった投稿のうち、通信の失敗があったもの、または期限延長に対応して
    // いる(と最後まで判定された)ノードに拒否されたものだけを未延長とする。全ノードが
    // 未対応だった投稿は、再試行しても変わらないので失敗にしない(判定はループの後で
    // 行う — 未対応と分かるまでの最初の数件を失敗に数えないように)。
    let missed = unstored.iter().any(|(rejected_by, transport_failed)| {
        *transport_failed || rejected_by.iter().any(|&i| !slots[i].rejects_puts)
    });
    if missed {
        return Err("post refresh incomplete".into());
    }
    // 続きの位置を保存する(0 は「最上位から」の意味。全件済みなら 0 に戻す)。
    let done = lowest == 0;
    let next_cursor = if done { 0 } else { lowest };
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
            && with_app_data(state, |d| d.post_refresh_cursor = next_cursor).is_ok()
        {
            let _ = crate::persist_vault_locked(state);
        }
    }
    Ok(done)
}

/// アカウント ID からピアを発見し、連絡先に追加する。
/// ルート鍵 → 端末リスト → プロフィールの順に検証しながら取得する(§7.2)。
#[tauri::command(async)]
pub fn add_contact(
    account_hex: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    social::follow_and_notify(&app, &state, &account_hex)
}

/// 連絡先に追加する(フォローを兼ねる)。既に連絡先ならプロフィールと端末を更新する。
pub(crate) fn add_contact_core(state: &AppState, account_hex: &str) -> Result<(), String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    // アカウント ID そのものか、招待リンク(ID + 相手の使うノード)を受け付ける。
    let (account_hex, invite_nodes) = parse_invite(account_hex).ok_or("invalid account id")?;
    let account = hex_to_account(&account_hex).ok_or("invalid account id")?;
    let account_hex = account_hex.as_str();
    let own = own_node_addrs(state);
    if hex_encode(&account) == with_client(state, |c| Ok(hex_encode(&c.account().account_id())))? {
        return Err("自分自身は追加できません".into());
    }
    // 招待リンクのノードは、相手を探す先として「この回だけ」使う。実際にそこで相手を
    // 見つけられたときだけ、発見済みノードの末尾に足す(到達と相手の存在を確かめた
    // ものだけを保存する。知らない人のリンクで自分の接続先・配送先を変えさせない)。
    let (mut nodes, route) = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| (search_nodes(&d, &own), NetRoute::from_data(&d)))?;
    for n in &invite_nodes {
        if !is_own_node(n, &own) && !nodes.contains(n) {
            nodes.push(n.clone());
        }
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    type Found = (String, String, String, Vec<ContactDevice>, u64);
    let mut found: Option<Found> = None;
    let mut found_at: Option<String> = None;
    let mut last_err = String::new();
    for addr in &nodes {
        let r = (|| -> Result<Option<Found>, String> {
            let mut conn = connect_node(state, addr, route)?;
            let Some((list, root_vk)) = fetch_device_list_fresh(state, &mut conn, &account, gen)? else {
                return Ok(None);
            };
            // 期限切れの端末リストは使わない(古いリストの再提示で、削除済みの
            // 端末を連絡先に登録させられるのを防ぐ)。
            if now() >= list.expires_at {
                return Err("peer device list expired".to_string());
            }
            let devices: Vec<ContactDevice> = list
                .devices
                .iter()
                .take(MAX_CONTACT_DEVICES)
                .map(|d| ContactDevice {
                    device_id_hex: hex_encode(&d.device_id),
                    vk_hex: hex_encode(&d.verify_key),
                })
                .collect();
            // 表示名・自己紹介・アバターはプロフィールから(なくても追加はできる)。
            let prof = Client::fetch_profile_full(&mut conn, &account, &root_vk)
                .ok()
                .flatten();
            let name: String = prof
                .as_ref()
                .map(|p| p.display_name.chars().take(MAX_PROFILE_CHARS).collect())
                .unwrap_or_default();
            let bio: String = prof
                .as_ref()
                .map(|p| p.bio.chars().take(MAX_PROFILE_CHARS).collect())
                .unwrap_or_default();
            let profile_version = prof.as_ref().map(|p| p.version).unwrap_or(0);
            let avatar = prof
                .and_then(|p| p.avatar_ref)
                .filter(|r| media::is_image_ref(r))
                .unwrap_or_default();
            Ok(Some((name, bio, avatar, devices, profile_version)))
        })();
        match r {
            Ok(Some(f)) => {
                found = Some(f);
                found_at = Some(addr.clone());
                break;
            }
            Ok(None) => {}
            Err(e) => last_err = e,
        }
    }
    let (name, bio, avatar, devices, profile_version) = found.ok_or(if last_err.is_empty() {
        "アカウントが見つかりません。相手が公開済みか確認してください".to_string()
    } else {
        last_err
    })?;
    if devices.is_empty() {
        return Err("そのアカウントには端末がありません".into());
    }

    // 連絡先になる前に届いていたメッセージは、送信者の端末鍵の短縮で仮に記録されている
    // (poll の「未知の相手」)。端末鍵が一致するものをこの連絡先の会話に移す。
    let unknown_tags: Vec<String> = devices
        .iter()
        .map(|dv| format!("unknown:{}", &dv.vk_hex[..16.min(dv.vk_hex.len())]))
        .collect();
    // 探索中にアカウントが切り替わっていたら、別アカウントに連絡先を足さない。
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err("account switched".into());
    }
    with_app_data(state, |d| {
        // 招待リンクのノードで見つけたときは、探索専用のノードとして覚える(自分の
        // 接続先・配送先にはしない。知らない人のリンクで自分の配送先を変えさせない)。
        if let Some(addr) = found_at.as_ref().filter(|a| invite_nodes.contains(a)) {
            if !d.nodes.contains(addr)
                && !d.discovered_nodes.contains(addr)
                && !d.lookup_nodes.contains(addr)
            {
                d.lookup_nodes.insert(0, addr.clone());
                d.lookup_nodes.truncate(MAX_LOOKUP_NODES);
            }
        }
        let name = if name.is_empty() {
            format!("{}…", &account_hex.trim()[..8])
        } else {
            name
        };
        let full = d.contacts.len() >= MAX_CONTACTS;
        let added = match d
            .contacts
            .iter_mut()
            .find(|c| c.account_hex == account_hex.trim())
        {
            Some(c) => {
                c.devices = devices;
                c.follow = true;
                // 古いノードが返したプロフィールで表示名などを巻き戻さない。
                if profile_version > c.profile_version {
                    c.profile_version = profile_version;
                    c.display_name = name;
                    c.bio = bio;
                    c.avatar = avatar;
                }
                Ok(())
            }
            None if !full => {
                d.contacts.push(Contact {
                    account_hex: account_hex.trim().to_string(),
                    display_name: name,
                    devices,
                    bio,
                    avatar,
                    follow: true,
                    verified_fp: String::new(),
                    profile_version,
                });
                Ok(())
            }
            None => Err("連絡先の上限(200 件)に達しています".to_string()),
        };
        if added.is_ok() {
            let target_hex = account_hex.trim().to_string();
            for m in d
                .messages
                .iter_mut()
                .filter(|m| unknown_tags.contains(&m.peer_hex))
            {
                m.peer_hex = target_hex.clone();
            }
            for tag in &unknown_tags {
                migrate_dm_notif(d, tag, &target_hex);
            }
        }
        added
    })??;
    crate::persist_vault_locked(state)?;
    Ok(())
}

#[derive(Serialize)]
pub struct ContactInfo {
    pub account: String,
    pub name: String,
    pub devices: usize,
    pub avatar: String,
    pub bio: String,
    pub following: bool,
    pub verified: bool,
}

#[tauri::command]
pub fn list_contacts(state: tauri::State<AppState>) -> Vec<ContactInfo> {
    state
        .app_data
        .lock()
        .map(|d| {
            d.contacts
                .iter()
                .filter(|c| !d.blocked.contains(&c.account_hex))
                .map(|c| ContactInfo {
                    account: c.account_hex.clone(),
                    name: c.display_name.clone(),
                    devices: c.devices.len(),
                    avatar: c.avatar.clone(),
                    bio: c.bio.clone(),
                    following: c.follow,
                    verified: social::contact_verified(c),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 相互検証(§14)でコードの一致を確かめた(または取り消した)ことを記録する。
/// 記録するのは今の端末鍵の指紋で、相手の鍵が変わると自動的に未検証に戻る。
#[tauri::command(async)]
pub fn set_contact_verified(
    account_hex: String,
    verified: bool,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let hex = account_hex.trim().to_ascii_lowercase();
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        let c = d
            .contacts
            .iter_mut()
            .find(|c| c.account_hex == hex)
            .ok_or_else(|| "連絡先にありません".to_string())?;
        c.verified_fp = if verified {
            c.devices
                .first()
                .and_then(|dev| vk_fingerprint_hex(&dev.vk_hex))
                .ok_or_else(|| "bad contact key".to_string())?
        } else {
            String::new()
        };
        Ok(((), true))
    })
}

/// DM を送信する。相手の全端末へ個別に暗号化し、相手の公開配送先すべてへ預け入れる。
///
/// 永続化規律: 全暗号文の生成 → Vault 永続化 → 預け入れ。
/// 途中でクラッシュしてもラチェット位置が巻き戻らず、メッセージ鍵は再利用されない。
/// 相手の端末・配送先を発見する。ノードは順に試し、最初に成功した
/// ところで打ち切る。返り値は端末ごとの (PeerDevice, 配送先) の一覧。
/// 発見した相手端末と配送先、端末検証鍵(グループ名簿用)。
#[derive(Clone)]
pub struct PeerJob {
    pub peer: PeerDevice,
    pub dests: Vec<Destination>,
    pub vk_bytes: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn discover_peer_devices(
    state: &AppState,
    nodes: &[String],
    account: &AccountId,
    now: u64,
    route: NetRoute,
) -> Result<Vec<PeerJob>, String> {
    Ok(discover_peer_devices_detailed(state, nodes, account, now, route)?.jobs)
}

fn discover_peer_devices_detailed(
    state: &AppState,
    nodes: &[String],
    account: &AccountId,
    now: u64,
    route: NetRoute,
) -> Result<PeerDiscovery, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    // 相手を探すときは、探索専用のノード(招待リンクで相手を見つけた場所)も当たる。
    let mut nodes = nodes.to_vec();
    if let Ok(d) = state.app_data.lock() {
        for n in &d.lookup_nodes {
            if !nodes.contains(n) {
                nodes.push(n.clone());
            }
        }
    }
    let nodes = &nodes;
    // 一部の端末のバンドルが取れなかった場合も、取れた端末ジョブは返しつつ
    // complete=false で知らせる(グループ配布の完了判定・招待の名簿確定で使う)。
    let mut best: Option<(Vec<PeerJob>, bool)> = None;
    let mut discovery_err = String::new();
    for addr in nodes {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let r = (|| -> Result<(Vec<PeerJob>, bool), String> {
            let mut conn = connect_node(state, addr, route)?;
            let (list, root_vk) = match fetch_device_list_fresh(state, &mut conn, account, gen)
                .map_err(|_| "discovery failed".to_string())?
            {
                Some(pair) => pair,
                None => return Err("peer not found".to_string()),
            };
            // 期限切れの端末リストには送らない(悪意あるノードが古いリストを
            // 再提示して、削除済みの端末宛てに暗号化させるのを防ぐ)。
            if now >= list.expires_at {
                return Err("peer device list expired".to_string());
            }
            let profile = Client::fetch_profile_full(&mut conn, account, &root_vk)
                .map_err(|_| "discovery failed".to_string())?
                .ok_or("peer profile not found")?;
            let mut out: Vec<PeerJob> = Vec::new();
            for entry in &list.devices {
                let vk = HybridVerifyingKey::from_bytes(&entry.verify_key)
                    .map_err(|_| "bad device key".to_string())?;
                let Some((bundle, hash)) =
                    Client::fetch_bundle_raw(&mut conn, account, &entry.device_id, &vk, now)
                        .map_err(|_| "discovery failed".to_string())?
                else {
                    continue;
                };
                // ノードは信用しない。バンドルの版(epoch)を VersionGate に通して
                // 古いバンドルへの巻き戻しを拒否する。1 端末分の拒否で相手の
                // 全端末への発見を打ち切らない(拒否された端末だけ除外して続行)。
                match with_same_client(state, gen, |c| {
                    c.accept_bundle_gated(account, &entry.device_id, &bundle, hash)
                        .map_err(|_| "bundle version rejected".to_string())
                }) {
                    Ok(()) => {}
                    Err(e) if e == social::ACCOUNT_SWITCHED => return Err(e),
                    Err(_) => continue,
                }
                let peer = PeerDevice {
                    account: *account,
                    device_id: entry.device_id,
                    ikx_public: X25519PublicKey::from_bytes(entry.ikx_public),
                    bundle,
                };
                // 相手プロフィールの配送先は未検証の node:port を含むため、自分が
                // 設定・発見済みのノードか公開ルーティング可能な IP リテラルだけを
                // 接続先に使う(任意の内部 IP への接続・スキャンを防ぐ)。
                let dests: Vec<Destination> = profile
                    .destinations
                    .iter()
                    .filter(|d| d.device_id == entry.device_id)
                    .filter(|d| {
                        let Ok(addr) = std::str::from_utf8(&d.node_id) else {
                            return false;
                        };
                        nodes.iter().any(|n| n == addr)
                            || kamelio_delivery::routable_discovered_addr(addr)
                    })
                    .take(MAX_DESTINATIONS)
                    .cloned()
                    .collect();
                out.push(PeerJob {
                    peer,
                    dests,
                    vk_bytes: entry.verify_key.clone(),
                });
            }
            if out.is_empty() {
                // 全端末が除外された(バンドル不在・版ゲート拒否など)場合は成功扱いに
                // せず次のノードを試す。
                return Err("no usable peer devices".to_string());
            }
            let complete = out.len() == list.devices.len();
            Ok((out, complete))
        })();
        match r {
            Ok((jobs, true)) => {
                best = Some((jobs, true));
                break;
            }
            Ok((jobs, false)) => {
                // 欠けた端末が別ノードには届いている可能性があるので、完全な
                // 結果が得られるまで次のノードも試す。
                if best.is_none() {
                    best = Some((jobs, false));
                }
            }
            Err(e) if e == social::ACCOUNT_SWITCHED => return Err(e),
            Err(e) => discovery_err = e,
        }
    }
    match best {
        Some((jobs, complete)) => Ok(PeerDiscovery { jobs, complete }),
        None => Err(if discovery_err.is_empty() {
            "相手を発見できません".into()
        } else {
            discovery_err
        }),
    }
}

struct PeerDiscovery {
    jobs: Vec<PeerJob>,
    complete: bool,
}

fn hex_to_32(hex_str: &str) -> Option<[u8; 32]> {
    let b = hex_decode(hex_str)?;
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Some(out)
}

/// 開始側セッションの相手検証鍵を束縛する(冪等)。
///
/// KIKA の開始側は相手の鍵をトランスクリプトから得られないため、
/// 束縛がないと相手からのグループ制御メッセージ(シード配布)を
/// 処理できない(handle_group_control_for_session が拒否する)。
/// 鍵は端末リスト検証済みのものだけを束縛する(discovery 由来)。
fn bind_job_session_vks(c: &mut Client, jobs: &[PeerJob]) {
    for job in jobs {
        if let Ok(vk) = HybridVerifyingKey::from_bytes(&job.vk_bytes) {
            c.bind_session_peer_vk(&job.peer.ikx_public.to_bytes(), &vk);
        }
    }
}

/// 暗号文の預け入れ(冗長配送)。届いた箇所数を返す。
fn deposit_to_dests(
    state: &AppState,
    dests: &[Destination],
    blob: &[u8],
    expires: u64,
    route: NetRoute,
) -> usize {
    let mut delivered = 0usize;
    for dest in dests {
        let addr = String::from_utf8_lossy(&dest.node_id).to_string();
        if let Ok(mut conn) = connect_node(state, &addr, route) {
            if conn.deposit(&dest.mailbox_id, blob, expires).is_ok() {
                delivered += 1;
            }
        }
    }
    delivered
}

#[tauri::command(async)]
pub fn create_group(state: tauri::State<AppState>) -> Result<String, String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(&state, gen)?;
    let gid = with_same_client(&state, gen, |c| Ok(c.create_group()))?;
    crate::persist_vault_locked(&state)?;
    Ok(hex_encode(&gid))
}

#[derive(Serialize)]
pub struct GroupInfo {
    pub id: String,
    /// メンバーのアカウント数(端末数ではない)。
    pub members: usize,
    pub is_creator: bool,
    /// 自分以外のメンバーの表示名(先頭の数人)。
    pub names: Vec<String>,
    pub last_body: String,
    pub last_at: u64,
    /// 開いていない間に届いた他メンバーの発言がある。
    pub unread: bool,
}

#[tauri::command(async)]
pub fn list_groups(state: tauri::State<AppState>) -> Vec<GroupInfo> {
    let Ok((self_hex, groups)) = with_client(&state, |c| {
        Ok((
            hex_encode(&c.account().account_id()),
            c.group_ids()
                .iter()
                .map(|g| {
                    let mut accts: Vec<String> = c
                        .group_members(g)
                        .iter()
                        .map(|m| hex_encode(&m.account))
                        .collect();
                    accts.sort();
                    accts.dedup();
                    (*g, accts, c.is_group_creator(g))
                })
                .collect::<Vec<_>>(),
        ))
    }) else {
        return Vec::new();
    };
    let Ok(d) = state.app_data.lock() else {
        return Vec::new();
    };
    let mut out: Vec<GroupInfo> = groups
        .into_iter()
        // 承認待ちの招待は一覧に出さない(承認して初めて参加になる)。
        .filter(|(g, _, _)| {
            let id = hex_encode(g);
            !d.pending_group_invites.iter().any(|p| p.group_hex == id)
        })
        .map(|(g, accts, is_creator)| {
            let id = hex_encode(&g);
            let now_ts = now();
            let last = d
                .group_messages
                .iter()
                .filter(|m| {
                    m.group_hex == id
                        && !extras::is_group_msg_expired(&d, &id, m.at, now_ts)
                })
                .max_by_key(|m| m.at);
            GroupInfo {
                members: accts.len(),
                is_creator,
                names: accts
                    .iter()
                    .filter(|a| **a != self_hex)
                    .take(3)
                    .map(|a| social::identity_of(&d, a, &self_hex).0)
                    .collect(),
                last_body: last.map(|m| m.body.clone()).unwrap_or_default(),
                last_at: last.map(|m| m.at).unwrap_or(0),
                unread: group_has_unread(&d, &id, &self_hex),
                id,
            }
        })
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.last_at));
    out
}

/// 連絡先をグループに招待する。相手の全端末を名簿に追加し、各端末に
/// シードつき配布を送る。永続化規律: 名簿変更と配布の組み立て(状態変更)
/// → 永続化 → 配送、の順を守る。
#[tauri::command(async)]
pub fn invite_to_group(
    group_hex: String,
    account_hex: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    invite_to_group_core(&state, group_hex, account_hex)
}

pub(crate) fn invite_to_group_core(
    state: &AppState,
    group_hex: String,
    account_hex: String,
) -> Result<(), String> {
    invite_to_group_core_impl(state, group_hex, account_hex, || {})
}

/// 招待確定後の想定名簿(既存 + 今回の追加ジョブ。重複なし・ソート済み)。
fn expected_invite_roster(
    before: &[(AccountId, [u8; 16])],
    jobs: &[PeerJob],
) -> Vec<(AccountId, [u8; 16])> {
    let mut out = before.to_vec();
    for job in jobs {
        let pair = (job.peer.account, job.peer.device_id);
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out.sort();
    out
}

fn invite_to_group_core_impl(
    state: &AppState,
    group_hex: String,
    account_hex: String,
    before_critical: impl FnOnce(),
) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let own = own_node_addrs(state);
    // 世代・接続先・解除状態・現在の名簿を同じ persist_lock の下で確定する。
    // 名簿変更は発見後の critical section まで行わない。
    let (gen, nodes, existing_accounts, roster_before, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let route = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| NetRoute::from_data(&d))?;
        let (existing, roster) = with_same_client(state, gen, |c| {
            if !c.is_group_creator(&gid) {
                return Err("グループの作成者だけが招待できます".to_string());
            }
            let mine = c.account().account_id();
            let members = c.group_members(&gid);
            let mut existing: Vec<AccountId> = members
                .iter()
                .map(|m| m.account)
                .filter(|a| *a != mine && *a != account)
                .collect();
            existing.sort();
            existing.dedup();
            let mut roster: Vec<(AccountId, [u8; 16])> =
                members.iter().map(|m| (m.account, m.device)).collect();
            roster.sort();
            Ok((existing, roster))
        })?;
        (gen, nodes, existing, roster, route)
    };
    let now = now();

    // 1. 新メンバーと既存メンバーの発見を、名簿変更より先に全部行う。
    //    新メンバーを発見できない招待は何も変えずに失敗する。
    let new_discovery = discover_peer_devices_detailed(state, &nodes, &account, now, route)?;
    if !new_discovery.complete {
        // 新メンバーの全端末を名簿に載せられないまま招待を確定しない
        // (一部端末だけ名簿に入る部分状態を作らない)。
        return Err("相手の端末情報を取得できません。時間をおいて再試行してください".into());
    }
    let jobs = new_discovery.jobs;
    let mut existing_jobs: Vec<PeerJob> = Vec::new();
    let mut missing_discovery = false;
    for acc in &existing_accounts {
        match discover_peer_devices_detailed(state, &nodes, acc, now, route) {
            Ok(found) => {
                if !found.complete {
                    missing_discovery = true;
                }
                existing_jobs.extend(found.jobs);
            }
            Err(_) => missing_discovery = true,
        }
    }

    // 2. 世代確認・名簿変更・配布の暗号化・pending 記録・Vault 永続化を
    //    1 つの critical section で完了する。発見に失敗した既存メンバーがいても、
    //    ここで pending を残す限り名簿変更と配布生成の間に部分状態は挟まらない。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let mut wrap_failed = 0usize;
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        send_gate_locked(state, &own)?;
        before_critical();
        with_same_client(state, gen, |c| {
            if !c.is_group_creator(&gid) {
                return Err("グループの作成者だけが招待できます".to_string());
            }
            // 発見の間に別の名簿操作が挟まっていたら、今回の発見結果では
            // 全員へ配りきれないので中断する(利用者の再試行で最新名簿に合わせる)。
            let mut current: Vec<(AccountId, [u8; 16])> = c
                .group_members(&gid)
                .iter()
                .map(|m| (m.account, m.device))
                .collect();
            current.sort();
            if current != roster_before {
                return Err("グループの名簿が変更されました。もう一度試してください".to_string());
            }
            // 追加予定の新規端末を先に確定し、容量を状態変更の前に検査する。
            // 途中まで追加してエポックと作成者チェーンだけが進む部分状態は作らない。
            let current_members = c.group_members(&gid);
            let mut additions: Vec<kamelio_client::MemberEntry> = Vec::new();
            for job in &jobs {
                let known = current_members
                    .iter()
                    .chain(additions.iter())
                    .any(|m| m.account == job.peer.account && m.device == job.peer.device_id);
                if !known {
                    additions.push(kamelio_client::MemberEntry {
                        account: job.peer.account,
                        device: job.peer.device_id,
                        device_vk: job.vk_bytes.clone(),
                    });
                }
            }
            if current_members.len() + additions.len() > kamelio_client::MAX_GROUP_MEMBERS {
                return Err(format!(
                    "グループの人数上限({})を超えるため招待できません",
                    kamelio_client::MAX_GROUP_MEMBERS
                ));
            }
            // バッチ自体も原子で、検証失敗時は 1 件も名簿を変えない。
            c.group_add_members(&gid, &additions)
                .map_err(|_| "add member failed".to_string())?;
            bind_job_session_vks(c, &jobs);
            bind_job_session_vks(c, &existing_jobs);
            // 新メンバーにはシードつき配布、既存メンバーにも新しい名簿と
            // 作成者の新しいシードを送る(名簿だけでは作成者の以後の発言を復号できない)。
            for job in jobs.iter().chain(existing_jobs.iter()) {
                match c.send_group_distribution(&job.peer, &gid, false, now) {
                    Ok(blob) => prepared.push((job.dests.clone(), blob)),
                    Err(_) => wrap_failed += 1,
                }
            }
            Ok(())
        })?;
        // 配布の成否に関わらず悲観的に保留を立てて永続化する。永続化と配送の間で
        // 世代が切り替わる・クラッシュする・配送に失敗する場合でも、招待と名簿変更は
        // 既に確定しているので、再配布が旧アカウントの Vault から引き継がれる。
        // 全員へ届いたときだけ下で外す。
        let ghex = hex_encode(&gid);
        with_app_data(state, |d| groups::mark_seed_pending(d, &ghex, now))?;
        crate::persist_vault_locked(state)?;
    }

    // 3. 永続化に成功したので配送する。全対象へ届いたときだけ保留を外す。
    ensure_generation_current(state, gen)?;
    let expires = now + 30 * 86400;
    let mut delivered_jobs = 0usize;
    let mut delivery_incomplete = false;
    for (dests, blob) in &prepared {
        if deposit_to_dests(state, dests, blob, expires, route) > 0 {
            delivered_jobs += 1;
        } else {
            delivery_incomplete = true;
        }
    }
    if !missing_discovery && wrap_failed == 0 && !delivery_incomplete {
        let ghex = hex_encode(&gid);
        if let Ok(_persist) = state.persist_lock.lock() {
            if ensure_generation_locked(state, gen).is_ok() {
                // 配送中に別の名簿変更(別の招待・除去)が挟まっていた場合、その新しい
                // 名簿の pending まで消さないよう、現在の名簿が今回の配布後のものと
                // 一致するときだけ外す。
                let roster_now: Option<Vec<(AccountId, [u8; 16])>> =
                    with_same_client(state, gen, |c| {
                        let mut v: Vec<(AccountId, [u8; 16])> = c
                            .group_members(&gid)
                            .iter()
                            .map(|m| (m.account, m.device))
                            .collect();
                        v.sort();
                        Ok(v)
                    })
                    .ok();
                let expected = expected_invite_roster(&roster_before, &jobs);
                if roster_now.as_ref() == Some(&expected) {
                    let _ = with_app_data(state, |d| {
                        d.pending_seed_groups.retain(|p| p.group_hex != ghex);
                    })
                    .and_then(|_| crate::persist_vault_locked(state));
                }
            }
        }
    }
    if delivered_jobs == 0 {
        return Err("招待は保存しましたが、どの配送先にも届けられませんでした".into());
    }
    Ok(())
}

/// 招待されたグループに自分のシードを配布する(保留分の処理)。
/// メンバー各自がシードを配布しないと、他メンバーはその送信者を検証できない。
/// ポーリングで Invited を受けたときフラグが立ち、ここで処理する。
fn process_pending_seed_distributions(state: &AppState) {
    process_pending_seed_distributions_impl(state, || {})
}

fn process_pending_seed_distributions_impl(state: &AppState, mut before_critical: impl FnMut()) {
    let own = own_node_addrs(state);
    // 保留の読み出し・世代・接続先・解除状態を同じ persist_lock の下で確定する。
    let read = (|| -> Result<(u64, Vec<String>, Vec<PendingSeedDist>, NetRoute), String> {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let (pending, route) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| (d.pending_seed_groups.clone(), NetRoute::from_data(&d)))?;
        Ok((gen, nodes, pending, route))
    })();
    let Ok((gen, nodes, pending, route)) = read else {
        return;
    };
    if pending.is_empty() {
        return;
    }
    let now = now();
    for snapshot in &pending {
        let group_hex = &snapshot.group_hex;
        let Some(gid) = hex_to_32(group_hex) else {
            continue;
        };
        // 各グループの処理前に世代を確かめ、切り替え後は旧アカウントの保留を
        // 新しいアカウントで送り続けない。
        if ensure_generation_current(state, gen).is_err() {
            return;
        }
        // 打ち切り: 長期間オンラインに戻らないメンバーがいる場合。
        if snapshot.started != 0 && now.saturating_sub(snapshot.started) > SEED_DIST_GIVEUP_SECS {
            if let Ok(_persist) = state.persist_lock.lock() {
                if ensure_generation_locked(state, gen).is_ok() {
                    let changed = with_app_data(state, |d| {
                        d.pending_seed_groups.retain(|p| p.group_hex != *group_hex);
                    });
                    if changed.is_ok() {
                        let _ = crate::persist_vault_locked(state);
                    }
                }
            }
            continue;
        }
        let interval = if snapshot.rounds == 0 {
            SEED_DIST_FIRST_RETRY_SECS
        } else {
            SEED_DIST_RETRY_SECS
        };
        if snapshot.last_attempt != 0 && now.saturating_sub(snapshot.last_attempt) < interval {
            continue;
        }
        // 現在の名簿を世代つきで読む。発見はロックの外で行う。
        // 端末単位の名簿も記録し、発見中の名簿変更を暗号化前に検出する。
        let read_members = (|| -> Result<GroupRosterSnapshot, String> {
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            ensure_generation_locked(state, gen)?;
            send_gate_locked(state, &own)?;
            with_same_client(state, gen, |c| {
                let mine = c.account().account_id();
                let members = c.group_members(&gid);
                let mut accounts: Vec<AccountId> = members
                    .iter()
                    .filter(|m| m.account != mine)
                    .map(|m| m.account)
                    .collect();
                accounts.sort();
                accounts.dedup();
                let mut roster: Vec<(AccountId, [u8; 16])> = members
                    .iter()
                    .map(|m| (m.account, m.device))
                    .collect();
                roster.sort();
                Ok((accounts, roster))
            })
        })();
        let Ok((accounts, roster_before)) = read_members else {
            return;
        };
        let mut jobs: Vec<PeerJob> = Vec::new();
        let mut all_found = true;
        for acc in &accounts {
            match discover_peer_devices_detailed(state, &nodes, acc, now, route) {
                Ok(found) => {
                    if !found.complete {
                        all_found = false;
                    }
                    jobs.extend(found.jobs);
                }
                Err(_) => all_found = false,
            }
        }
        if jobs.is_empty() {
            // 届くメンバーがいない。試行時刻だけ、世代を確かめて記録し、
            // 再起動後も再試行間隔が保たれるよう永続化する。
            if let Ok(_persist) = state.persist_lock.lock() {
                if ensure_generation_locked(state, gen).is_ok() {
                    let updated = with_app_data(state, |d| {
                        if let Some(p) = d
                            .pending_seed_groups
                            .iter_mut()
                            .find(|p| p.group_hex == *group_hex)
                        {
                            p.last_attempt = now;
                        }
                    });
                    if updated.is_ok() {
                        let _ = crate::persist_vault_locked(state);
                    }
                }
            }
            continue;
        }

        // 暗号化・試行簿記・永続化を 1 つの critical section で行う。
        // 世代が違えば暗号化せず、pending は旧アカウントに残す。
        let mut prepared: Vec<(AccountId, Vec<Destination>, Vec<u8>)> = Vec::new();
        let mut wrap_failed = 0usize;
        let encrypted = (|| -> Result<bool, String> {
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            send_gate_locked(state, &own)?;
            before_critical();
            let roster_matches = with_same_client(state, gen, |c| {
                let mut current: Vec<(AccountId, [u8; 16])> = c
                    .group_members(&gid)
                    .iter()
                    .map(|m| (m.account, m.device))
                    .collect();
                current.sort();
                if current != roster_before {
                    // 発見中に名簿が変わった。新メンバーを外した配布で rounds を
                    // 進めないよう、暗号化も試行簿記もせず次回の発見からやり直す。
                    return Ok(false);
                }
                bind_job_session_vks(c, &jobs);
                for job in &jobs {
                    match c.send_group_distribution(&job.peer, &gid, false, now) {
                        Ok(blob) => prepared.push((job.peer.account, job.dests.clone(), blob)),
                        Err(_) => wrap_failed += 1,
                    }
                }
                Ok(true)
            })?;
            if !roster_matches {
                return Ok(false);
            }
            with_app_data(state, |d| {
                if let Some(p) = d
                    .pending_seed_groups
                    .iter_mut()
                    .find(|p| p.group_hex == *group_hex)
                {
                    p.last_attempt = now;
                }
            })?;
            crate::persist_vault_locked(state)?;
            Ok(true)
        })();
        match encrypted {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => {
                if ensure_generation_current(state, gen).is_err() {
                    return;
                }
                continue;
            }
        }
        if ensure_generation_current(state, gen).is_err() {
            return;
        }

        let expires = now + 30 * 86400;
        // ジョブごとに届いたかを調べる。重複配布は受信側で no-op
        // (チェーンを巻き戻さない)なので、再送しても安全。
        let mut all_delivered = true;
        let mut covered_accounts: std::collections::HashSet<AccountId> = std::collections::HashSet::new();
        for (account, dests, blob) in &prepared {
            if deposit_to_dests(state, dests, blob, expires, route) == 0 {
                all_delivered = false;
            } else {
                covered_accounts.insert(*account);
            }
        }
        // rounds は「発見時と変わっていない現在名簿の全アカウントへ、少なくとも
        // 1 端末ずつ届いた」回数だけ進める。発見自体に失敗したアカウントは
        // covered_accounts に入らないため、all_found と合わせて二重に確認する。
        let covered_all = accounts.iter().all(|a| covered_accounts.contains(a));
        let succeeded = all_delivered && all_found && wrap_failed == 0 && covered_all;
        // 成功ラウンドと完了の簿記は世代を再確認してから書く。
        if let Ok(_persist) = state.persist_lock.lock() {
            if ensure_generation_locked(state, gen).is_err() {
                return;
            }
            let updated = with_app_data(state, |d| {
                if let Some(p) = d
                    .pending_seed_groups
                    .iter_mut()
                    .find(|p| p.group_hex == *group_hex)
                {
                    if succeeded {
                        p.rounds = p.rounds.saturating_add(1);
                    }
                }
                if succeeded
                    && d.pending_seed_groups
                        .iter()
                        .any(|p| p.group_hex == *group_hex && p.rounds >= SEED_DIST_ROUNDS)
                {
                    d.pending_seed_groups.retain(|p| p.group_hex != *group_hex);
                }
            });
            if updated.is_ok() {
                let _ = crate::persist_vault_locked(state);
            }
        } else {
            return;
        }
    }
}

/// グループにメッセージを送る。Sender Keys で 1 回だけ暗号化し、
/// メンバーごとの 1対1 チャネルに包んで配送する。
#[tauri::command(async)]
pub fn send_group_message(
    group_hex: String,
    body: String,
    reply_to: Option<String>,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    match reply_to.as_deref() {
        Some(mid) => send_group_message_reply_core(&state, group_hex, body, Some(mid)),
        None => send_group_message_core(&state, group_hex, body),
    }
}

pub(crate) fn send_group_message_core(
    state: &AppState,
    group_hex: String,
    body: String,
) -> Result<(), String> {
    send_group_message_reply_core(state, group_hex, body, None)
}

/// 返信つき送信の本体。返信先が履歴に無ければエラーにせず参照なしで送る。
/// `reply_message_id` は手元の履歴の ID(mid ではない)。mid は送信者ごとにしか
/// 一意でなく、悪意あるメンバーが同じ mid を送れるため、送信側の解決を mid だけで行わない。
pub(crate) fn send_group_message_reply_core(
    state: &AppState,
    group_hex: String,
    body: String,
    reply_message_id: Option<&str>,
) -> Result<(), String> {
    let body = body.trim().to_string();
    if body.is_empty() {
        return Err("empty message".into());
    }
    validate_message_body(&body)?;
    let ghex_norm = hex_to_32(group_hex.trim()).map(|g| hex_encode(&g));
    let reply = reply_message_id.and_then(|local_id| {
        let local_id = local_id.trim().to_ascii_lowercase();
        if !valid_mid(&local_id) {
            return None;
        }
        let d = state.app_data.lock().ok()?;
        let target = d
            .group_messages
            .iter()
            .rev()
            .find(|m| Some(m.group_hex.as_str()) == ghex_norm.as_deref() && m.id == local_id)?;
        let mid = target.mid.clone()?;
        Some(GroupReplyRef {
            sender: target.sender_hex.clone(),
            mid,
            excerpt: target
                .body
                .chars()
                .take(GROUP_REPLY_EXCERPT_CHARS)
                .collect(),
            at: target.at,
        })
    });
    let mid = random_mid();
    let env = GroupEnvelope::Message {
        mid: mid.clone(),
        body: body.clone(),
        reply: reply.clone(),
    };
    send_group_envelope_core(state, group_hex, &env, Some((mid, body, reply)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendPolicy {
    Normal,
    ReadReceipt,
}

pub(crate) const READ_RECEIPTS_DISABLED: &str = "read receipts disabled";

/// 既読水位だけを載せた制御メッセージを送る(履歴には記録しない)。
/// `gen` は水位を確定した操作の世代(切り替え後のアカウントから送らない)。
fn send_group_read_core(
    state: &AppState,
    gen: u64,
    group_hex: String,
    wm: u64,
) -> Result<(), String> {
    send_group_envelope_with_gen(
        state,
        group_hex,
        &GroupEnvelope::Read { wm },
        None,
        Some(gen),
        SendPolicy::ReadReceipt,
    )
}

/// グループ平文(エンベロープ)の暗号化・永続化・配送の共通部。
/// `record` があるときだけ自分の履歴に記録する。
fn send_group_envelope_core(
    state: &AppState,
    group_hex: String,
    envelope: &GroupEnvelope,
    record: Option<(String, String, Option<GroupReplyRef>)>,
) -> Result<(), String> {
    send_group_envelope_with_gen(state, group_hex, envelope, record, None, SendPolicy::Normal)
}

fn send_group_envelope_with_gen(
    state: &AppState,
    group_hex: String,
    envelope: &GroupEnvelope,
    record: Option<(String, String, Option<GroupReplyRef>)>,
    expect_gen: Option<u64>,
    policy: SendPolicy,
) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let own = own_node_addrs(state);
    // 世代・接続先・名簿の最初の読み取りは、アカウント差し替えと同じ persist_lock の下で行う。
    let (gen, nodes, members, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        if expect_gen.is_some_and(|g| g != gen) {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        if policy == SendPolicy::ReadReceipt && !read_receipts_enabled_locked(state)? {
            return Err(READ_RECEIPTS_DISABLED.into());
        }
        let nodes = send_gate_locked(state, &own)?;
        let route = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| NetRoute::from_data(&d))?;
        let members = with_same_client(state, gen, |c| {
            let mine = c.account().account_id();
            Ok(c.group_members(&gid)
                .into_iter()
                .filter(|m| m.account != mine)
                .collect::<Vec<_>>())
        })?;
        (gen, nodes, members, route)
    };
    let now = now();

    // 1. 自分以外のメンバーをアカウントごとに発見する(端末・配送先)。
    let mut accounts: Vec<AccountId> = members.iter().map(|m| m.account).collect();
    accounts.sort();
    accounts.dedup();
    let mut jobs: Vec<PeerJob> = Vec::new();
    let mut discovery_failed = 0usize;
    for acc in &accounts {
        match discover_peer_devices_detailed(state, &nodes, acc, now, route) {
            Ok(found) => {
                if !found.complete {
                    discovery_failed += 1;
                }
                jobs.extend(found.jobs);
            }
            Err(_) => discovery_failed += 1,
        }
    }

    // 2. Sender Keys と 1対1セッションを進める暗号化・履歴記録・永続化を、
    //    アカウント切り替えと同じ persist_lock の下で世代を照合しながら完了する。
    //    世代が違えば何も送らず中断する。
    let plaintext = encode_group_envelope(envelope);
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let mut wrap_failed = 0usize;
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if policy == SendPolicy::ReadReceipt && !read_receipts_enabled_locked(state)? {
            return Err(READ_RECEIPTS_DISABLED.into());
        }
        // 発見の間に端末が解除されていたら、暗号化には進まない。
        send_gate_locked(state, &own)?;
        let self_hex = with_same_client(state, gen, |c| {
            bind_job_session_vks(c, &jobs);
            let payload = c
                .group_encrypt(&gid, &plaintext)
                .map_err(|_| "encrypt failed".to_string())?;
            for job in &jobs {
                match c.send_group_payload(&job.peer, payload.clone(), now) {
                    Ok(blob) => prepared.push((job.dests.clone(), blob)),
                    Err(_) => wrap_failed += 1,
                }
            }
            Ok(hex_encode(&c.account().account_id()))
        })?;
        // 制御メッセージ(既読水位)は履歴に残さない。
        if let Some((mid, body, reply)) = record {
            let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
            let ghex = hex_encode(&gid);
            with_app_data(state, |d| {
                d.group_messages.push(StoredGroupMessage {
                    id: hex_encode(&rb),
                    group_hex: ghex,
                    sender_hex: self_hex,
                    body,
                    at: now,
                    mid: Some(mid),
                    reply,
                });
                if d.group_messages.len() > MAX_MESSAGES {
                    let drop = d.group_messages.len() - MAX_MESSAGES;
                    d.group_messages.drain(..drop);
                }
            })?;
        }
        // 一部の端末への梱包に失敗しても、進んだセッション・Sender Keys は必ず永続化する。
        // ここで return せず、組み立てできた分は配送してから失敗件数を正確に返す。
        crate::persist_vault_locked(state)?;
    }

    // 3. 永続化に成功したので配送する。最初の network commit 直前に世代を照合し、
    //    切り替え後の流れから旧アカウントの送信が出ることはない。宛先ノードは冗長なので、
    //    端末ごとに 1 箇所へ届けばその端末への配送は成功と数える。
    ensure_generation_current(state, gen)?;
    let expires = now + 30 * 86400;
    let mut delivered_jobs = 0usize;
    let mut delivery_failed = 0usize;
    for (dests, blob) in &prepared {
        if deposit_to_dests(state, dests, blob, expires, route) > 0 {
            delivered_jobs += 1;
        } else {
            delivery_failed += 1;
        }
    }
    if members.is_empty() {
        return Ok(());
    }
    if jobs.is_empty() {
        return Err("メッセージは保存しましたが、メンバーの端末が見つかりませんでした".into());
    }
    if wrap_failed == 0 && delivery_failed == 0 && discovery_failed == 0 {
        return Ok(());
    }
    let detail = format!(
        "未発見 {discovery_failed} 件・暗号化失敗 {wrap_failed} 件・配送失敗 {delivery_failed} 件・送信済み {delivered_jobs} 件"
    );
    if delivered_jobs == 0 {
        return Err(format!(
            "メッセージは保存しましたが、どの端末にも届けられませんでした({detail})"
        ));
    }
    Err(format!(
        "メッセージは保存し、{delivered_jobs} 件の端末には送りましたが、一部の端末には届けられませんでした({detail})"
    ))
}

#[derive(Clone, serde::Serialize)]
pub struct GroupReplyInfo {
    pub sender: String,
    pub mid: String,
    pub excerpt: String,
    pub at: u64,
}

#[derive(Clone, serde::Serialize)]
pub struct GroupMessageInfo {
    pub id: String,
    pub sender: String,
    pub body: String,
    pub at: u64,
    pub mid: Option<String>,
    pub reply: Option<GroupReplyInfo>,
    pub read_count: usize,
}

fn group_reply_info(d: &AppData, m: &StoredGroupMessage) -> Option<GroupReplyInfo> {
    let snap = m.reply.as_ref()?;
    // ローカル解決は sender+mid の組に束縛する。mid だけだと、悪意あるメンバーが
    // 被害者と同じ mid を送ったときに攻撃者の本文へ誤解決される。重複がある
    // ときは一意と言えないのでローカル解決を使わない。
    let mut matches = d.group_messages.iter().filter(|x| {
        x.group_hex == m.group_hex
            && x.sender_hex == snap.sender
            && x.mid.as_deref() == Some(snap.mid.as_str())
    });
    let local = matches.next().filter(|_| matches.next().is_none());
    Some(match local {
        Some(t) => GroupReplyInfo {
            sender: t.sender_hex.clone(),
            mid: snap.mid.clone(),
            excerpt: t.body.chars().take(GROUP_REPLY_EXCERPT_CHARS).collect(),
            at: t.at,
        },
        None => GroupReplyInfo {
            sender: snap.sender.clone(),
            mid: snap.mid.clone(),
            excerpt: snap.excerpt.clone(),
            at: snap.at,
        },
    })
}

/// 自分の発言を読んだ現在の他メンバーの人数(水位 ≥ 発言 at)。
pub(crate) fn group_read_count(watermarks: &[(String, u64)], members: &[String], at: u64) -> usize {
    members
        .iter()
        .filter(|member| {
            watermarks
                .iter()
                .any(|(who, wm)| who == *member && *wm >= at)
        })
        .count()
}

#[tauri::command]
pub fn get_group_messages(
    group_hex: String,
    state: tauri::State<AppState>,
) -> Vec<GroupMessageInfo> {
    let Some(gid) = hex_to_32(group_hex.trim()) else {
        return Vec::new();
    };
    let ghex = hex_encode(&gid);
    let Ok((self_hex, members)) = with_client(&state, |c| {
        let mine = c.account().account_id();
        let mine_hex = hex_encode(&mine);
        let mut accounts: Vec<String> = c
            .group_members(&gid)
            .into_iter()
            .map(|m| hex_encode(&m.account))
            .filter(|a| *a != mine_hex)
            .collect();
        accounts.sort();
        accounts.dedup();
        Ok((mine_hex, accounts))
    }) else {
        return Vec::new();
    };
    let now_ts = now();
    state
        .app_data
        .lock()
        .map(|d| {
            let watermarks = d
                .group_read
                .iter()
                .find(|(g, _)| *g == ghex)
                .map(|(_, ms)| ms.clone())
                .unwrap_or_default();
            d.group_messages
                .iter()
                .filter(|m| m.group_hex == ghex && !extras::is_group_msg_expired(&d, &m.group_hex, m.at, now_ts))
                .map(|m| GroupMessageInfo {
                    id: m.id.clone(),
                    sender: m.sender_hex.clone(),
                    body: m.body.clone(),
                    at: m.at,
                    mid: m.mid.clone(),
                    reply: group_reply_info(&d, m),
                    read_count: if m.sender_hex == self_hex {
                        group_read_count(&watermarks, &members, m.at)
                    } else {
                        0
                    },
                })
                .collect()
        })
        .unwrap_or_default()
}

// --- OS 通知の受け渡し ---

/// 通知クリック時の遷移先パスを決める(危険な文字を含む値は使わない)。
fn notification_path(n: &Notif) -> String {
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let safe_key = |s: &str| {
        !s.is_empty()
            && s.len() <= 200
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    };
    match n.kind.as_str() {
        "like" | "reply" | "repost" | "quote" | "mention" if safe_key(&n.post_key) => {
            format!("/post/{}", n.post_key)
        }
        "follow" if hex64(&n.actor_hex) => format!("/u/{}", n.actor_hex),
        "dm" | "dm_disappear" if hex64(&n.actor_hex) => format!("/messages/{}", n.actor_hex),
        "dm" | "dm_disappear" => "/messages".to_string(),
        "group_message" | "group_invite" | "group_removed" => "/groups".to_string(),
        "device_linked" | "device_revoked" => "/settings?tab=security".to_string(),
        _ => "/notifications".to_string(),
    }
}

/// アプリ内通知を OS 通知の表示用に組み立てる。本文を出すか・ミュートかは
/// 通知を作った時点ではなく、実際に取り出す時点の設定で判断する。
fn render_os_notification(d: &AppData, n: &Notif, self_hex: &str) -> OsNotification {
    let is_message = n.kind == "dm" || n.kind == "group_message";
    let (title, body) = if is_message {
        if d.notify_body {
            let name = if n.actor_hex.is_empty() {
                "新しいメッセージ".to_string()
            } else {
                social::identity_of(d, &n.actor_hex, self_hex).0
            };
            let fallback = if n.kind == "dm" {
                name.clone()
            } else {
                format!("{name}(グループ)")
            };
            (fallback, n.text.clone())
        } else {
            ("kamelio".to_string(), "新しいメッセージ".to_string())
        }
    } else {
        let title = match n.kind.as_str() {
            "follow" => "新しいフォロワー",
            "group_invite" => "グループの招待",
            "group_removed" => "グループから外されました",
            "device_linked" => "端末がリンクされました",
            "device_revoked" => "端末が解除されました",
            "like" => "いいね",
            "reply" => "返信",
            "repost" => "リポスト",
            "quote" => "引用",
            "mention" => "メンション",
            "dm_disappear" => "消えるメッセージのタイマー",
            _ => "kamelio",
        };
        // dm_disappear の text は秒数の生値なので、意味のある文にする。
        // 相手の名前は出さない(通知設定に関わらず会話相手のメタデータを漏らさない)。
        let body = if n.kind == "dm_disappear" {
            match n.text.as_str() {
                "0" => "オフになりました".to_string(),
                "86400" => "24時間で消去になりました".to_string(),
                "604800" => "7日で消去になりました".to_string(),
                "2592000" => "30日で消去になりました".to_string(),
                _ => "変更されました".to_string(),
            }
        } else if d.notify_body && !n.text.is_empty() {
            n.text.clone()
        } else {
            "新しい通知".to_string()
        };
        (title.to_string(), body)
    };
    OsNotification {
        id: n.id.clone(),
        kind: n.kind.clone(),
        title,
        body,
        at: n.at,
        path: notification_path(n),
    }
}

/// OS 通知待ち行列のエントリを、収集したときのセッション(世代・アカウント)に
/// 結び付けるためのタグ。待ち行列本体は AppState 側の型を変えず、ここで
/// (AppState ごと × 通知キー) に持つ。古い poll の終了が新しいセッションの通知を
/// 捨てないようにするため、stale 側の破棄はこのタグで自分の分だけを選ぶ。
type OsNotifKey = (String, u64, String);
type OsNotifTags = std::collections::HashMap<OsNotifKey, (u64, String)>;

fn os_notif_key(n: &Notif) -> OsNotifKey {
    (n.id.clone(), n.at, n.text.clone())
}

fn os_notif_tags_registry(
) -> &'static std::sync::Mutex<std::collections::HashMap<usize, OsNotifTags>> {
    static TAGS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<usize, OsNotifTags>>,
    > = std::sync::OnceLock::new();
    TAGS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn os_notif_state_key(state: &AppState) -> usize {
    state as *const AppState as usize
}

/// 待ち行列から消えたエントリのタグを掃除する(外部からの queue.clear() にも追従)。
fn os_notif_sync_tags(queue: &[Notif], tags: &mut OsNotifTags) {
    tags.retain(|k, _| {
        queue
            .iter()
            .any(|n| n.id == k.0 && n.at == k.1 && n.text == k.2)
    });
}

/// 永続化に成功した範囲で新しくできたアプリ内通知を OS 通知の待ち行列に移す。
/// push_notif を経由するすべての種類が対象。ここではまだ表示文を作らず、
/// 取り出す時点の設定(本文を出すか・ミュートか)で評価する。
pub(crate) fn collect_os_notifications(state: &AppState, since: u64) {
    // 収集時点のセッションを覚える(通常は persist_lock 保持中なので切り替わらない)。
    let session_gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let session_account = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))
        .unwrap_or_default();
    let Ok(d) = state.app_data.lock() else {
        return;
    };
    let mut fresh: Vec<Notif> = Vec::new();
    {
        let Ok(mut seen) = state.os_notif_seen.lock() else {
            return;
        };
        for n in d
            .notifications
            .iter()
            // タイマー変更の通知はアプリ内だけにする — 反復の変更で OS 通知を
            // 連打される嫌がらせの経路になる上、緊急性のある出来事ではない。
            .filter(|n| n.at >= since && n.kind != "dm_disappear")
        {
            let key = (n.id.clone(), n.at, n.text.clone());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            fresh.push(n.clone());
        }
        if seen.len() > 512 {
            let drop = seen.len() - 512;
            seen.drain(..drop);
        }
    }
    if fresh.is_empty() {
        return;
    }
    let fresh_keys: Vec<OsNotifKey> = fresh.iter().map(os_notif_key).collect();
    if let Ok(mut q) = state.os_notifs.lock() {
        q.extend(fresh);
        if q.len() > 100 {
            let drop = q.len() - 100;
            q.drain(..drop);
        }
        // 待ち行列ロック → タグのロックの順を保つ(drain/discard と同じ)。
        if let Ok(mut registry) = os_notif_tags_registry().lock() {
            let tags = registry.entry(os_notif_state_key(state)).or_default();
            os_notif_sync_tags(&q, tags);
            for key in fresh_keys {
                tags.insert(key, (session_gen, session_account.clone()));
            }
            os_notif_sync_tags(&q, tags);
        }
    }
}

/// OS 通知に出す出来事の鮮度の上限(event_at が分かるもの)。初回同期・復元・
/// 長期オフラインからの追いつきで過去の反応がまとめて届いても、古いものは
/// アプリ内の通知一覧にだけ残し、OS 通知は出さない(一覧は未読水位で追える)。
pub(crate) const OS_NOTIF_MAX_EVENT_AGE_SECS: u64 = 24 * 3600;

/// この件数以上まとまって届いたら、個別ではなく集約の 1 件にする。
/// 追いつき同期やバーストで OS の通知が連発するのを防ぐ。
pub(crate) const OS_NOTIF_DIGEST_THRESHOLD: usize = 4;

/// Vault アンロック直後の追いつき同期中は OS 通知を出さない猶予時間(秒)。
/// 起動直後はアプリが目の前で開いており、過去の未読・反応が複数回のポーリングに分かれて
/// 滝のように OS 通知へ流れ出るのを防ぐ(アプリ内の通知一覧・未読バッジには通常どおり入る)。
pub(crate) const OS_NOTIF_STARTUP_QUIET_SECS: u64 = 45;

/// まとめて届いた通知を種類ごとの件数で 1 件に集約する。
fn digest_os_notification(d: &AppData, items: &[Notif]) -> OsNotification {
    let label = |kind: &str| match kind {
        "like" => "いいね",
        "reply" => "返信",
        "repost" => "リポスト",
        "quote" => "引用",
        "mention" => "メンション",
        "follow" => "フォロー",
        "dm" | "group_message" => "メッセージ",
        "group_invite" => "グループの招待",
        "group_removed" => "グループ除名",
        "device_linked" => "端末のリンク",
        "device_revoked" => "端末の解除",
        _ => "その他",
    };
    // 種類ごとに数える(dm/group_message はまとめる)。表示は件数の多い順。
    let mut order: Vec<&str> = Vec::new();
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for n in items {
        let k = label(&n.kind);
        if !counts.contains_key(k) {
            order.push(k);
        }
        *counts.entry(k).or_insert(0) += 1;
    }
    order.sort_by_key(|k| std::cmp::Reverse(counts[k]));
    let body = if d.notify_body {
        let mut parts: Vec<String> = order
            .iter()
            .take(3)
            .map(|k| format!("{k} {} 件", counts[k]))
            .collect();
        let rest: usize = order.iter().skip(3).map(|k| counts[k]).sum();
        if rest > 0 {
            parts.push(format!("他 {rest} 件"));
        }
        parts.join("・")
    } else {
        "新しい通知".to_string()
    };
    OsNotification {
        // 同じ id にしておくと、ブラウザ版では tag により前の集約が新しいものに
        // 置き換わり、追いつき中に集約自体が積み上がらない。
        id: "digest".to_string(),
        kind: "digest".to_string(),
        title: "新しい通知".to_string(),
        body,
        at: now(),
        path: "/notifications".to_string(),
    }
}

/// 待っている OS 通知を取り出す(取り出したものは再送しない)。
/// 本文の露出・ミュート・通知の可否はこの時点の設定で評価する。
pub(crate) fn drain_os_notifications(state: &AppState) -> Vec<OsNotification> {
    let queued: Vec<Notif> = {
        let Ok(mut q) = state.os_notifs.lock() else {
            return Vec::new();
        };
        let queued = std::mem::take(&mut *q);
        // 待ち行列をすべて取り出したので対応するタグも捨てる。
        if let Ok(mut registry) = os_notif_tags_registry().lock() {
            registry.remove(&os_notif_state_key(state));
        }
        queued
    };
    if queued.is_empty() {
        return Vec::new();
    }
    // app_data のロックを持ったまま client のロックは取らない
    // (client→app_data の順で待つ経路と deadlock しないよう、先に自分を得る)。
    let self_hex =
        with_client(state, |c| Ok(hex_encode(&c.account().account_id()))).unwrap_or_default();
    let Ok(d) = state.app_data.lock() else {
        return Vec::new();
    };
    let Ok(foreign) = state.foreign_posts.lock() else {
        return Vec::new();
    };
    if !d.notify_os {
        return Vec::new();
    }
    let now_ts = now();
    let unlocked_at = state.unlocked_at.load(std::sync::atomic::Ordering::Relaxed);
    if unlocked_at > 0 && now_ts.saturating_sub(unlocked_at) < OS_NOTIF_STARTUP_QUIET_SECS {
        return Vec::new();
    }
    let visible: Vec<Notif> = queued
        .iter()
        .filter(|n| social::notif_visible(&d, n))
        // 出来事の時刻が分かっていて古いものは OS 通知に出さない(初回同期や
        // 復元で過去の反応がまとめて届くのが主な経路)。event_at=0 は時刻不明なので従来どおり出す。
        .filter(|n| {
            n.event_at == 0 || now_ts.saturating_sub(n.event_at) <= OS_NOTIF_MAX_EVENT_AGE_SECS
        })
        .cloned()
        .collect();
    if visible.len() >= OS_NOTIF_DIGEST_THRESHOLD {
        return vec![digest_os_notification(&d, &visible)];
    }
    visible
        .iter()
        .map(|n| {
            let mut n = (*n).clone();
            n.text = social::moderated_notif_text(&d, &foreign, &n);
            render_os_notification(&d, &n, &self_hex)
        })
        .collect()
}

// --- 既読水位の送信 ---

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// 既読送信の記録(プロセス内。鍵は `d|g:{自分}:{相手/グループ}`)。
/// 関数ローカルの static に分けると参照側と記録側で別 map になるため、ここで共有する。
static READ_SENT_AT: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
static READ_SENT_WM: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

const READ_RECEIPT_RESEND_SECS: u64 = 60;
const MAX_PENDING_READS: usize = 256;
/// 1 回の poll で trailing edge として送る既読の上限(DM・グループそれぞれ)。
const MAX_FLUSH_READS_PER_KIND: usize = 4;

/// 間引き中に進んだ水位、または送れなかった水位(プロセス内だけ)。
/// 永続化しないのでクラッシュ後は次に会話を開いたときの通常経路で送られる。
#[derive(Clone)]
struct PendingRead {
    key: String,
    self_hex: String,
    target: String,
    wm: u64,
    /// 送信に失敗した最後の時刻。成功時刻とは別にし、失敗を送成功として数えない。
    last_attempt: u64,
}

static PENDING_DM_READS: OnceLock<Mutex<Vec<PendingRead>>> = OnceLock::new();
static PENDING_GROUP_READS: OnceLock<Mutex<Vec<PendingRead>>> = OnceLock::new();

fn pending_reads(group: bool) -> &'static Mutex<Vec<PendingRead>> {
    if group {
        PENDING_GROUP_READS.get_or_init(|| Mutex::new(Vec::new()))
    } else {
        PENDING_DM_READS.get_or_init(|| Mutex::new(Vec::new()))
    }
}

/// pending を LRU 256 件に収めて記録する。同じ会話では水位の max だけを残す。
fn record_pending_read(
    group: bool,
    key: &str,
    self_hex: &str,
    target: &str,
    wm: u64,
    attempted_at: Option<u64>,
) {
    if wm == 0 {
        return;
    }
    let Ok(mut q) = pending_reads(group).lock() else {
        return;
    };
    if let Some(pos) = q.iter().position(|p| p.key == key) {
        let mut p = q.remove(pos);
        p.wm = p.wm.max(wm);
        if let Some(at) = attempted_at {
            p.last_attempt = at;
        }
        q.push(p);
    } else {
        q.push(PendingRead {
            key: key.to_string(),
            self_hex: self_hex.to_string(),
            target: target.to_string(),
            wm,
            last_attempt: attempted_at.unwrap_or(0),
        });
    }
    while q.len() > MAX_PENDING_READS {
        q.remove(0);
    }
}

fn mark_pending_read_attempt(group: bool, key: &str, now: u64) {
    if let Ok(mut q) = pending_reads(group).lock() {
        if let Some(p) = q.iter_mut().find(|p| p.key == key) {
            p.last_attempt = now;
        }
    }
}

/// 送れた水位まで pending を消す。送信中に更に新しい水位が記録されていたら残す。
fn clear_pending_read(group: bool, key: &str, sent_wm: u64) {
    if let Ok(mut q) = pending_reads(group).lock() {
        if let Some(pos) = q.iter().position(|p| p.key == key) {
            if q[pos].wm <= sent_wm {
                q.remove(pos);
            }
        }
    }
}

pub(crate) fn clear_pending_reads_for_viewer(self_hex: &str) {
    for group in [false, true] {
        if let Ok(mut q) = pending_reads(group).lock() {
            q.retain(|p| p.self_hex != self_hex);
        }
    }
}

fn read_receipts_enabled_locked(state: &AppState) -> Result<bool, String> {
    with_app_data(state, |d| d.read_receipts)
}

fn read_receipts_enabled_current(state: &AppState, gen: u64) -> Result<bool, String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    read_receipts_enabled_locked(state)
}

fn pending_reads_snapshot(group: bool) -> Vec<PendingRead> {
    pending_reads(group)
        .lock()
        .map(|q| q.clone())
        .unwrap_or_default()
}

/// 既読送信の間引き(プロセス内。会話ごとに 60 秒に 1 回まで)。
fn read_send_allowed(key: &str, now: u64) -> bool {
    let Ok(m) = READ_SENT_AT
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    else {
        return false;
    };
    m.get(key)
        .is_none_or(|last| now.saturating_sub(*last) >= READ_RECEIPT_RESEND_SECS)
}

fn last_read_sent_wm(key: &str) -> u64 {
    READ_SENT_WM
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|m| m.get(key).copied())
        .unwrap_or(0)
}

/// 既読送信の記録の上限。会話数は利用者の行動に比例するので実害はほぼないが、
/// プロセス内状態は有界に収める。上限を超えたら送信時刻の最も古いものから外す
/// (外れても悪くて既読が一度余分に送られるだけで、正しさには影響しない)。
const MAX_READ_SENT: usize = 512;

/// pending に残す直前にも世代と設定を確かめる。開いた操作の開始時はオンでも、
/// 送信判断までに off へ切り替わっていたら、その活動を後でまとめて送らない。
/// 送信そのものはロックを持ったまま行わないため、確かめた直後の off との同時競合までは
/// 遡及しない(既に送出を始めた 1 回分は取り消せない)。
fn record_pending_read_if_current(
    state: &AppState,
    gen: u64,
    record: impl FnOnce(),
) -> Result<bool, String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let enabled = read_receipts_enabled_locked(state)?;
    if !enabled {
        return Ok(false);
    }
    record();
    Ok(true)
}

fn note_read_sent(key: &str, now: u64, wm: u64) {
    // 2 つの map は同じ鍵集合を持つ。ロックを入れ子にしないよう、
    // 追い出す鍵をいったん覚えてから順に更新する。
    let mut evicted: Option<String> = None;
    if let Ok(mut m) = READ_SENT_AT
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        m.insert(key.to_string(), now);
        if m.len() > MAX_READ_SENT {
            let oldest = m
                .iter()
                .filter(|(k, _)| k.as_str() != key)
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone());
            if let Some(oldest_key) = oldest {
                m.remove(&oldest_key);
                evicted = Some(oldest_key);
            }
        }
    }
    if let Ok(mut m) = READ_SENT_WM
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        if let Some(oldest_key) = &evicted {
            m.remove(oldest_key);
        }
        m.insert(key.to_string(), wm);
    }
}

fn send_dm_read_receipt(
    state: &AppState,
    gen: u64,
    account_hex: &str,
    wm: u64,
) -> Result<(), String> {
    send_dm_read_receipt_impl(state, gen, account_hex, wm, || {})
}

fn send_dm_read_receipt_impl(
    state: &AppState,
    gen: u64,
    account_hex: &str,
    wm: u64,
    before_encrypt: impl FnOnce(),
) -> Result<(), String> {
    let account = hex_to_account(account_hex).ok_or("invalid account id")?;
    let self_hex = with_same_client(state, gen, |c| Ok(hex_encode(&c.account().account_id())))?;
    // タイマーのヒントも同梱する。本文をやり取りしていなくても既読の往復で
    // 設定が収束する。
    let disappear_hint = state
        .app_data
        .lock()
        .ok()
        .and_then(|d| extras::disappear_hint_for(&d, account_hex));
    let (hint_ttl, hint_set_at) = match disappear_hint {
        Some((t, s)) => (Some(t), Some(s)),
        None => (None, None),
    };
    social::send_app_meta_impl(
        state,
        gen,
        &account,
        social::AppMeta {
            // 通常 DM と同じく送信者のアカウントを添える。フォロー外 DM では、
            // 読んだ側がまだ本文を返していなくても、開始側が端末リストで確かめられる。
            sacct: Some(self_hex),
            wm: Some(wm),
            disappear_ttl: hint_ttl,
            disappear_set_at: hint_set_at,
            ..Default::default()
        },
        None,
        SendPolicy::ReadReceipt,
        before_encrypt,
    )
    .and_then(|outcome| match outcome {
        social::MetaSendOutcome::Sent => Ok(()),
        // 送信不能は成功ではない。呼び出し側は pending を残して後で試し直す。
        social::MetaSendOutcome::NotSendable => Err("read receipt not sendable".into()),
    })
}

fn read_send_result(result: Result<(), String>) -> Result<bool, String> {
    match result {
        Ok(()) => Ok(true),
        Err(e) if e == READ_RECEIPTS_DISABLED => Ok(false),
        Err(e) => Err(e),
    }
}

/// trailing edge: 間引き中に進んでまだ送れていない水位を、間引き期間が明けてから送る。
/// 設定オフの間は送らず、オフにした時点で pending も捨てる(後でオンに戻したときに
/// 過去の活動をまとめて明かさない)。
fn flush_pending_read_receipts(state: &AppState) {
    flush_pending_read_receipts_impl(state, || {});
}

fn flush_pending_read_receipts_impl(state: &AppState, mut before_send: impl FnMut()) {
    let own = own_node_addrs(state);
    // viewer と設定をアカウント差し替えと同じロックの下で一緒に読む。別々に読むと、
    // 切り替えの途中で一方だけ新しいアカウントの値になり、設定を変えていない viewer の
    // pending を捨てうる。
    let read = (|| -> Result<(u64, String, bool, bool), String> {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
        state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned".to_string())
            .map(|d| {
                (
                    gen,
                    self_hex,
                    d.read_receipts,
                    !effective_nodes(&d, &own).is_empty() && !d.device_revoked,
                )
            })
    })();
    let Ok((gen, self_hex, enabled, can_send)) = read else {
        return;
    };
    if !enabled {
        clear_pending_reads_for_viewer(&self_hex);
        return;
    }
    if !can_send {
        return;
    }
    let now = now();
    for group in [false, true] {
        let mut attempts = 0usize;
        // pending は新しい・更新されたものほど末尾。最近の会話を優先する。
        for p in pending_reads_snapshot(group).into_iter().rev() {
            if attempts >= MAX_FLUSH_READS_PER_KIND {
                break;
            }
            if p.self_hex != self_hex {
                continue;
            }
            if p.wm <= last_read_sent_wm(&p.key) {
                clear_pending_read(group, &p.key, p.wm);
                continue;
            }
            if !read_send_allowed(&p.key, now)
                || now.saturating_sub(p.last_attempt) < READ_RECEIPT_RESEND_SECS
            {
                continue;
            }
            if !matches!(read_receipts_enabled_current(state, gen), Ok(true)) {
                break;
            }
            // DM では hook を暗号化直前の critical section に置き、最初の policy 確認では
            // なく最後の再確認が止めることを検証できるようにする。グループ経路は送り出し前。
            if group {
                before_send();
            }
            // ネットワーク送信の前に試行時刻を入れ、並行する poll からの重複送信を抑える。
            mark_pending_read_attempt(group, &p.key, now);
            attempts += 1;
            let sent = if group {
                send_group_read_core(state, gen, p.target.clone(), p.wm)
            } else {
                send_dm_read_receipt_impl(state, gen, &p.target, p.wm, &mut before_send)
            };
            if sent.is_ok() {
                note_read_sent(&p.key, now, p.wm);
                clear_pending_read(group, &p.key, p.wm);
            }
        }
    }
}

/// 会話を開いたときの既読送信(グループ)。自分以外の発言の最大 at を水位にする。
/// 相手の発言がまだ無ければ送らない。設定オフでも送らない(受信水位の記録は続ける)。
pub(crate) fn mark_group_read_core(state: &AppState, group_hex: &str) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let ghex = hex_encode(&gid);
    // 世代・viewer・設定・水位・opened の更新を同じ persist_lock の下で確定する。
    // ネットワーク送信はロックを手放してから行う(ロック順序と保持時間を変えない)。
    let (gen, self_hex, enabled, wm) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
        let (enabled, wm) = with_app_data(state, |d| {
            (
                d.read_receipts,
                d.group_messages
                    .iter()
                    .filter(|m| m.group_hex == ghex && m.sender_hex != self_hex)
                    .map(|m| m.at)
                    .max()
                    .unwrap_or(0),
            )
        })?;
        note_group_opened_locked(state, gen, &ghex, wm)?;
        (gen, self_hex, enabled, wm)
    };
    if !enabled || wm == 0 {
        return Ok(());
    }
    let now = now();
    let key = format!("g:{self_hex}:{ghex}");
    if wm <= last_read_sent_wm(&key) {
        clear_pending_read(true, &key, wm);
        return Ok(());
    }
    if !read_send_allowed(&key, now) {
        record_pending_read_if_current(state, gen, || {
            record_pending_read(true, &key, &self_hex, &ghex, wm, None);
        })?;
        return Ok(());
    }
    // 失敗した送信も pending に残し、poll の trailing edge で送り直す。
    if !record_pending_read_if_current(state, gen, || {
        record_pending_read(true, &key, &self_hex, &ghex, wm, Some(now));
    })? {
        return Ok(());
    }
    if read_send_result(send_group_read_core(state, gen, ghex, wm))? {
        note_read_sent(&key, now, wm);
        clear_pending_read(true, &key, wm);
    }
    Ok(())
}

/// 会話を開いたときの既読送信(グループ)。
#[tauri::command(async)]
pub fn mark_group_read(group_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    mark_group_read_core(&state, &group_hex)
}

/// 会話を開いたときの既読送信(DM)。相手の発言の最大 at を水位にする。
pub(crate) fn mark_dm_read_core(state: &AppState, account_hex: &str) -> Result<(), String> {
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let peer = hex_encode(&account);
    let own = own_node_addrs(state);
    // 世代・viewer・設定・水位・送信可否・opened の更新を同じ persist_lock の下で確定する。
    let (gen, self_hex, enabled, wm, can_send) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
        let (enabled, wm, can_send) = with_app_data(state, |d| {
            (
                d.read_receipts,
                d.messages
                    .iter()
                    .filter(|m| m.peer_hex == peer && !m.from_me)
                    .map(|m| m.at)
                    .max()
                    .unwrap_or(0),
                !effective_nodes(d, &own).is_empty() && !d.device_revoked,
            )
        })?;
        note_dm_opened_locked(state, gen, &peer, wm)?;
        (gen, self_hex, enabled, wm, can_send)
    };
    if !enabled || wm == 0 {
        return Ok(());
    }
    let now = now();
    let key = format!("d:{self_hex}:{peer}");
    if wm <= last_read_sent_wm(&key) {
        clear_pending_read(false, &key, wm);
        return Ok(());
    }
    if !read_send_allowed(&key, now) {
        record_pending_read_if_current(state, gen, || {
            record_pending_read(false, &key, &self_hex, &peer, wm, None);
        })?;
        return Ok(());
    }
    // ノード無し・端末解除では send_app_meta は NotSendable を返す。成功と混同して
    // 水位を送信済みにしないよう、その場合は送信も記録もしない。pending には残し、
    // ノードが使えるようになった後の poll で trailing edge として送る。
    if !can_send {
        record_pending_read_if_current(state, gen, || {
            record_pending_read(false, &key, &self_hex, &peer, wm, None);
        })?;
        return Ok(());
    }
    // 失敗した送信も pending に残し、poll の trailing edge で送り直す。
    if !record_pending_read_if_current(state, gen, || {
        record_pending_read(false, &key, &self_hex, &peer, wm, Some(now));
    })? {
        return Ok(());
    }
    if read_send_result(send_dm_read_receipt(state, gen, &peer, wm))? {
        note_read_sent(&key, now, wm);
        clear_pending_read(false, &key, wm);
    }
    Ok(())
}

/// 会話を開いたときの既読送信(DM)。
#[tauri::command(async)]
pub fn mark_dm_read(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    mark_dm_read_core(&state, &account_hex)
}

#[tauri::command(async)]
pub fn send_dm(
    account_hex: String,
    body: String,
    attachments: Option<Vec<String>>,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    send_dm_core(&state, account_hex, body, attachments)
}

pub(crate) fn send_dm_core(
    state: &AppState,
    account_hex: String,
    body: String,
    attachments: Option<Vec<String>>,
) -> Result<(), String> {
    send_dm_core_impl(state, account_hex, body, attachments, || {}, || {})
}

fn send_dm_core_impl(
    state: &AppState,
    account_hex: String,
    body: String,
    attachments: Option<Vec<String>>,
    before_encrypt: impl FnOnce(),
    before_deposit: impl FnOnce(),
) -> Result<(), String> {
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let atts = attachments.unwrap_or_default();
    if body.trim().is_empty() && atts.is_empty() {
        return Err("empty message".into());
    }
    validate_message_body(body.trim())?;
    if atts.len() > MAX_ATTS_PER_ITEM || atts.iter().any(|a| media::parse_ref(a).is_none()) {
        return Err("bad attachment".into());
    }
    let own = own_node_addrs(state);
    // 世代・自分のアカウント/端末・接続先・解除状態を、差し替えと同じ
    // persist_lock の下で確定する。長いピア発見の後に「現在のアカウント」を
    // 読み直さず、この確定した主体のまま暗号化・永続化する。
    let (gen, nodes, has_other_devices, self_acc, own_dev, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let (has_other_devices, route) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| (!d.own_devices.is_empty(), NetRoute::from_data(&d)))?;
        let (self_acc, own_dev) = with_same_client(state, gen, |c| {
            Ok((c.account().account_id(), c.account().device().device_id()))
        })?;
        (gen, nodes, has_other_devices, self_acc, own_dev, route)
    };

    // 1. ピアを再発見する(新しいバンドルで最新のプレキーを使い、
    //    配送先も最新のものを得る)。ネットワーク待ちはロックの外。
    let now = now();
    let jobs = discover_peer_devices(state, &nodes, &account, now, route)?;
    // 自分の別端末(§18)にも写しを送る(会話の履歴を揃える)。見つからなくても送信は続ける。
    let own_jobs: Vec<PeerJob> = if has_other_devices {
        discover_peer_devices(state, &nodes, &self_acc, now, route)
            .map(|jobs| {
                jobs.into_iter()
                    .filter(|j| j.peer.device_id != own_dev)
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    // 消えるメッセージのタイマーの設定は、届けるメタ情報に毎回載せる。相手側と
    // 自分の別端末が同じタイマーで消すようになる(双方向の消去)。
    let disappear_hint = state
        .app_data
        .lock()
        .ok()
        .and_then(|d| extras::disappear_hint_for(&d, &hex_encode(&account)));
    let (hint_ttl, hint_set_at) = match disappear_hint {
        Some((t, s)) => (Some(t), Some(s)),
        None => (None, None),
    };
    let meta = social::AppMeta {
        atts: atts.clone(),
        // 連絡先でない受け手が送信者を特定できるよう、自分のアカウントを添える
        // (受け手は名乗りを信用せず、端末リストで送信端末の鍵を確かめてから使う)。
        sacct: Some(hex_encode(&self_acc)),
        disappear_ttl: hint_ttl,
        disappear_set_at: hint_set_at,
        ..Default::default()
    }
    .encode();
    let sync_meta = social::AppMeta {
        atts: atts.clone(),
        sync_peer: Some(hex_encode(&account)),
        disappear_ttl: hint_ttl,
        disappear_set_at: hint_set_at,
        ..Default::default()
    }
    .encode();

    // 2. 暗号化・履歴追加・Vault 永続化を 1 つの persist_lock critical section で
    //    完了する。暗号化に使った client と永続化した client が同一であることを、
    //    アカウント差し替えと同じロックで保証する(§15.7 + 状態同一性)。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let mut copies: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let mut wrap_failed = 0usize;
    let mut copy_failed = 0usize;
    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
    let msg_id = hex_encode(&rb);
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        // 発見中にノードが消えた・端末が解除された場合は、暗号化へ進まない。
        send_gate_locked(state, &own)?;
        before_encrypt();
        with_same_client(state, gen, |c| {
            bind_job_session_vks(c, &jobs);
            bind_job_session_vks(c, &own_jobs);
            for job in &jobs {
                match c.send_text_with_app(&job.peer, body.trim(), meta.clone(), now) {
                    Ok(blob) => prepared.push((job.dests.clone(), blob)),
                    Err(_) => wrap_failed += 1,
                }
            }
            for job in &own_jobs {
                match c.send_text_with_app(&job.peer, body.trim(), sync_meta.clone(), now) {
                    Ok(blob) => copies.push((job.dests.clone(), blob)),
                    Err(_) => copy_failed += 1,
                }
            }
            Ok(())
        })?;

        // 送信記録をアプリデータに入れてから、同じ critical section で永続化する。
        // ここで失敗したら預け入れはしない(鍵の再利用を防ぐ)。一部の端末への
        // 暗号化に失敗しても、進んだセッション状態は必ず残す。
        let peer_hex_norm = hex_encode(&account);
        with_app_data(state, |d| {
            d.messages.push(StoredMessage {
                id: msg_id.clone(),
                peer_hex: peer_hex_norm,
                from_me: true,
                body: body.trim().to_string(),
                at: now,
                atts: atts.clone(),
                // 配送が 1 件でも成功するまで未送信。世代不一致でここから送らなければ
                // このまま Vault に残り、送信済みの発言と区別できる。
                unsent: true,
            });
            if d.messages.len() > MAX_MESSAGES {
                let drop = d.messages.len() - MAX_MESSAGES;
                d.messages.drain(..drop);
            }
        })?;
        crate::persist_vault_locked(state)?;
    }

    // 3. 永続化に成功した。最初の預け入れの前に、アカウントがまだ同じかを
    //    確認する(切り替え済みなら旧アカウントのメタを新しい主体の操作として流さない)。
    before_deposit();
    ensure_generation_current(state, gen)?;

    // 4. 各暗号文は対応する端末の配送先すべてへ(冗長配送、§7.2)。失敗しても状態は安全。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(state, dests, blob, expires, route);
    }
    for (dests, blob) in &copies {
        deposit_to_dests(state, dests, blob, expires, route);
    }
    if delivered > 0 {
        // 相手側の少なくとも 1 つの配送先に置けたので送信済みに確かめる。
        // 世代が変わっていたら旧 Vault は触れない(最初の network commit 前の世代確認で
        // 送っていない限りありえないが、切り替えの競合には fail-close のままにする)。
        if let Ok(_persist) = state.persist_lock.lock() {
            if ensure_generation_locked(state, gen).is_ok() {
                let changed = with_app_data(state, |d| {
                    if let Some(m) = d.messages.iter_mut().find(|m| m.id == msg_id) {
                        m.unsent = false;
                    }
                });
                if changed.is_ok() {
                    let _ = crate::persist_vault_locked(state);
                }
            }
        }
    }
    if delivered == 0 {
        if wrap_failed > 0 {
            return Err(format!(
                "メッセージは保存しましたが、暗号化 {wrap_failed} 件に失敗し、どの配送先にも届けられませんでした"
            ));
        }
        return Err("メッセージは保存しましたが、どの配送先にも届けられませんでした。相手のノードに接続できない可能性があります".into());
    }
    if wrap_failed > 0 {
        return Err(format!(
            "一部の端末向けの暗号化に失敗しました({wrap_failed} 件)。届いた端末では読めます"
        ));
    }
    let _ = copy_failed;
    Ok(())
}

#[derive(Serialize)]
pub struct PollResult {
    /// 新しく履歴に入った DM/グループメッセージの数(既読制御は数えない)。
    pub received: usize,
    pub errors: usize,
    /// 既読水位や消えるメッセージのタイマーが進んだ(履歴は増えないが、開いている
    /// 会話は読み直す)。
    pub read_receipts_advanced: bool,
    /// 通知一覧の中身が変わった(新着通知・通知の更新・削除)。開いている通知画面は
    /// ポーリングを待たずに読み直す。
    pub notifications_changed: bool,
    /// 1 poll の復号上限(64 封筒)で後回しにした封筒がある。フロントは間を置かず
    /// 続けて次の poll を呼び、たまったバックログを素早く消化する。
    pub deferred_by_cap: bool,
    /// 消えるメッセージの期限切れで Vault の履歴・通知を消去した(開いている会話・
    /// グループ画面は読み直す)。
    pub history_purged: bool,
}

/// 通知一覧の現在の変更世代(プロセス内)。
pub(crate) fn notif_rev(state: &AppState) -> u64 {
    state.app_data.lock().map(|d| d.notif_rev).unwrap_or(0)
}

/// 通知を生成しうるコマンドの入口で、アカウント世代を覚える。
pub(crate) fn current_session_gen(state: &AppState) -> u64 {
    state.session_gen.load(std::sync::atomic::Ordering::SeqCst)
}

/// まだフロントへ知らせていない通知の変化があれば true を返し、知らせたことにする。
/// セッション世代が変わっていたら(アカウント切り替え・ロック)何もしない。
/// ポーリングと各コマンドのどちらが先に気づいても、知らせるのは 1 回だけになる。
pub(crate) fn take_notif_change(state: &AppState, gen: u64) -> bool {
    let Ok(mut d) = state.app_data.lock() else {
        return false;
    };
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return false;
    }
    if d.notif_rev == d.notif_reported_rev {
        return false;
    }
    d.notif_reported_rev = d.notif_rev;
    true
}

/// 未通知の変化があればフロントへ `notifications_changed` を送る。
/// 送ったら true。通知生成を伴いうるコマンドの出口で呼ぶ。
pub(crate) fn emit_notif_change(app: &tauri::AppHandle, state: &AppState, gen: u64) -> bool {
    if !take_notif_change(state, gen) {
        return false;
    }
    use tauri::Emitter;
    let _ = app.emit("notifications_changed", notif_rev(state));
    true
}

/// 通知画面を開いたときのタイムライン同期の最短間隔(秒)。連続で開いても毎回は走らせない。
const NOTIF_TIMELINE_SYNC_SECS: u64 = 10;

/// 通知画面の同期: フォロー中タイムラインを取得して反応通知の生成元を回す(間引きあり)。
/// 保留中の通知クレームの強制再試行は poll_messages(forceClaims) が行う。
/// 返り値は通知に変化があったか。
#[tauri::command(async)]
pub fn sync_notifications(
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<bool, String> {
    let gen = current_session_gen(&state);
    let due = {
        let mut d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let t = now();
        if t.saturating_sub(d.last_notif_timeline_sync) >= NOTIF_TIMELINE_SYNC_SECS {
            d.last_notif_timeline_sync = t;
            true
        } else {
            false
        }
    };
    if due {
        // 取得に失敗しても(オフライン等)、既に起きていた通知の変化は伝える。
        let _ = fetch_timeline_core(&state);
    }
    Ok(emit_notif_change(&app, &state, gen))
}

/// 全ノードの自分のメールボックスを巡回し、新着を復号して記録する。
///
/// 永続化規律(受信側): 取得 → 復号・記録 → Vault 永続化 → ack。
/// ack は永続化の成功後にだけ送る(先に消すとクラッシュでメッセージが失われる)。
#[tauri::command(async)]
pub fn poll_messages(
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
    force_claims: Option<bool>,
) -> Result<PollResult, String> {
    // ピア交換によるノード自動発見(間隔は内部で制限)。失敗しても
    // ポーリング本体には影響させない。
    nodes::discover_nodes_maybe(&app, &state);
    // 期限切れ前の自動再公開(間隔は内部で制限。失敗してもポーリングは続ける)。
    republish_maybe(&app, &state);
    // OS 通知は受信処理の結果としてキューに集めるが、処理中にアカウントが
    // 切り替わったら別セッションへ出さない。開始時の世代とアカウントを
    // 同じ persist_lock の下で確かめて覚える。
    let (poll_gen, poll_account) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let account = with_same_client(&state, gen, |c| {
            Ok(hex_encode(&c.account().account_id()))
        })?;
        (gen, account)
    };
    let r = poll_messages_core_inner(&state, force_claims.unwrap_or(false));
    // 配布できていない自分の投稿を配り直し、置けたものの反応の通知を送る。Tor 経由の
    // ノードの接続待ちで受信を止めないよう裏で行う(同時に 1 つだけ動く)。
    let app2 = app.clone();
    crate::platform::spawn("kamelio-flush-posts", move || {
        use tauri::Manager;
        let state = app2.state::<AppState>();
        social::flush_pending_posts(&state);
    });
    // OS 通知は受信処理の結果としてキューに集め、ここでフロントへ 1 回だけ渡す。
    // webview は隠れていても生きているので、表示はフロント側でプラットフォームごとの API を呼ぶ。
    // 世代・アカウントが変わっていたら古いセッションの通知は捨てて emit しない。
    if let Some(event) = take_os_notifications_event(&state, poll_gen, &poll_account) {
        use tauri::Emitter;
        let _ = app.emit("os_notifications", event);
    }
    // 通知一覧の変化をフロントへ知らせる(通知タブ・バッジの即時更新)。
    // poll_messages_core が変化を検出したときだけなので、同じ変化を二重に知らせない。
    if r.as_ref().is_ok_and(|x| x.notifications_changed) {
        use tauri::Emitter;
        let _ = app.emit("notifications_changed", notif_rev(&state));
    }
    r
}

/// 古いセッションの poll が終わったとき、待ち行列からそのセッションに属する
/// エントリだけを捨てる。新しいセッションが積んだ通知は残す。
fn discard_stale_os_notifications(state: &AppState, stale_gen: u64, stale_account: &str) {
    let Ok(mut q) = state.os_notifs.lock() else {
        return;
    };
    let Ok(mut registry) = os_notif_tags_registry().lock() else {
        // タグが読めないときは新しいセッションの通知を巻き込まない側に倒す。
        return;
    };
    let state_key = os_notif_state_key(state);
    let tags = registry.entry(state_key).or_default();
    let mut kept: Vec<Notif> = Vec::new();
    for n in std::mem::take(&mut *q) {
        let key = os_notif_key(&n);
        match tags.get(&key) {
            Some((g, a)) if *g == stale_gen && a == stale_account => {
                // この poll を始めた古いセッションの通知。
                tags.remove(&key);
            }
            Some(_) => kept.push(n),
            None => {
                // タグの無いエントリ(旧経路・テストの直接投入)は古いものとして扱う。
            }
        }
    }
    *q = kept;
    os_notif_sync_tags(&q, tags);
    let empty = tags.is_empty();
    if empty {
        registry.remove(&state_key);
    }
}

/// 開始時の世代・アカウントのままなら OS 通知待ち行列を取り出してイベントにする。
/// 世代またはアカウントが変わっていたら、その古いセッションに属するエントリだけを
/// 捨てて None を返す(新しいセッションの通知は残す)。
pub(crate) fn take_os_notifications_event(
    state: &AppState,
    gen: u64,
    account: &str,
) -> Option<OsNotificationsEvent> {
    let _persist = state.persist_lock.lock().ok()?;
    let current = if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen {
        with_same_client(state, gen, |c| {
            Ok(hex_encode(&c.account().account_id()))
        })
        .ok()
    } else {
        None
    };
    if current.as_deref() != Some(account) {
        // 受信処理中に世代・アカウントが変わっていたら、古いセッションの通知だけを
        // 破棄する。待ち行列全体を drain すると、切り替え後に新しいセッションが
        // 積んだ通知まで捨ててしまう。
        discard_stale_os_notifications(state, gen, account);
        return None;
    }
    let items = drain_os_notifications(state);
    if items.is_empty() {
        return None;
    }
    Some(OsNotificationsEvent {
        account: account.to_owned(),
        items,
    })
}

/// 1 回の poll で復号を試す封筒の上限。無認証の預け入れが大量に並んでも単一 Worker を
/// 長時間占有しない(残りは ack せず次回以降の poll に回す)。
const MAX_ENVELOPES_PER_POLL: usize = 64;
/// PendingFull で ack を見送った封筒の猶予記録の保持期間(秒)と上限件数。
/// 同じ封筒を再復号するのは最短で 1 回だけ追加にし、それでも PendingFull なら次回 ack する。
const DEFERRED_ENVELOPE_MEMO_SECS: u64 = 3600;
const DEFERRED_ENVELOPE_MEMO_MAX: usize = 4096;
const DEFERRED_ENVELOPE_MAX_RETRIES: u8 = 2;
/// PendingFull の封筒は最低この秒数(実時間)保持してから ack する。高速な連続 poll で
/// 猶予回数が消費し尽くされ、順序逆転メッセージが瞬時に破棄されないようにする。
const DEFERRED_ENVELOPE_MIN_GRACE_SECS: u64 = 10;
static BUDGET_DEFERRED_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn note_deferred_envelope(state: &AppState, id: [u8; 32], now: u64) {
    if let Ok(mut memo) = state.deferred_envelopes.lock() {
        if let Some(e) = memo.get_mut(&id) {
            // 初回記録時刻は保持し(実時間の最低猶予に使う)、試行回数だけ進める。
            e.1 = e.1.saturating_add(1);
            return;
        }
        if memo.len() >= DEFERRED_ENVELOPE_MEMO_MAX {
            memo.retain(|_, (t, _)| now.saturating_sub(*t) < DEFERRED_ENVELOPE_MEMO_SECS);
            // それでも満杯なら最古を追い出して新しい記録を入れる(記録できないと
            // その封筒が永続的に猶予上限へ届かない)。
            if memo.len() >= DEFERRED_ENVELOPE_MEMO_MAX {
                if let Some(oldest) = memo
                    .iter()
                    .min_by_key(|(_, (t, _))| *t)
                    .map(|(k, _)| *k)
                {
                    memo.remove(&oldest);
                }
            }
        }
        memo.insert(id, (now, 1));
    }
}

/// PendingFull の猶予状態。0 = 復号を試す、1 = 上限回数だが最低猶予時間内なので
/// 復号せず未 ack のまま待つ、2 = 上限回数かつ最低猶予を過ぎたので再復号せず ack する。
fn deferred_envelope_action(state: &AppState, id: [u8; 32], now: u64) -> u8 {
    if let Ok(memo) = state.deferred_envelopes.lock() {
        if let Some(&(first, tries)) = memo.get(&id) {
            if tries >= DEFERRED_ENVELOPE_MAX_RETRIES {
                if now.saturating_sub(first) >= DEFERRED_ENVELOPE_MIN_GRACE_SECS {
                    // 最低猶予を過ぎた。最後にもう 1 回だけ receive を試み、それでも
                    // PendingFull なら破棄する(猶予中に空きができたときの回収機会を残す)。
                    return 2;
                }
                return 1;
            }
        }
    }
    0
}

fn forget_deferred_envelope(state: &AppState, id: [u8; 32]) {
    if let Ok(mut memo) = state.deferred_envelopes.lock() {
        memo.remove(&id);
    }
}

/// 1 poll の復号上限で後回しにした封筒を古い順の優先キューに残す。
fn note_budget_deferred(state: &AppState, id: [u8; 32], now: u64) {
    if let Ok(mut queue) = state.budget_deferred.lock() {
        if queue.contains_key(&id) {
            return;
        }
        if queue.len() >= DEFERRED_ENVELOPE_MEMO_MAX {
            queue.retain(|_, (t, _)| now.saturating_sub(*t) < DEFERRED_ENVELOPE_MEMO_SECS);
            if queue.len() >= DEFERRED_ENVELOPE_MEMO_MAX {
                if let Some(oldest) = queue
                    .iter()
                    .min_by_key(|(_, (t, seq))| (*t, *seq))
                    .map(|(k, _)| *k)
                {
                    queue.remove(&oldest);
                }
            }
        }
        let seq = BUDGET_DEFERRED_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        queue.insert(id, (now, seq));
    }
}

fn clear_budget_deferred(state: &AppState, id: [u8; 32]) {
    if let Ok(mut queue) = state.budget_deferred.lock() {
        queue.remove(&id);
    }
}

/// 復号上限で後回しにした封筒 ID → 優先順のスナップショット(古いものほど小さい)。
fn budget_priority_snapshot(state: &AppState, now: u64) -> std::collections::HashMap<[u8; 32], u64> {
    state
        .budget_deferred
        .lock()
        .map(|mut queue| {
            queue.retain(|_, (t, _)| now.saturating_sub(*t) < DEFERRED_ENVELOPE_MEMO_SECS);
            queue.iter().map(|(id, (_, seq))| (*id, *seq)).collect()
        })
        .unwrap_or_default()
}

/// ノードごとの取得結果から、封筒 ID ごとに最初の 1 件だけを処理候補にし
/// (同じメッセージが複数ノードに重複して置かれても 1 回だけ処理する)、
/// 前回復号上限で後回しにした ID を古い順に先へ並べる。
fn plan_envelope_work(
    fetched_ids: &[Vec<[u8; 32]>],
    priority: &std::collections::HashMap<[u8; 32], u64>,
) -> Vec<(usize, usize, [u8; 32])> {
    let mut seen: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    let mut work: Vec<(usize, usize, [u8; 32])> = Vec::new();
    for (fi, ids) in fetched_ids.iter().enumerate() {
        for (idx, id) in ids.iter().enumerate() {
            if seen.insert(*id) {
                work.push((fi, idx, *id));
            }
        }
    }
    work.sort_by_key(|(fi, idx, id)| {
        (
            priority.get(id).copied().unwrap_or(u64::MAX),
            *fi,
            *idx,
        )
    });
    work
}

#[cfg(test)]
pub(crate) fn poll_messages_core(state: &AppState) -> Result<PollResult, String> {
    poll_messages_core_inner(state, false)
}

/// `force_claims` が true なら、まだ間隔の空いていない保留クレームも試し直す
/// (通知タブを開いたとき・可視復帰時。試行回数と上限は通常どおり)。
fn poll_messages_core_inner(state: &AppState, force_claims: bool) -> Result<PollResult, String> {
    let own = own_node_addrs(state);
    // 1. 全ノードからエンベロープを取得する(ack はまだしない)。
    struct Fetched {
        addr: String,
        mbox: Vec<u8>,
        ids: Vec<[u8; 32]>,
        blobs: Vec<Vec<u8>>,
    }
    // 読み取りの鍵はクライアントのロック下で導き、接続はロックを手放してから全ノードへ
    // 並行して行う(以前はロックを持ったまま 1 つずつ接続していたため、落ちたノードが
    // あると受信のたびに他の操作まで長く待たされた)。
    struct ReadTarget {
        addr: String,
        mbox: Vec<u8>,
        cap: zeroize::Zeroizing<[u8; 32]>,
    }
    // ノード一覧・世代・読み取りの鍵は、アカウント差し替えと同じ persist_lock の下で
    // まとめて確定する(途中で切り替わったアカウントの鍵とノード一覧を組み合わせない)。
    let (gen, nodes, route, targets) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (nodes, route) = {
            let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
            (effective_nodes(&d, &own), NetRoute::from_data(&d))
        };
        let targets = with_same_client(state, gen, |client| -> Result<Vec<ReadTarget>, String> {
            let master = client.account().device().mailbox_master();
            nodes
                .iter()
                .map(|addr| {
                    let node_id = addr.as_bytes();
                    let mbox = mailbox_id_for(master, node_id).to_vec();
                    let cap = mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Read)
                        .map_err(|_| "capability".to_string())?;
                    Ok(ReadTarget {
                        addr: addr.clone(),
                        mbox,
                        cap,
                    })
                })
                .collect()
        })?;
        (gen, nodes, route, targets)
    };
    if nodes.is_empty() {
        return Ok(PollResult {
            received: 0,
            errors: 0,
            read_receipts_advanced: false,
            notifications_changed: false,
            deferred_by_cap: false,
            history_purged: false,
        });
    }
    let same_session = || state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen;
    // ブラウザ版は 1 回の poll で多数の到達不能ノードの中継タイムアウト(各約 4〜5 秒の
    // 同期 XHR)を連続して待つと、単一 Worker が数十秒占有されて診断・画面操作が待たされる。
    // 新規接続の失敗が一定数を超えたら、残りの未接続ノードは次の poll に回す。
    // (応答できているノードは失敗数を消費しないので毎回試される。クールダウン中の
    // ノードは 0 秒でスキップするので失敗数には数えない。)
    #[cfg(kamelio_web)]
    const WEB_POLL_MAX_CONNECT_FAILS: usize = 2;
    #[cfg(kamelio_web)]
    let poll_connect_fails = std::sync::atomic::AtomicUsize::new(0);
    let fetch_batch = |batch: &[ReadTarget]| -> Vec<Fetched> {
        nodes::par_map(batch, |t| -> Option<Fetched> {
            #[cfg(kamelio_web)]
            {
                let was_backed_off = state
                    .app_data
                    .lock()
                    .map(|d| nodes::backed_off(&d, &t.addr, now()))
                    .unwrap_or(false);
                if was_backed_off
                    || poll_connect_fails.load(std::sync::atomic::Ordering::Relaxed)
                        >= WEB_POLL_MAX_CONNECT_FAILS
                {
                    return None;
                }
            }
            let conn_result = connect_node(state, &t.addr, route);
            let mut conn = match conn_result {
                Ok(c) => c,
                Err(_) => {
                    #[cfg(kamelio_web)]
                    poll_connect_fails.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return None;
                }
            };
            let r = (|| -> Result<Fetched, kamelio_net::client::NetError> {
                let (ch, exp) = conn.challenge()?;
                let proof = mailbox::prove(&t.cap, &t.mbox, &mailbox::ProofRequest::Read, &ch, exp);
                let envs = conn.fetch(&t.mbox, &proof, &ch, exp)?;
                let mut ids = Vec::new();
                let mut blobs = Vec::new();
                for (id, blob) in envs {
                    if id.len() == 32 {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&id);
                        // ノードは信用しない。封筒 ID(内容ハッシュ)と本文が一致する
                        // ものだけを採用し、悪意あるノードが本物の ID に偽の本文を
                        // 対応させて他ノードの本物を消させないようにする。
                        if kamelio_crypto::hash::sha256(&blob) != a {
                            continue;
                        }
                        ids.push(a);
                        blobs.push(blob);
                    }
                }
                Ok(Fetched {
                    addr: t.addr.clone(),
                    mbox: t.mbox.clone(),
                    ids,
                    blobs,
                })
            })();
            // 応答の有無を記録する。ノードのエラー応答(まだ登録していないメールボックスなど)は
            // 応答として扱う(落ちているとみなすと、登録のための接続まで間隔待ちで断られる)。
            // つながった後に応答しないノードは失敗として記録する(ブラウザ版は接続が通信を
            // 伴わないので、これが唯一の記録)。
            let ev = match &r {
                Ok(_) => Some(nodes::Event::Answered),
                Err(e) => nodes::net_error_event(e),
            };
            // ブラウザ版は接続が遅延評価なので、通信待ちを伴う失敗はここ(challenge/fetch の
            // 中継タイムアウト・応答なし)で初めて分かる。この失敗を 1 回の poll の上限に数える。
            #[cfg(kamelio_web)]
            if matches!(ev, Some(nodes::Event::ConnectFailed | nodes::Event::NoAnswer)) {
                poll_connect_fails.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            // 途中でアカウントが切り替わったら、前のアカウントのノードの記録を次のアカウントの
            // データに書かない。中継拒否(ev が None)はノードの障害ではないので記録しない。
            if same_session() {
                if let Some(ev) = ev {
                    nodes::record(state, &t.addr, ev);
                }
            }
            r.ok()
        })
        .into_iter()
        .flatten()
        .collect()
    };
    let fetched = fetch_batch(&targets);
    drop(targets);
    // 2 + 3. 復号・状態更新・永続化を persist_lock 下で一括して行い、
    //        セッション切り替えと競合して別アカウントのクライアントに混ぜない。
    let now = now();
    let mut new_count = 0usize;
    let mut err_count = 0usize;
    let mut read_receipts_advanced = false;
    // 退出の通知(グループ, 退出したアカウント)。ack の後で名簿から外す。
    let mut leave_requests: Vec<([u8; 32], AccountId)> = Vec::new();
    // 保留バッファ満杯などで一時的に処理できなかったエンベロープ ID(ack しない)。
    let mut deferred_ids: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    // 1 poll の復号上限で後回しにした封筒があった(クライアントは続けて次を巡回する)。
    let mut deferred_by_cap = false;
    let has_envelopes = fetched.iter().any(|f| !f.blobs.is_empty());
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        // 取得の間にアカウントが切り替わったら、前のアカウントの
        // エンベロープを次のアカウントで復号・処理・ack しない(ack していないので、前の
        // アカウントに戻ったときにまた取得できる)。
        if !same_session() {
            return Ok(PollResult {
                received: 0,
                errors: 0,
                read_receipts_advanced: false,
                notifications_changed: false,
                deferred_by_cap: false,
                history_purged: false,
            });
        }
        // フォローの通知(名乗ったアカウント, 送信端末の検証鍵)。ack の後で確かめる。
        let mut claims: Vec<social::Claim> = Vec::new();
        {
        // 通常の受信イベントと、保留バッファから再試行で復号できたイベントの
        // 両方を同じ処理に流す。戻り値のエラーはそのまま poll の失敗にする。
        let mut process_events = |events: Vec<kamelio_client::client::Received>| -> Result<(), String> {
                        for ev in events {
                            // ブロックした相手(端末鍵、またはセッションに関連付いたアカウント)
                            // からのものは、DM・グループの招待・発言のどれも処理しない。
                            let (sender_vk, sender_account) = with_same_client(state, gen, |c| {
                                Ok((
                                    c.session_peer_vk(&ev.peer_key).map(|v| hex_encode(&v)),
                                    c.session_peer_account(&ev.peer_key).map(|a| hex_encode(&a)),
                                ))
                            })?;
                            let (sender_blocked, from_own_device, contact_hex, resolved_hex) =
                                state
                                    .app_data
                                    .lock()
                                    .map(|d| {
                                        let contact_hex = sender_vk.as_ref().and_then(|vk| {
                                            d.contacts
                                                .iter()
                                                .find(|c| {
                                                    c.devices.iter().any(|dev| dev.vk_hex == *vk)
                                                })
                                                .map(|c| c.account_hex.clone())
                                        });
                                        // 連絡先でない送信者として確かめ済みのアカウント(端末鍵の仮の印で引く)。
                                        let resolved_hex = sender_vk.as_ref().and_then(|vk| {
                                            let tag =
                                                format!("unknown:{}", &vk[..16.min(vk.len())]);
                                            d.sender_map
                                                .iter()
                                                .find(|x| x.tag == tag)
                                                .map(|x| x.account_hex.clone())
                                        });
                                        let own_dev = sender_vk.as_ref().is_some_and(|vk| {
                                            d.own_devices.iter().any(|o| o.vk_hex == *vk)
                                        });
                                        // アカウントの関連付けは検証鍵の束縛がない開始側
                                        // セッションでも効く(束縛は送信時にしか付かない)。
                                        let blocked = sender_account
                                            .as_ref()
                                            .is_some_and(|a| d.blocked.contains(a))
                                            || sender_vk.as_ref().is_some_and(|vk| {
                                                let fp = vk_fingerprint_hex(vk);
                                                d.blocked_vks
                                                    .iter()
                                                    .any(|(_, b)| Some(b) == fp.as_ref())
                                            })
                                            || contact_hex
                                                .as_ref()
                                                .is_some_and(|h| d.blocked.contains(h))
                                            || resolved_hex
                                                .as_ref()
                                                .is_some_and(|h| d.blocked.contains(h));
                                        (blocked, own_dev, contact_hex, resolved_hex)
                                    })
                                    .unwrap_or((false, false, None, None));
                            if sender_blocked {
                                continue;
                            }
                            let actor = sender_account
                                .clone()
                                .or_else(|| contact_hex.clone())
                                .unwrap_or_default();
                            // グループ制御(配布)とペイロードを先に処理する
                            // (どちらも本文は空。状態の進行は後でまとめて永続化される)。
                            if let Some(gc) = &ev.message.content.group_control {
                                let evt = with_same_client(state, gen, |c| {
                                    Ok(c.handle_group_control_for_session(&ev.peer_key, gc))
                                })?;
                                match evt {
                                    // 招待されても自動では参加しない。承認待ちに載せ、
                                    // 利用者が承認したときに初めてシード配布(=参加の意思表示)する。
                                    kamelio_client::GroupEvent::Invited { group_id, inviter } => {
                                        let dm_open = state
                                            .app_data
                                            .lock()
                                            .map(|d| d.dm_open)
                                            .unwrap_or(true);
                                        // dm_open がオフのときは、見知らぬ未関連付け相手からのグループ招待を
                                        // 受理せず即破棄する(墓標も残さず通知・承認待ちにも載せない)。
                                        if !dm_open
                                            && sender_account.is_none()
                                            && contact_hex.is_none()
                                            && resolved_hex.is_none()
                                        {
                                            let _ = with_same_client(state, gen, |c| {
                                                c.drop_unassociated_group(&group_id);
                                                Ok(())
                                            });
                                            continue;
                                        }
                                        let ghex = hex_encode(&group_id);
                                        let inviter_hex_found = hex_encode(&inviter);
                                        // 招待者の確かさ: セッションに関連付いたアカウントと一致するか、
                                        // 連絡先なら確かめ済みとする。それ以外(返信前の相手)は
                                        // 端末リストとの照合を待ち行列に入れる。
                                        let inviter_known = sender_account
                                            .as_ref()
                                            .is_some_and(|a| *a == inviter_hex_found)
                                            || contact_hex
                                                .as_ref()
                                                .is_some_and(|h| *h == inviter_hex_found);
                                        if !inviter_known {
                                            if let Some(vk) = sender_vk.clone() {
                                                claims.push(social::Claim::GroupInviter(
                                                    ghex.clone(),
                                                    inviter_hex_found.clone(),
                                                    vk,
                                                ));
                                            }
                                        }
                                        with_app_data(state, |d| {
                                            if !d
                                                .pending_group_invites
                                                .iter()
                                                .any(|p| p.group_hex == ghex)
                                            {
                                                d.pending_group_invites.push(PendingGroupInvite {
                                                    group_hex: ghex.clone(),
                                                    inviter_hex: inviter_hex_found.clone(),
                                                    verified: inviter_known,
                                                    at: now,
                                                });
                                            }
                                            social::push_notif(
                                                d,
                                                Notif {
                                                    id: format!("group_invite:{ghex}"),
                                                    kind: "group_invite".into(),
                                                    actor_hex: if inviter_known {
                                                        inviter_hex_found.clone()
                                                    } else {
                                                        String::new()
                                                    },
                                                    post_key: String::new(),
                                                    text: ghex.clone(),
                                                    at: now,
                                                    event_at: 0,
                                                },
                                            );
                                        })?;
                                    }
                                    // 名簿(エポック)が進むと自分の送信チェーンも新しくなる。新しい
                                    // シードを全員に配り直さないと、以後の自分の発言を誰も復号できない。
                                    kamelio_client::GroupEvent::RosterUpdated {
                                        group_id, ..
                                    } => {
                                        let ghex = hex_encode(&group_id);
                                        // 既読水位も新しい名簿に揃える。外れたメンバーの分を残すと、
                                        // 32 人の保存枠を占有して新しいメンバーの水位を覚えられないことがある。
                                        let roster = with_same_client(state, gen, |c| {
                                            let mine_hex = hex_encode(&c.account().account_id());
                                            let mut accounts: Vec<String> = c
                                                .group_members(&group_id)
                                                .iter()
                                                .map(|m| hex_encode(&m.account))
                                                .filter(|a| *a != mine_hex)
                                                .collect();
                                            accounts.sort();
                                            accounts.dedup();
                                            Ok(accounts)
                                        })?;
                                        with_app_data(state, |d| {
                                            prune_group_read_to_roster(d, &ghex, &roster)
                                        })?;
                                        // 承認待ちの間は配らない(承認時に現行エポックのものを配る)。
                                        let pending = state
                                            .app_data
                                            .lock()
                                            .map(|d| {
                                                d.pending_group_invites
                                                    .iter()
                                                    .any(|p| p.group_hex == ghex)
                                            })
                                            .unwrap_or(false);
                                        if !pending {
                                            with_app_data(state, |d| {
                                                groups::mark_seed_pending(d, &ghex, now)
                                            })?;
                                        }
                                    }
                                    kamelio_client::GroupEvent::Removed { group_id } => {
                                        let ghex = hex_encode(&group_id);
                                        with_app_data(state, |d| {
                                            d.pending_seed_groups.retain(|p| p.group_hex != ghex);
                                            d.pending_group_invites.retain(|p| p.group_hex != ghex);
                                            d.pending_group_dissolves
                                                .retain(|p| p.group_hex != ghex);
                                            d.group_messages.retain(|m| m.group_hex != ghex);
                                            d.group_read.retain(|(g, _)| *g != ghex);
                                            social::push_notif(
                                                d,
                                                Notif {
                                                    id: format!("group_removed:{ghex}"),
                                                    kind: "group_removed".into(),
                                                    actor_hex: actor.clone(),
                                                    post_key: String::new(),
                                                    text: ghex.clone(),
                                                    at: now,
                                                    event_at: 0,
                                                },
                                            );
                                        })?;
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(gp) = &ev.message.content.group_payload {
                                let evt = with_same_client(state, gen, |c| {
                                    Ok(c.handle_group_payload(gp))
                                })?;
                                if let kamelio_client::GroupEvent::Message {
                                    group_id,
                                    sender,
                                    body,
                                } = evt
                                {
                                    match parse_group_plaintext(&body) {
                                        GroupPlaintext::Drop => {}
                                        GroupPlaintext::Read { wm } => {
                                            let ghex = hex_encode(&group_id);
                                            let shex = hex_encode(&sender);
                                            let wm =
                                                wm.min(now.saturating_add(MAX_CLOCK_SKEW_SECS));
                                            // 現在の名簿にいる自分以外のメンバーの水位だけを記録する。
                                            // 外れたメンバーの制御で保存枠を埋めさせない。
                                            let sender_in_roster =
                                                with_same_client(state, gen, |c| {
                                                    Ok(c.group_members(&group_id).iter().any(|m| {
                                                        m.account == sender
                                                            && m.account != c.account().account_id()
                                                    }))
                                                })?;
                                            if sender_in_roster && wm != 0 {
                                                let advanced = with_app_data(state, |d| {
                                                    // ブロックした相手・承認待ちのグループの制御は記録しない。
                                                    if d.blocked.contains(&shex)
                                                        || d.pending_group_invites
                                                            .iter()
                                                            .any(|p| p.group_hex == ghex)
                                                    {
                                                        return false;
                                                    }
                                                    let pos = match d
                                                        .group_read
                                                        .iter()
                                                        .position(|(g, _)| *g == ghex)
                                                    {
                                                        Some(pos) => pos,
                                                        None => {
                                                            if d.group_read.len() >= MAX_GROUPS {
                                                                return false;
                                                            }
                                                            d.group_read
                                                                .push((ghex.clone(), Vec::new()));
                                                            d.group_read.len() - 1
                                                        }
                                                    };
                                                    let entry = &mut d.group_read[pos].1;
                                                    if let Some((_, old)) =
                                                        entry.iter_mut().find(|(m, _)| *m == shex)
                                                    {
                                                        // 水位は単調増加。比較だけで、加算はしない。
                                                        if wm <= *old {
                                                            return false;
                                                        }
                                                        *old = wm;
                                                        true
                                                    } else if entry.len() < 32 {
                                                        entry.push((shex, wm));
                                                        true
                                                    } else {
                                                        false
                                                    }
                                                })?;
                                                if advanced {
                                                    read_receipts_advanced = true;
                                                }
                                            }
                                        }
                                        GroupPlaintext::Message {
                                            mid,
                                            body: text,
                                            reply,
                                        } => {
                                            let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
                                            with_app_data(state, |d| {
                                                // ブロックした相手の発言は記録しない。
                                                if d.blocked.contains(&hex_encode(&sender)) {
                                                    return;
                                                }
                                                // 承認待ちのグループの発言は記録も通知もしない。
                                                // 招待を押しつけた相手が、承認前から手元の保存枠
                                                // (上限で古い履歴が押し出される)や通知を埋められる
                                                // のを防ぐ。参加すると以後のものが読める、という
                                                // 招待カードの説明とも一致する。
                                                let ghex = hex_encode(&group_id);
                                                if d.pending_group_invites
                                                    .iter()
                                                    .any(|p| p.group_hex == ghex)
                                                {
                                                    return;
                                                }
                                                let shex = hex_encode(&sender);
                                                let msg_at =
                                                    ev.message.content.created_at.min(
                                                        now.saturating_add(MAX_CLOCK_SKEW_SECS),
                                                    );
                                                if let Some(dup_mid) = mid.as_deref() {
                                                    if d.group_messages.iter().any(|x| {
                                                        x.group_hex == ghex
                                                            && x.sender_hex == shex
                                                            && x.mid.as_deref() == Some(dup_mid)
                                                    }) {
                                                        return;
                                                    }
                                                }
                                                let msg_expired =
                                                    extras::is_group_msg_expired(d, &ghex, msg_at, now);
                                                d.group_messages.push(StoredGroupMessage {
                                                    id: hex_encode(&rb),
                                                    group_hex: ghex.clone(),
                                                    sender_hex: shex.clone(),
                                                    body: text.clone(),
                                                    at: msg_at,
                                                    mid,
                                                    reply,
                                                });
                                                // 会話ごとに 1 件の通知(新しい発言で更新する)。
                                                // 受信時点で既に期限切れのメッセージは通知を残さない
                                                // (OS 通知にも出さない)。event_at は発言時刻。
                                                if !msg_expired {
                                                    let nid = format!("gmsg:{ghex}");
                                                    d.notifications.retain(|x| x.id != nid);
                                                    social::push_notif(
                                                        d,
                                                        Notif {
                                                            id: nid,
                                                            kind: "group_message".into(),
                                                            actor_hex: shex,
                                                            post_key: String::new(),
                                                            text: text.chars().take(40).collect(),
                                                            at: now,
                                                            event_at: msg_at,
                                                        },
                                                    );
                                                }
                                                if d.group_messages.len() > MAX_MESSAGES {
                                                    let drop =
                                                        d.group_messages.len() - MAX_MESSAGES;
                                                    d.group_messages.drain(..drop);
                                                }
                                            })?;
                                        }
                                    }
                                }
                            }
                            let meta = ev
                                .message
                                .content
                                .app
                                .as_deref()
                                .map(social::AppMeta::decode)
                                .unwrap_or_default();
                            // 消えるメッセージのタイマーの同期。採用は自分が関わった会話の
                            // 相手(開始/返信で帰属した・連絡先の端末鍵と一致・連絡先へ解決した
                            // 新しい端末)と自分の別端末からの写しだけに限る — 返したことのない
                            // stranger には従わない(乗っていない会話の履歴を消させない)。
                            // 制御だけのメッセージでも届くよう、履歴の記録より前で採用する。
                            if let (Some(ttl), Some(set_at)) =
                                (meta.disappear_ttl, meta.disappear_set_at)
                            {
                                let hint_peer = if from_own_device {
                                    meta.sync_peer.clone()
                                } else {
                                    // 信頼根拠は既読水位より一段強い(上記)。返信は送信時に
                                    // セッションへアカウントを束縛するので、双方向の stranger
                                    // 会話はこれで同期する。
                                    sender_account
                                        .clone()
                                        .filter(|a| hex_to_account(a).is_some())
                                        .or_else(|| contact_hex.clone())
                                        .or_else(|| {
                                            // 連絡先の(連絡先の端末一覧にまだ載っていない)
                                            // 新しい端末は連絡先と同じ信頼 — 解決先が
                                            // 連絡先のアカウントなら従う。連絡先でない
                                            // stranger はここでも従わない。
                                            resolved_hex.clone().filter(|h| {
                                                state
                                                    .app_data
                                                    .lock()
                                                    .map(|d| {
                                                        d.contacts
                                                            .iter()
                                                            .any(|c| c.account_hex == *h)
                                                    })
                                                    .unwrap_or(false)
                                            })
                                        })
                                };
                                if let Some(peer) = hint_peer
                                    .filter(|p| hex_to_account(p).is_some())
                                    .map(|p| p.to_ascii_lowercase())
                                {
                                    let (adopted, prev_ttl) = with_app_data(state, |d| {
                                        let prev = d
                                            .dm_disappear_secs
                                            .iter()
                                            .find(|(p, ..)| *p == peer)
                                            .map(|(_, t, _)| *t);
                                        (
                                            extras::adopt_dm_disappear_hint(
                                                d, &peer, ttl, set_at, now,
                                            ),
                                            prev,
                                        )
                                    })
                                    .unwrap_or((false, None));
                                    // 採用でタイマー表示や履歴の消去が変わるので、
                                    // 開いている会話は読み直す。
                                    if adopted {
                                        read_receipts_advanced = true;
                                    }
                                    // 相手が値を変えた(または初めて設定した)ときは通知する —
                                    // 履歴の消え方が変わるのに気付かないと、消えると思って
                                    // 書いた内容が残る/残ると思って書いた内容が消える。
                                    // 自分の別端末での変更は自分の操作なので鳴らさない。
                                    // 無設定へのオフ(実効が変わらない)も鳴らさない。
                                    if adopted
                                        && !from_own_device
                                        && prev_ttl != Some(ttl)
                                        && !(prev_ttl.is_none() && ttl == 0)
                                    {
                                        let _ = with_app_data(state, |d| {
                                            let nid = format!("dmsec:{peer}");
                                            d.notifications.retain(|x| x.id != nid);
                                            social::push_notif(
                                                d,
                                                Notif {
                                                    id: nid,
                                                    kind: "dm_disappear".into(),
                                                    actor_hex: peer.clone(),
                                                    post_key: String::new(),
                                                    text: ttl.to_string(),
                                                    at: now,
                                                    event_at: 0,
                                                },
                                            );
                                        });
                                    }
                                }
                            }
                            // DM の既読水位。制御だけのメッセージは履歴に記録しない。
                            // 確かめ済みの送信者の水位はすぐ覚え、未確かな送信者の分は
                            // sacct の検証待ちとして有界に保留する(無界化の防止)。
                            if let (Some(wm), false) = (meta.wm, from_own_device) {
                                // セッションにアカウント帰属があるときは、sacct の端末リスト
                                // 検証を待たずに水位を記録する。開始側が確立時に選んだ相手
                                // (または検証後に自分が返信して関連付けた相手)で、ネットワーク
                                // 上の名乗りとは別の信頼根拠。sacct の無い旧形式の水位もここで拾う。
                                if let Some(peer) = sender_account
                                    .clone()
                                    .filter(|account| hex_to_account(account).is_some())
                                {
                                    let advanced = with_app_data(state, |d| {
                                        record_session_dm_read(d, &peer, wm)
                                    })
                                    .unwrap_or(false);
                                    if advanced {
                                        read_receipts_advanced = true;
                                    }
                                } else if let Some(peer) =
                                    contact_hex.clone().or_else(|| resolved_hex.clone())
                                {
                                    let advanced =
                                        with_app_data(state, |d| record_dm_read(d, &peer, wm))
                                            .unwrap_or(false);
                                    if advanced {
                                        read_receipts_advanced = true;
                                    }
                                } else if let (Some(claimed), Some(vk)) =
                                    (meta.sacct.as_deref(), sender_vk.as_ref())
                                {
                                    let allow_claim = state
                                        .app_data
                                        .lock()
                                        .map(|d| {
                                            d.dm_open
                                                || d.contacts
                                                    .iter()
                                                    .any(|c| c.account_hex == claimed)
                                        })
                                        .unwrap_or(false);
                                    if allow_claim {
                                        let tag = format!("unknown:{}", &vk[..16.min(vk.len())]);
                                        let _ = with_app_data(state, |d| {
                                            record_unverified_dm_read(d, &tag, claimed, wm)
                                        });
                                    }
                                }
                            }
                            // グループからの退出の通知(自分が作成者なら、後で名簿から外す)。
                            if let (Some(g), Some(a)) = (
                                meta.group_leave.as_deref().and_then(hex_to_32),
                                hex_to_account(&actor),
                            ) {
                                if !ev.message.duplicate {
                                    leave_requests.push((g, a));
                                }
                            }
                            // フォロー・解除・反応の通知(名乗りは後でノードの情報で確かめる)。
                            if let (Some(vk), false, false) =
                                (sender_vk.clone(), ev.message.duplicate, from_own_device)
                            {
                                let found = [
                                    meta.follow
                                        .clone()
                                        .map(|a| social::Claim::Follow(a, vk.clone())),
                                    meta.unfollow
                                        .clone()
                                        .map(|a| social::Claim::Unfollow(a, vk.clone())),
                                    meta.notice
                                        .clone()
                                        .map(|k| social::Claim::Notice(k, vk.clone())),
                                ];
                                claims.extend(found.into_iter().flatten());
                                // 連絡先でない相手、または既存連絡先の未登録端末からの DM:
                                // 送り側が添えたアカウントの名乗りを確かめる行列に入れる。
                                // dm_open がオフのときは既存連絡先の新しい端末の可能性がある名乗りだけ調べる。
                                if contact_hex.is_none() && resolved_hex.is_none() {
                                    if let Some(a) = meta.sacct.clone() {
                                        let allow_claim = state
                                            .app_data
                                            .lock()
                                            .map(|d| {
                                                d.dm_open
                                                    || d.contacts.iter().any(|c| c.account_hex == a)
                                            })
                                            .unwrap_or(false);
                                        if allow_claim {
                                            claims.push(social::Claim::DmSender(a, vk.clone()));
                                        }
                                    }
                                }
                            }
                            if ev.message.duplicate
                                || (ev.message.content.body.is_empty() && meta.atts.is_empty())
                            {
                                continue;
                            }
                            let id = hex_encode(&ev.message.content.msg_id[..8]);
                            let at = ev
                                .message
                                .content
                                .created_at
                                .min(now.saturating_add(MAX_CLOCK_SKEW_SECS));
                            let body = ev.message.content.body.clone();
                            // 自分の別端末からの写し(自分が送ったメッセージ)は、その会話に自分の発言として入れる。
                            if from_own_device {
                                if let Some(peer) = meta.sync_peer.clone() {
                                    with_app_data(state, |d| {
                                        if !d.messages.iter().any(|m| m.id == id) {
                                            d.messages.push(StoredMessage {
                                                id: id.clone(),
                                                peer_hex: peer,
                                                from_me: true,
                                                body: body.clone(),
                                                at,
                                                atts: meta.atts.clone(),
                                                unsent: false,
                                            });
                                            if d.messages.len() > MAX_MESSAGES {
                                                let drop = d.messages.len() - MAX_MESSAGES;
                                                d.messages.drain(..drop);
                                            }
                                        }
                                    })?;
                                }
                                continue;
                            }
                            // 帰属: セッションの相手検証鍵を連絡先の端末鍵と照合する。
                            // 確かめ済みの送信者はそのアカウントに、未知の相手は検証鍵の短縮で仮帰属する。
                            let peer_hex = match (&contact_hex, &resolved_hex, &sender_vk) {
                                (Some(h), _, _) => h.clone(),
                                (None, Some(h), _) => h.clone(),
                                (None, None, Some(vk)) => {
                                    format!("unknown:{}", &vk[..16.min(vk.len())])
                                }
                                (None, None, None) => "unknown".to_string(),
                            };
                            // dm_open がオフなら、連絡先でない相手(仮の印になる相手)の DM は記録しない。
                            // ただし既存連絡先の新しい端末かもしれない名乗り(meta.sacct)が付いている場合は、
                            // 通知を出さずに有界枠(1 タグ 8 件・全体 64 件、既存会話は押し出さない)で一時保管し、
                            // 端末リスト検証後に会話へ移す。
                            let stranger_drop =
                                contact_hex.is_none() && resolved_hex.is_none() && !from_own_device;
                            const MAX_QUIET_HOLD_PER_TAG: usize = 8;
                            const MAX_QUIET_HOLD_TOTAL: usize = 64;
                            with_app_data(state, |d| {
                                let claims_existing_contact = meta
                                    .sacct
                                    .as_deref()
                                    .is_some_and(|a| d.contacts.iter().any(|c| c.account_hex == a));
                                if stranger_drop && !d.dm_open && !claims_existing_contact {
                                    return;
                                }
                                let quiet_hold =
                                    stranger_drop && !d.dm_open && claims_existing_contact;
                                // 同じ msg_id の二重記録はしない(冗長配送・再ポーリング)。
                                if !d.messages.iter().any(|m| m.id == id) {
                                    if quiet_hold {
                                        let tag_count = d
                                            .messages
                                            .iter()
                                            .filter(|m| m.peer_hex == peer_hex)
                                            .count();
                                        let unknown_total = d
                                            .messages
                                            .iter()
                                            .filter(|m| is_unknown_peer_tag(&m.peer_hex))
                                            .count();
                                        if tag_count >= MAX_QUIET_HOLD_PER_TAG
                                            || unknown_total >= MAX_QUIET_HOLD_TOTAL
                                        {
                                            return;
                                        }
                                        // 偽装した quiet_hold で正当な DM 履歴を押し出させない。
                                        if d.messages.len() >= MAX_MESSAGES {
                                            if let Some(pos) = d
                                                .messages
                                                .iter()
                                                .position(|m| is_unknown_peer_tag(&m.peer_hex))
                                            {
                                                d.messages.remove(pos);
                                            } else {
                                                return;
                                            }
                                        }
                                    }
                                    let peer_for_notif = peer_hex.clone();
                                    let msg_expired =
                                        extras::is_dm_expired(d, &peer_hex, at, now);
                                    d.messages.push(StoredMessage {
                                        id: id.clone(),
                                        peer_hex,
                                        from_me: false,
                                        body: body.clone(),
                                        at,
                                        atts: meta.atts.clone(),
                                        unsent: false,
                                    });
                                    // 会話ごとに 1 件の通知(新しい発言で更新する)。仮の印の
                                    // 相手はアカウントが確かめられていないので actor は空にする。
                                    // 受信時点で既に期限切れのメッセージは通知を残さない
                                    // (OS 通知にも出さない)。event_at は発言時刻。
                                    if !quiet_hold && !msg_expired {
                                        let nid = format!("dm:{peer_for_notif}");
                                        d.notifications.retain(|x| x.id != nid);
                                        social::push_notif(
                                            d,
                                            Notif {
                                                id: nid,
                                                kind: "dm".into(),
                                                actor_hex: if peer_for_notif.starts_with("unknown")
                                                {
                                                    String::new()
                                                } else {
                                                    peer_for_notif.clone()
                                                },
                                                post_key: String::new(),
                                                text: body.chars().take(40).collect(),
                                                at: now,
                                                event_at: at,
                                            },
                                        );
                                    }
                                    if d.messages.len() > MAX_MESSAGES {
                                        let drop = d.messages.len() - MAX_MESSAGES;
                                        d.messages.drain(..drop);
                                    }
                                    if !quiet_hold {
                                        new_count += 1;
                                    }
                                }
                            })?;
                        }
            Ok(())
        };

        // 封筒 ID は内容ハッシュで、同じメッセージが複数ノードに重複して置かれる。
        // ID ごとに最初の 1 件だけを処理し(重複コピーは同じ結果で一括 ack/defer)、
        // 復号上限・猶予回数も ID 単位で数える。
        let budget_priority = budget_priority_snapshot(state, now);
        let fetched_ids: Vec<Vec<[u8; 32]>> = fetched.iter().map(|f| f.ids.clone()).collect();
        let work = plan_envelope_work(&fetched_ids, &budget_priority);
        let mut processed = 0usize;
        for (fi, idx, id) in work {
            let f = &fetched[fi];
            let blob = &f.blobs[idx];
            let mut final_attempt = false;
            match deferred_envelope_action(state, id, now) {
                2 => {
                    // PendingFull で猶予した封筒の最低猶予時間が過ぎた。最後の 1 回だけ
                    // 復号を試み、それでも PendingFull なら (下のエラー処理で) 再復号せず
                    // ack してノードから消す。猶予中に空きができていれば回収できる。
                    clear_budget_deferred(state, id);
                    final_attempt = true;
                }
                1 => {
                    // 上限回数には達したが最低猶予時間内。復号せず未 ack のまま待つ。
                    clear_budget_deferred(state, id);
                    deferred_ids.insert(id);
                    continue;
                }
                _ => {}
            }
            if processed >= MAX_ENVELOPES_PER_POLL {
                // 1 poll の復号上限。未処理分は ack せず次回に回し、次回は優先的に
                // 処理する(新しい預け入れに割り込まれ続けない)。
                deferred_ids.insert(id);
                note_budget_deferred(state, id, now);
                deferred_by_cap = true;
                continue;
            }
            processed += 1;
            clear_budget_deferred(state, id);
            let outcome = with_same_client(state, gen, |c| {
                c.receive(blob, now).map_err(|e| {
                    if e.is_retryable() {
                        if final_attempt {
                            // 猶予後の最終試行でも PendingFull。保留記録を消して
                            // ack 対象にする(deferred_ids には入れない)。
                            forget_deferred_envelope(state, id);
                        } else {
                            deferred_ids.insert(id);
                            note_deferred_envelope(state, id, now);
                        }
                    }
                    format!("{e:?}")
                })
            });
            match outcome {
                Ok(events) => {
                    forget_deferred_envelope(state, id);
                    process_events(events)?;
                }
                Err(e) => {
                    if !e.contains("PendingFull") {
                        forget_deferred_envelope(state, id);
                    }
                    // リプレイ・重複は冗長配送では正常(黙って落とす)。
                    // UnknownSession は保留バッファに保持済みで ack するため
                    // 受信エラーとしては数えない。PendingFull(保持できず
                    // ack しない一時エラー)も次回の再取得で回復するため
                    // 利用者に見えるエラー数には加えない。
                    if !(e.contains("SessionReplay")
                        || e.contains("DuplicateMessage")
                        || e.contains("UnknownSession")
                        || e.contains("PendingFull"))
                    {
                        err_count += 1;
                    }
                }
            }
        }
        // 別経路で届いた初期メッセージ・前の欠落分によって復号できるようになった
        // 保留分を再試行し、復号できたものは通常受信と同じ経路で記録する。
        let retried = with_same_client(state, gen, |c| Ok(c.retry_pending(now)))?;
        let retried_any = !retried.is_empty();
        if retried_any {
            process_events(retried)?;
        }

        // 確かめる前の通知は待ち行列に入れて、受信内容と一緒に永続化する。
        let had_claims = !claims.is_empty();
        if had_claims {
            with_app_data(state, |d| extras::queue_claims(d, claims))?;
        }

        // 3. 復号後の状態を永続化する。エンベロープが 1 件も届いていない空ポーリングでは
        //    Vault 書き出しと ack を省く(1 件でも届いていれば §15.7 どおり永続化 → ack)。
        if has_envelopes || had_claims || retried_any {
            crate::persist_vault_locked(state)?;
        }
        }
    }

    // 4. 永続化できたので ack してノードから消す(鍵はロック下で導き、接続は並行して)。
    //    PendingFull で今回 ack を見送った分はノードに残し、次の poll で再復号せず ack する。
    //    1 poll の復号上限で処理しきれなかった分も ack せず次回に回す。
    if has_envelopes {
        let ack_targets: Vec<(&Fetched, Vec<[u8; 32]>)> = fetched
            .iter()
            .filter_map(|f| {
                let ids: Vec<[u8; 32]> = f
                    .ids
                    .iter()
                    .filter(|id| !deferred_ids.contains(*id))
                    .copied()
                    .collect();
                (!ids.is_empty()).then_some((f, ids))
            })
            .collect();
        let pending_acks = ack_targets.len();
        type AckJob<'a> = (
            &'a Fetched,
            Vec<[u8; 32]>,
            zeroize::Zeroizing<[u8; 32]>,
        );
        let acks: Vec<AckJob<'_>> =
            match with_same_client(state, gen, |client| {
                let master = client.account().device().mailbox_master();
                ack_targets
                    .iter()
                    .map(|(f, ids)| {
                        mailbox::derive_capability(
                            master,
                            f.addr.as_bytes(),
                            &f.mbox,
                            MailboxOp::Ack,
                        )
                        .map(|cap| (*f, ids.clone(), cap))
                        .map_err(|_| "capability".to_string())
                    })
                    .collect()
            }) {
                Ok(a) => a,
                Err(_) => {
                    // 鍵を導けなかった(ロック中・切替後など)。次の受信でまた取り、重複は読み飛ばされる。
                    err_count += pending_acks;
                    Vec::new()
                }
            };
        let acked = nodes::par_map(&acks, |(f, ids, ack_cap)| -> bool {
            (|| -> Result<(), String> {
                let mut conn = connect_node(state, &f.addr, route)?;
                let (ch, exp) = conn
                    .challenge()
                    .map_err(|_| "challenge failed".to_string())?;
                let proof = mailbox::prove(
                    ack_cap,
                    &f.mbox,
                    &mailbox::ProofRequest::Ack(ids),
                    &ch,
                    exp,
                );
                conn.ack(&f.mbox, ids, &proof, &ch, exp)
                    .map_err(|_| "ack failed".to_string())?;
                Ok(())
            })()
            .is_ok()
        });
        let ack_failed = acked.iter().any(|ok| !*ok);
        err_count += acked.iter().filter(|ok| !**ok).count();
        if ack_failed {
            // ack が失敗して封筒がノードに残るときは高速な連続 poll を促さない
            // (取得→復号→ack 失敗の繰り返しで Worker と Vault 書き出しを空回りさせない)。
            deferred_by_cap = false;
        }
        drop(acks);
    }

    if !same_session() {
        return Ok(PollResult {
            received: new_count,
            errors: err_count,
            read_receipts_advanced,
            notifications_changed: false,
            deferred_by_cap,
            history_purged: false,
        });
    }

    // 期限切れの「消えるメッセージ」を Vault から自動消去する。
    let history_purged = extras::purge_expired_messages_and_persist(
        state,
        state.session_gen.load(std::sync::atomic::Ordering::SeqCst),
    );

    // 5. グループからの退出の通知を処理する(自分が作成者のグループだけ)。
    for (g, a) in &leave_requests {
        let _ = groups::remove_member_core(state, g, a);
    }

    // フォロー・反応の通知を確かめて反映する(ノードへの問い合わせを伴う。待ち行列から
    // 1 回 MAX_FOLLOW_CHECKS 件ずつ)。
    if social::process_claims_with(state, force_claims) {
        read_receipts_advanced = true;
    }

    // 6. 招待されたグループへの自分のシード配布(重い発見を伴うので末尾で)。
    process_pending_seed_distributions(state);
    groups::process_pending_group_dissolves(state);

    // 6b. 端末登録済み・転送未配送のリンクを再送する(失敗しても受信結果は変えない)。
    devices::process_pending_link_transfers(state);

    // 7. 使い捨てプレキーが消費されていたら、補充してバンドルを出し直す(次の相手が
    //    消費済みのプレキーを選ばないように)。
    let _ = refresh_bundle_if_consumed(state);

    // 8. 間引き中に進んだ既読水位の trailing edge を送る。失敗しても受信結果は変えない。
    flush_pending_read_receipts(state);

    // 通知の変更世代が前回の通知(または直前のコマンド)から進んでいれば変化あり。
    // ポーリングの外(タイムライン同期など)で増えた分も、まだ知らせていなければ拾う。
    let notifications_changed = same_session() && take_notif_change(state, gen);
    Ok(PollResult {
        received: new_count,
        errors: err_count,
        read_receipts_advanced,
        notifications_changed,
        deferred_by_cap,
        history_purged,
    })
}

/// 使い捨てプレキーが減っていたら補充し、バンドルだけを全ノードに出し直す。
/// 永続化規律: 補充した秘密鍵を永続化してから公開する(公開した鍵の秘密を失わない)。
fn refresh_bundle_if_consumed(state: &AppState) -> Result<(), String> {
    // publish_lock/persist_lock は epoch の確定・dirty の記録・永続化の短い区間だけ
    // 保持する(ネットワーク送信中にロックを持ち越すと、他の公開・設定操作を全ノードの
    // 往復待ちで止めてしまう)。代わりに送信フェーズは publish_net で識別情報の公開と
    // 直列化し、確定した版の順に送る。別の公開が進行中ならこの回は見送り(次回の
    // ポーリングで再試行する。dirty は永続化済み)、ロック順は
    // publish_net → publish_lock → persist_lock。
    let Some(_publish_net) = try_lock_publish_net(state) else {
        return Ok(());
    };
    let own = own_node_addrs(state);
    let (gen, nodes, epoch, route) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (nodes, route, was_dirty, ready) = {
            let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
            (
                effective_nodes(&d, &own),
                NetRoute::from_data(&d),
                d.bundle_dirty,
                d.last_identity_publish != 0 && !d.device_revoked,
            )
        };
        // 公開前(相手がまだバンドルを取れない)・解除済みの端末では出さない。
        if !ready {
            return Ok(());
        }
        ensure_generation_locked(state, gen)?;
        let replenished = with_same_client(state, gen, |c| {
            c.ensure_prekey_stock(PREKEY_STOCK, PREKEY_STOCK)
                .map_err(|_| "prekey replenish failed".to_string())
        })?;
        // 前回の補充・公開が未完了なら、在庫が既に満杯でも公開をやり直す。
        if !replenished && !was_dirty {
            return Ok(());
        }
        let mut d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        if d.bundle_epoch == 0 && !replenished {
            return Ok(());
        }
        // 再公開(前回 dirty のまま・在庫補充なし)でも epoch を進める。
        // ノードの put_immutable は「同一バイト列のみ同版可・別バイト列は厳密に上位の
        // 版が必要」なので、時刻や鍵構成が変わった再発行が同版だと拒否される。
        d.bundle_epoch = d
            .bundle_epoch
            .checked_add(1)
            .ok_or_else(|| "bundle epoch overflow".to_string())?;
        // 公開が終わるまでは dirty のままにする(失敗時は次回ポーリングで再公開)。
        d.bundle_dirty = true;
        let epoch = d.bundle_epoch;
        drop(d);
        crate::persist_vault_locked(state)?;
        (gen, nodes, epoch, route)
    };
    // ここから先はロックを持たない(署名・接続・送信)。確定済みの epoch と、
    // 永続化済みのプレキーでのみバンドルを作る。
    let now = now();
    let expires = now + OBJECT_TTL_SECS;
    let (bundle_key, bundle_bytes) = with_same_client(state, gen, |c| {
        let b = c
            .issue_bundle(epoch, now, expires)
            .map_err(|_| "bundle publish failed".to_string())?;
        let bytes = b
            .encode()
            .map_err(|_| "bundle publish failed".to_string())?;
        let mut key = Vec::with_capacity(48);
        key.extend_from_slice(&c.account().account_id());
        key.extend_from_slice(&c.account().device().device_id());
        Ok((key, bytes))
    })?;
    let mut published = 0usize;
    for addr in &nodes {
        if let Ok(mut conn) = connect_node(state, addr, route) {
            if published == 0 && ensure_generation_current(state, gen).is_err() {
                break;
            }
            if conn
                .put_object(
                    kamelio_net::protocol::objkind::BUNDLE,
                    &bundle_key,
                    epoch,
                    &bundle_bytes,
                    expires,
                )
                .is_ok()
            {
                published += 1;
            }
        }
    }
    if published == 0 {
        return Err("bundle publish failed".into());
    }
    // 公開成功。この公開より後に補充・別の公開が進んでいなければ dirty を下ろす。
    if let Ok(_persist) = state.persist_lock.lock() {
        if ensure_generation_locked(state, gen).is_ok() {
            let _ = with_app_data(state, |d| {
                if d.bundle_epoch == epoch {
                    d.bundle_dirty = false;
                }
            })
            .and_then(|_| crate::persist_vault_locked(state));
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct MessageInfo {
    pub id: String,
    pub peer: String,
    pub from_me: bool,
    pub body: String,
    pub at: u64,
    pub atts: Vec<String>,
    /// 相手の既読水位がこの発言の at 以上(自分の発言だけ)。
    pub read: bool,
    /// 相手のどの配送先にも置けていない(自分の発言だけ)。
    pub unsent: bool,
}

#[tauri::command]
pub fn get_conversation(account_hex: String, state: tauri::State<AppState>) -> Vec<MessageInfo> {
    let target = account_hex.trim().to_ascii_lowercase();
    let now_ts = now();
    state
        .app_data
        .lock()
        .map(|d| {
            let wm = d
                .dm_read
                .iter()
                .find(|(p, _)| *p == target)
                .map(|(_, ts)| *ts)
                .unwrap_or(0);
            d.messages
                .iter()
                .filter(|m| m.peer_hex == target && !extras::is_dm_expired(&d, &m.peer_hex, m.at, now_ts))
                .map(|m| MessageInfo {
                    id: m.id.clone(),
                    peer: m.peer_hex.clone(),
                    from_me: m.from_me,
                    body: m.body.clone(),
                    at: m.at,
                    atts: m.atts.clone(),
                    read: m.from_me && wm >= m.at,
                    unsent: m.from_me && m.unsent,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 仮の印("unknown:...")で出していた DM 通知を、検証済みアカウントの通知へ統合する。
/// 統合した通知があったら `true`。
pub(crate) fn migrate_dm_notif(d: &mut AppData, tag: &str, account_hex: &str) -> bool {
    let old_id = format!("dm:{tag}");
    let new_id = format!("dm:{account_hex}");
    let Some(pos) = d.notifications.iter().position(|n| n.id == old_id) else {
        return false;
    };
    let mut old = d.notifications.remove(pos);
    if let Some(existing) = d.notifications.iter_mut().find(|n| n.id == new_id) {
        if old.at >= existing.at {
            existing.text = old.text;
            existing.at = old.at;
        }
        existing.actor_hex = account_hex.to_string();
    } else {
        old.id = new_id;
        old.actor_hex = account_hex.to_string();
        d.notifications.push(old);
    }
    social::bump_notif_rev(d);
    true
}

#[derive(Serialize)]
pub struct ConversationSummary {
    pub peer: String,
    pub name: String,
    pub avatar: String,
    pub last_body: String,
    pub last_at: u64,
    /// 開いていない間に届いた相手からの発言がある。
    pub unread: bool,
}

#[tauri::command]
pub fn list_conversations(state: tauri::State<AppState>) -> Vec<ConversationSummary> {
    let now_ts = now();
    state
        .app_data
        .lock()
        .map(|d| {
            // 1 パスで相手ごとの最新メッセージを集計する(O(N+M))。
            let mut latest: std::collections::HashMap<&str, &StoredMessage> =
                std::collections::HashMap::new();
            for m in &d.messages {
                if extras::is_dm_expired(&d, &m.peer_hex, m.at, now_ts) {
                    continue;
                }
                latest
                    .entry(m.peer_hex.as_str())
                    .and_modify(|cur| {
                        if m.at >= cur.at {
                            *cur = m;
                        }
                    })
                    .or_insert(m);
            }
            let summary_of = |peer: &str| -> (String, u64) {
                latest
                    .get(peer)
                    .map(|m| {
                        let b = if m.body.is_empty() && !m.atts.is_empty() {
                            "画像".to_string()
                        } else {
                            m.body.clone()
                        };
                        (b, m.at)
                    })
                    .unwrap_or_default()
            };
            let mut out: Vec<ConversationSummary> = Vec::new();
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            // ブロックした相手の会話は一覧に出さない。
            for c in d
                .contacts
                .iter()
                .filter(|c| !d.blocked.contains(&c.account_hex))
            {
                seen.insert(c.account_hex.as_str());
                let (last_body, last_at) = summary_of(&c.account_hex);
                out.push(ConversationSummary {
                    peer: c.account_hex.clone(),
                    name: c.display_name.clone(),
                    avatar: c.avatar.clone(),
                    last_body,
                    last_at,
                    unread: dm_has_unread(&d, &c.account_hex),
                });
            }
            // 連絡先でない相手(確かめた DM の送信者)の会話も出す。複数端末の解決が
            // 同じアカウントを指す場合は 1 件にまとめる。
            for x in d.sender_map.iter() {
                if d.blocked.contains(&x.account_hex) || !seen.insert(x.account_hex.as_str()) {
                    continue;
                }
                if !latest.contains_key(x.account_hex.as_str()) {
                    continue;
                }
                let (last_body, last_at) = summary_of(&x.account_hex);
                let name = if x.name.is_empty() {
                    format!("{}…", &x.account_hex[..8.min(x.account_hex.len())])
                } else {
                    x.name.clone()
                };
                out.push(ConversationSummary {
                    peer: x.account_hex.clone(),
                    name,
                    avatar: String::new(),
                    last_body,
                    last_at,
                    unread: dm_has_unread(&d, &x.account_hex),
                });
            }
            out.sort_by_key(|c| std::cmp::Reverse(c.last_at));
            out
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// 公開投稿
// ---------------------------------------------------------------------------

/// タイムラインを取得する: 自分と連絡先の公開投稿の新着だけをノードから取り、
/// 署名・端末の有効性・ハッシュ連鎖を検証して手元のキャッシュに足し、
/// キャッシュから新しい順に返す。
///
/// 著者・端末ごとの同期位置(FeedCursor)を Vault に保存するので、取得するのは
/// 前回の続き(新着)だけ。初めての著者は最新から少し遡った位置から始める
/// (過去の全履歴をたどらない)。
#[tauri::command(async)]
pub fn fetch_timeline(
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<Vec<PostInfo>, String> {
    let gen = current_session_gen(&state);
    let out = fetch_timeline_core(&state);
    // タイムライン同期で反応通知が増えたらフロントへ即座に知らせる。
    emit_notif_change(&app, &state, gen);
    out
}

/// ネットワーク同期を行わずに手元キャッシュからタイムラインを即座に返す(Stale-While-Revalidate 用)。
#[tauri::command(async)]
pub fn get_cached_timeline(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    social::timeline_view(&state, &self_hex)
}

pub(crate) fn fetch_timeline_core(state: &AppState) -> Result<Vec<PostInfo>, String> {
    let own = own_node_addrs(state);
    // 開始時のアカウントを覚える(同期の途中で切り替わったら、結果を別アカウントの
    // Vault に混ぜない)。世代・自分の ID・アプリデータは差し替えと同じロックの下で読む。
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (self_hex, own_dev_hex) = with_client(state, |c| {
        Ok((
            hex_encode(&c.account().account_id()),
            hex_encode(&c.account().device().device_id()),
        ))
    })?;
    let (nodes, mut authors, cursors, route) = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let mut a: Vec<String> = d
            .contacts
            .iter()
            .filter(|c| c.follow)
            .map(|c| c.account_hex.clone())
            .chain(extras::list_members(&d))
            .filter(|h| !d.blocked.contains(h))
            .collect();
        a.sort();
        a.dedup();
        (
            search_nodes(&d, &own),
            a,
            d.feed_cursors.clone(),
            NetRoute::from_data(&d),
        )
    };
    drop(_persist);
    if !authors.contains(&self_hex) {
        authors.push(self_hex.clone());
    }
    let now = now();
    // 連絡先のプロフィール(表示名・アバター)は数分ごとにだけ取り直す。
    let want_profiles = now
        .saturating_sub(LAST_PROFILE_SYNC.load(std::sync::atomic::Ordering::SeqCst))
        >= PROFILE_SYNC_SECS;
    if want_profiles {
        LAST_PROFILE_SYNC.store(now, std::sync::atomic::Ordering::SeqCst);
    }
    if !nodes.is_empty() {
        // 往復を著者・端末をまたいで束ねたフェーズ化同期(engine/timeline.rs)。
        // バッチ非対応の古いノードには中で従来の経路に落ちる。
        let results: Vec<AuthorSync> = timeline::sync_round(
            state,
            gen,
            &nodes,
            &authors,
            &cursors,
            now,
            want_profiles,
            &self_hex,
            route,
        );
        // 同期の結果を手元に反映する(変化があったときだけ永続化する)。開始後に
        // アカウントが切り替わっていたら、結果は捨てる。
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let mut changed = false;
        with_app_data(state, |d| {
            let mut new_posts: Vec<CachedPost> = Vec::new();
            for r in results.iter() {
                // 端末リストを取れた著者は、リストから外れた端末(・期限切れのリスト)の
                // 投稿を手元のキャッシュからも消す。ただし引退済み端末の許可連番未満の
                // 過去投稿は残す。ModFlag は現役端末のみを有効とする。
                if let Some(post_valid) = &r.post_valid_devices {
                    let before = d.timeline.len() + d.feed_cursors.len();
                    let keep_own_device = !d.device_revoked;
                    d.timeline.retain(|p| {
                        p.author_hex != r.author_hex
                            || (keep_own_device
                                && p.author_hex == self_hex
                                && p.device_hex == own_dev_hex)
                            || post_valid.get(&p.device_hex).is_some_and(|max_ex| {
                                max_ex.is_none_or(|m| p.device_sequence < m)
                            })
                    });
                    // 外れた端末の同期位置も捨てる(再び加わったら最初から同期し直す)。
                    d.feed_cursors
                        .retain(|c| c.author_hex != r.author_hex || post_valid.contains_key(&c.device_hex));
                    changed |= d.timeline.len() + d.feed_cursors.len() != before;
                }
                if let Some(valid) = &r.valid_devices {
                    // 端末が外れると、その端末が過去に出した ModFlag も集計しない。
                    // 不変オブジェクト自体はノードに残るが、信頼する端末リストに
                    // 載らない署名は新しいものと同じく無効として扱う。
                    let flags_before = d.mod_flags.len();
                    d.mod_flags
                        .retain(|f| f.author_hex != r.author_hex || valid.contains(&f.device_hex));
                    changed |= d.mod_flags.len() != flags_before;
                }
                // 連絡先の端末リストを同期で確かめた最新のものに更新する。
                // 更新しないと、相手の新しい端末からの通知がいつまでも未信頼の
                // 小さい枠に落ち、逆に失効した端末が信頼の枠を使い続けられる。
                // entries は署名と巻き戻しの検査を通った最新のリスト。
                // valid_devices が Some なら検証済みのリストがある(空を含む)。
                // 全端末が失効した場合も反映しないと、失効済みの端末が信頼の枠を
                // 使い続ける。上限はプロトコルの端末数に揃える(検証鍵は 1 件
                // 数 KiB あるので、大きな上限は転送データを圧迫する)。
                if r.author_hex == self_hex {
                    if let (Some(version), Some(_)) = (r.device_list_version, &r.valid_devices) {
                        let listed = r
                            .entries
                            .iter()
                            .any(|e| hex_encode(&e.device_id) == own_dev_hex);
                        if !listed
                            && devices::self_revoked_by_listing(d, version)
                            && !d.device_revoked
                        {
                            d.device_revoked = true;
                            changed = true;
                        }
                    }
                }
                if r.valid_devices.is_some() {
                    if let Some(c) = d
                        .contacts
                        .iter_mut()
                        .find(|c| c.account_hex == r.author_hex)
                    {
                        let fresh: Vec<ContactDevice> = r
                            .entries
                            .iter()
                            .take(MAX_CONTACT_DEVICES)
                            .map(|e| ContactDevice {
                                device_id_hex: hex_encode(&e.device_id),
                                vk_hex: hex_encode(&e.verify_key),
                            })
                            .collect();
                        if c.devices != fresh {
                            c.devices = fresh;
                            changed = true;
                        }
                    }
                }
                for c in &r.cursors {
                    match d
                        .feed_cursors
                        .iter_mut()
                        .find(|x| x.author_hex == c.author_hex && x.device_hex == c.device_hex)
                    {
                        // 並行した取得同士では、より先へ進んだ方だけを採る。分岐の印は
                        // 消さない(古い結果で分岐を見逃した状態に戻さない)。
                        Some(x) if !cursor_supersedes(x, c) => {}
                        Some(x) => {
                            *x = c.clone();
                            changed = true;
                        }
                        None => {
                            d.feed_cursors.push(c.clone());
                            changed = true;
                        }
                    }
                }
                for p in &r.posts {
                    // post_id は投稿者が自由に決められる値なので、他人の post_id を
                    // 写した投稿で重複排除をすり抜けさせない。同一性は
                    // (著者, 端末, post_id) で見る(連番の位置は同一視する)。
                    // 削除が記録済みの投稿は連鎖に残っていても再投入しない
                    // (記録が消えない限り取消し済みの票は復活しない)。
                    let pid = social::cached_identity_pub(p);
                    if !social::is_inbound_deleted(d, &pid)
                        && !d.timeline.iter().any(|x| {
                            x.author_hex == p.author_hex && x.device_hex == p.device_hex && x.id == p.id
                        })
                    {
                        let mut p = p.clone();
                        // 投稿時刻は投稿者が決める値なので、未来の日付で枠を占有させない。
                        p.at = p.at.min(now.saturating_add(MAX_CLOCK_SKEW_SECS));
                        // 連鎖に載った削除も記録する(削除の投稿がキャッシュから
                        // 押し出されても取消しが巻き戻らないように)。
                        let del = social::author_valid_delete_targets_pub(&p);
                        if !del.is_empty() {
                            social::record_deletions_pub(d, &del);
                        }
                        new_posts.push(p.clone());
                        d.timeline.push(p);
                        // 投稿の追加で必ず変更あり(削除の記録の変更もここに含まれる)。
                        changed = true;
                    }
                }
                for f in &r.mod_flags {
                    if !d.mod_flags.iter().any(|x| x.key == f.key) {
                        d.mod_flags.push(f.clone());
                        changed = true;
                    }
                }
                // 自分の端末リストに載っている別端末(別の端末がリンクしたもの)を覚える
                // (その端末から届く、自分が送ったメッセージの写しを見分けるため)。
                if r.author_hex == self_hex {
                    for e in &r.entries {
                        let h = hex_encode(&e.device_id);
                        if h != own_dev_hex
                            && !d.revoked_devices.contains(&h)
                            && !d.own_devices.iter().any(|o| o.device_hex == h)
                            && d.own_devices.len() + 1 < kamelio_client::social::MAX_LINKED_DEVICES
                        {
                            d.own_devices.push(devices::own_of(e, now));
                            changed = true;
                        }
                    }
                }
                // 連絡先の表示名・自己紹介・アバターを最新のプロフィールに合わせる。
                // 署名済みの版が保存済みより新しいときだけ採用する(古い版を
                // 返すノードによる表示の巻き戻しを防ぐ)。
                if let Some((name, bio, avatar, version)) = &r.profile {
                    if let Some(c) = d
                        .contacts
                        .iter_mut()
                        .find(|c| c.account_hex == r.author_hex)
                    {
                        if *version > c.profile_version {
                            c.profile_version = *version;
                            changed = true;
                            if !name.is_empty() && c.display_name != *name {
                                c.display_name = name.clone();
                            }
                            if c.bio != *bio || c.avatar != *avatar {
                                c.bio = bio.clone();
                                c.avatar = avatar.clone();
                            }
                        }
                    }
                }
            }
            // 自分の投稿への反応(いいね・返信・リポスト)を通知にする。
            social::notify_from_posts(d, &self_hex, &new_posts);
            // 別の端末で削除した自分の投稿を、手元の削除の記録にも入れる。
            changed |= extras::record_own_deletions(d, &self_hex, &new_posts);
            // 自分の投稿(リンク済みの他端末の分を含む)から反応の操作をマージし、
            // いいね・リポストの状態を端末の間で収束させる。新しい投稿が無い同期でも
            // 行う(キャッシュ済みの投稿からの初回の取り込みがある)。
            changed |= social::merge_own_reaction_ops(d, &self_hex);
            if changed {
                // 表示しない著者(ブロック・フォローしていない)の分で枠を使わない。
                let keep: std::collections::HashSet<String> = d
                    .contacts
                    .iter()
                    .filter(|c| c.follow)
                    .map(|c| c.account_hex.clone())
                    .chain(extras::list_members(d))
                    .chain(std::iter::once(self_hex.clone()))
                    .filter(|h| !d.blocked.contains(h))
                    .collect();
                d.timeline.retain(|p| keep.contains(&p.author_hex));
                trim_timeline(&mut d.timeline, &self_hex);
                // フォローを外した著者のフラグは信頼集合から外れるので保持しない。
                // アカウントごと・全体の両方で有界化し、新しいものを残す。
                let trusted: std::collections::HashSet<String> = d
                    .contacts
                    .iter()
                    .filter(|c| c.follow)
                    .map(|c| c.account_hex.clone())
                    .collect();
                d.mod_flags.retain(|f| trusted.contains(&f.author_hex));
                d.mod_flags.sort_by_key(|f| (f.author_hex.clone(), std::cmp::Reverse(f.created_at)));
                let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
                d.mod_flags.retain(|f| {
                    let n = counts.entry(f.author_hex.clone()).or_insert(0);
                    *n += 1;
                    *n <= MAX_STORED_MOD_FLAGS_PER_ACCOUNT
                });
                d.mod_flags.sort_by_key(|f| std::cmp::Reverse(f.created_at));
                d.mod_flags.truncate(MAX_STORED_MOD_FLAGS);
                // 表示しない著者の同期位置は捨ててから、上限で古い方を落とす。
                d.feed_cursors.retain(|c| keep.contains(&c.author_hex));
                if d.feed_cursors.len() > MAX_FEED_CURSORS {
                    let drop = d.feed_cursors.len() - MAX_FEED_CURSORS;
                    d.feed_cursors.drain(..drop);
                }
            }
        })?;
        if changed {
            let _ = crate::persist_vault_locked(state);
        }
    }
    moderation::sync_subscribed_mod_lists_maybe(state);
    social::timeline_view(state, &self_hex)
}

/// 連絡先のプロフィールを最後に取り直した時刻。
static LAST_PROFILE_SYNC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// 連絡先のプロフィールを取り直す間隔(秒)。
const PROFILE_SYNC_SECS: u64 = 600;

/// 新しい同期結果 `c` が、保存済みの `x` より進んでいるか。
fn cursor_supersedes(x: &FeedCursor, c: &FeedCursor) -> bool {
    // 分岐を確かめてのやり直し(未起点・位置 0・最奥からの探索)は、確かめたときの
    // 位置より新しい情報なので必ず採る。位置の比較だけだとやり直しが常に負けて
    // Vault に残らず、分岐の手前で永久に止まってしまう。逆向き(やり直しから再び
    // 起点が決まったもの)は位置が進むのでこのままの比較で正しく勝つ。
    // broken は恒久には残さない(読み込み時にやり直しに戻る)ので特別扱いしない。
    let fresh = |v: &FeedCursor| v.unanchored && v.next_key == 0 && v.search_below == u64::MAX;
    if fresh(c) && !fresh(x) {
        return true;
    }
    if c.next_key != x.next_key {
        return c.next_key > x.next_key;
    }
    // 同じ位置: 起点探しがより下まで進んだ(0 = 済み を最も進んだとみなす)、
    // または起点が決まった。
    let depth = |v: &FeedCursor| {
        if v.search_below == 0 {
            0
        } else {
            v.search_below
        }
    };
    (x.unanchored && !c.unanchored) || (depth(c) < depth(x))
}

/// 投稿時刻として受け入れる未来方向のずれの上限。
const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// 初めて見る著者・端末で、最新から遡って取り込む件数。
const INITIAL_BACKFILL: usize = 30;
/// 1 回の同期で 1 端末から取り込む上限(残りは次の同期で続ける)。
const MAX_SYNC_PER_DEVICE: usize = 100;
/// 1 回の同期で 1 端末について取得・検証を試す上限(第三者がキーに置いたごみで
/// 取得を延々と続けさせない)。
const MAX_VERIFY_ATTEMPTS: usize = 300;
/// 1 回の同期で、本物でないキーの取得に費やす上限(同期位置より先)。
const MAX_FAILED_FETCHES: usize = 16;
/// 連鎖の欠落を新しい投稿でリベースして越える前に、配布の遅れを待つ時間。
/// 著者側は最長 7 日(PENDING_POST_SECS)まで配置をやり直すが、実際の遅れは
/// 分〜時間オーダーなので 1 日あればほぼすべて埋まる。永久の欠落(期限切れ・
/// 配置断念)でも停滞はこの時間で頭打ちになる。
const REBASE_WAIT_FRESH_SECS: u64 = 86400;
/// 初回の同期で最新を探すために一覧をたどるページ数の上限(1 ページ最大 512 件)。
const MAX_LIST_PAGES: usize = 20;
/// 一覧の 1 ページの最大件数(ノードと同じ上限。ずれるとページングが
/// 途中で止まるので、自前の値ではなくノード側の定数を使う)。
const LIST_PAGE: usize = kamelio_delivery::objects::MAX_LIST_RESULTS;

/// 1 人の著者の同期結果。
pub(crate) struct AuthorSync {
    author_hex: String,
    cursors: Vec<FeedCursor>,
    posts: Vec<CachedPost>,
    /// 端末リストを取得できたときの、有効な現役端末(16 進)。期限切れなら空。
    /// 取得できなかったら None(手元のキャッシュはそのまま)。
    valid_devices: Option<Vec<String>>,
    /// 公開投稿の表示を許す端末(現役は None、引退済みは Some(max_sequence_exclusive))。
    post_valid_devices: Option<std::collections::HashMap<String, Option<u64>>>,
    /// 端末リストの版(検証済みのリストを取得できたときだけ)。
    device_list_version: Option<u64>,
    /// プロフィール(表示名・自己紹介・アバター参照, 版)。取りに行かなかったら None。
    profile: Option<(String, String, String, u64)>,
    /// 期限内の端末リストの項目(自分のアカウントなら、リンク済みの別端末を知るのに使う)。
    entries: Vec<kamelio_core::objects::DeviceListEntry>,
    /// この同期で署名検証に通った ModFlag。
    mod_flags: Vec<StoredModFlag>,
}

/// 次の投稿をどう扱うか(ハッシュ連鎖の判定)。
#[derive(Debug, PartialEq)]
enum ChainStep {
    /// 連鎖が続いている(または起点として受け入れる)。
    Accept,
    /// 間の投稿が欠けている(期限切れなど)。この投稿を新しい起点として受け入れる。
    Rebase,
    /// 受理済みより前の連番(第三者による古い投稿の再掲など)。読み飛ばす。
    Skip,
    /// 期待どおりの連番なのに直前のハッシュが違う(端末自身が二重に署名した分岐)。
    /// この端末の同期を止める。端末鍵が無いと作れないので、第三者には起こせない。
    Fork,
}

/// 投稿キーの取得結果(連鎖を進める材料)。
#[derive(Clone)]
pub(crate) enum FeedItem {
    /// 署名・著者・端末の検査に通った投稿。
    Post(Box<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>>),
    /// 削除の印(ノードが著者の削除参照を確かめたうえでしか置けない恒久な欠落)。
    /// 配布途中の投稿ではないのでリベースを待つ必要がなく、取得予算も消費しない。
    Deleted,
    /// 確かめたうえで本物が無い(ごみ・別位置への再掲・まだ配置されていない)。
    /// 配布途中の可能性があるので、リベースの待機対象として数える。
    Hole,
}

fn chain_step(cur: &FeedCursor, p: &kamelio_core::objects::PublicPost) -> ChainStep {
    if cur.unanchored {
        return ChainStep::Accept;
    }
    if p.device_sequence < cur.next_seq {
        return ChainStep::Skip;
    }
    if p.device_sequence == cur.next_seq {
        return if p.previous_hash == cur.last_hash {
            ChainStep::Accept
        } else {
            ChainStep::Fork
        };
    }
    ChainStep::Rebase
}

/// 投稿がそのキーに置かれるべきものか(キーの連番 = device_sequence + 1(アプリ)
/// または device_sequence(CLI))。違う場所に置かれた本物の投稿(再掲)は使わない。
fn key_matches(key: u64, p: &kamelio_core::objects::PublicPost) -> bool {
    key == p.device_sequence || key == p.device_sequence.saturating_add(1)
}

/// 候補のキー(昇順、`cur.next_key` 以上)を順に取り、ハッシュ連鎖を確かめながら
/// 受理する。`get(key)` はそのキーの取得結果を返す
/// (Post = 検証に通った投稿、Deleted = 削除の印で恒久な欠落、Hole = 確かめたうえで
/// 本物が無い → 飛ばす、Err = 確かめられない → 止める)。
/// 戻り値は受理した投稿とそのキー連番。
fn advance_feed(
    cur: &mut FeedCursor,
    candidates: &[u64],
    max_accept: usize,
    mut get: impl FnMut(u64) -> Result<FeedItem, ()>,
) -> Vec<(u64, kamelio_core::objects::PublicPost)> {
    let mut out = Vec::new();
    // 本物でないキー(ごみ・再掲)に費やす取得の上限。同期位置より先のごみは毎回
    // 一覧に載るので、上限が無いと更新のたびに大量の往復をさせられる。
    let mut failures = 0usize;
    // 現在の欠落区間(受理した投稿と受理した投稿の間)で、削除の印が確かめられたキー数。
    // 欠落がすべて印で説明できるときは配布途中の投稿が無いので、リベースを待たない。
    let mut deleted_in_gap = 0u64;
    // 一覧は複数ノードの和集合なので同じキーが重複しうる。重複を二重に数えると
    // 印の数が欠落区間を上回り、未配置のキーが残る新しい欠落を誤って越えうる
    // (・ごみキーで予算を二重消費する)ので、直前に処理したキーと同じものは飛ばす。
    let mut last_seen: Option<u64> = None;
    for &key in candidates {
        if out.len() >= max_accept || failures >= MAX_FAILED_FETCHES {
            break;
        }
        if key < cur.next_key || last_seen == Some(key) {
            continue;
        }
        last_seen = Some(key);
        let obj = match get(key) {
            Ok(FeedItem::Post(o)) => o,
            Ok(FeedItem::Deleted) => {
                // 恒久な欠落(著者の削除)。本物が遅れて届くことはないので、ごみと違って
                // 取得予算を消費しない。位置は本物の投稿だけが進める。
                deleted_in_gap += 1;
                continue;
            }
            Ok(FeedItem::Hole) => {
                failures += 1;
                continue;
            }
            // 通信の失敗で確かめられない。欠落として飛ばすと、その投稿を永久に取り
            // こぼす(後続の投稿で起点をやり直してしまう)ので、ここで止めて次回に回す。
            Err(()) => break,
        };
        if !key_matches(key, &obj.payload) {
            failures += 1;
            continue;
        }
        let step = chain_step(cur, &obj.payload);
        match step {
            ChainStep::Skip => {
                failures += 1;
                continue;
            }
            ChainStep::Fork => {
                // 分岐(同じ連番で直前のハッシュが違う = 端末の二重署名)を確かめても
                // 恒久には止めず、新しい端末と同じく最新から起点をやり直す。
                // 分岐は vault の複製や巻き戻しで起き、恒久に止めるとフォロワーの
                // タイムラインからその端末が消えたままになる(利用者に分かる表示もない)。
                // 連鎖の連続性はここで失うが、著者は削除でいつでも内容を隠せるので
                // 連続性の担保はもともと限定的で、可用性を優先する。やり直しの費用は
                // 1 回の起点走査(上限あり)で頭打ちになり、重複取り込みは投稿 ID で
                // 重複排除される。第三者には端末鍵が無いと起こせないことに変わりはない。
                *cur = FeedCursor {
                    author_hex: cur.author_hex.clone(),
                    device_hex: cur.device_hex.clone(),
                    next_key: 0,
                    last_hash: [0; 32],
                    next_seq: 0,
                    unanchored: true,
                    broken: false,
                    search_below: u64::MAX,
                };
                break;
            }
            ChainStep::Accept | ChainStep::Rebase => {
                // リベース(間の投稿が欠けている)を新しい投稿で行うときは待つ。
                // 著者側の配布は投稿ごとに独立で順序の保証がなく(1 件が置けなくても
                // 後ろを配る)、複数ノードにまたがる部分配置でも一時的な欠落が見える。
                // 新しいうちに欠落を越えると、遅れて置かれた間の投稿は二度と読めず
                // (カーソルは戻らない)、反応の端末間収束がそこで永久に失われる。
                // 新しいうちは欠落を配布途中とみなし、この端末の取り込みをここで止めて
                // 次回に回す。期限切れ(ノードの保管期限)や配布断念(7 日)で確実に永久な欠落だけを
                // 越える。永久の欠落でも停滞はこの時間で頭打ちになり、他の端末の
                // 取り込みは止まらない。
                //
                // ただし欠落区間のキーがすべて削除の印なら、欠けた投稿は著者が消した
                // もので配布途中ではない(印が無いキー — 未配置・ごみ — が 1 つでも残る
                // なら配布途中の可能性があるので待つ)。削除の多い連鎖で待機が連鎖し、
                // タイムラインが何日も止まるのを防ぐ。
                if step == ChainStep::Rebase {
                    let gap = key.saturating_sub(cur.next_key);
                    let uncertain = gap.saturating_sub(deleted_in_gap);
                    let fresh = now().saturating_sub(obj.payload.created_at)
                        < REBASE_WAIT_FRESH_SECS
                        || obj.payload.created_at > now();
                    if fresh && uncertain > 0 {
                        break;
                    }
                }
                let Ok(envelope) = obj.encode_envelope() else {
                    break;
                };
                cur.last_hash = kamelio_client::feed::post_hash(&envelope);
                cur.next_seq = obj.payload.device_sequence.saturating_add(1);
                cur.next_key = key.saturating_add(1);
                cur.unanchored = false;
                deleted_in_gap = 0;
                out.push((key, obj.payload));
            }
        }
    }
    out
}

/// ノードごとの接続(必要になったときに張り、失敗したらその回は使わない)。
pub(crate) struct NodeConns<'a> {
    state: &'a AppState,
    /// 操作開始時のアカウント世代。健康記録を切替後の別 Vault に書かない。
    gen: u64,
    addrs: &'a [String],
    /// この回の接続経路(操作開始時のスナップショット)。
    route: NetRoute,
    conns: Vec<Option<BoxedNodeClient>>,
    /// この回は使わない(接続できなかった、または途中で切れた)。
    dead: Vec<bool>,
    /// 途中で切れた(一部の取得の結果が分からない)。接続すらできなかったノードとは
    /// 区別する — ずっと落ちているノードのせいで同期が止まり続けないように。
    dropped: Vec<bool>,
    /// この回で応答を得たノード(健康記録への Answered はノードごとに 1 回だけ書く)。
    answered: Vec<bool>,
    /// バッチ取得を知らない古いノード(1 件ずつの取得に落とす)。
    legacy: Vec<bool>,
    /// この回の処理で端末リストを確かめられなかった (アカウント, 送信端末鍵)。
    /// 同じ通知行列の中で同じ相手を何度も問い合わせない。
    failed_senders: std::collections::HashSet<([u8; 32], String)>,
    /// この回で `get` が呼ばれた回数。クレームごとに処理前後で比べ、
    /// そのクレームが実際に通信を試みたか(キャッシュ・メモだけで判定していないか)を見る。
    connect_attempt_count: u64,
    /// 任意の時間予算の期限(`platform::monotonic_ms()` 基準)。設定されていると期限切れ後の
    /// 取得は新たな通信をせず `incomplete` を返す(運営者バッジ照会が単一 Worker を
    /// 長時間占有しないようにするため)。
    budget_deadline_ms: Option<u64>,
}

/// fetch_objects_verified の検証述語(キー・本文 → 検証に通ったら値)。
type VerifyFn<'a, T> = &'a dyn Fn(&[u8], &[u8]) -> Option<T>;
/// fetch_objects_verified_best で候補同士を比べる述語(新しい方が真)。
type BetterFn<'a, T> = &'a dyn Fn(&T, &T) -> bool;

impl<'a> NodeConns<'a> {
    fn new(state: &'a AppState, addrs: &'a [String], route: NetRoute) -> Self {
        NodeConns {
            state,
            gen: state.session_gen.load(std::sync::atomic::Ordering::SeqCst),
            addrs,
            route,
            conns: addrs.iter().map(|_| None).collect(),
            dead: addrs.iter().map(|_| false).collect(),
            dropped: addrs.iter().map(|_| false).collect(),
            answered: addrs.iter().map(|_| false).collect(),
            legacy: addrs.iter().map(|_| false).collect(),
            failed_senders: std::collections::HashSet::new(),
            connect_attempt_count: 0,
            budget_deadline_ms: None,
        }
    }

    #[cfg(kamelio_web)]
    fn with_budget_ms(mut self, ms: u64) -> Self {
        self.budget_deadline_ms =
            Some(crate::platform::monotonic_ms().saturating_add(ms));
        self
    }

    fn budget_exhausted(&self) -> bool {
        self.budget_deadline_ms
            .is_some_and(|until| crate::platform::monotonic_ms() >= until)
    }

    fn get(&mut self, i: usize) -> Option<&mut BoxedNodeClient> {
        self.connect_attempt_count = self.connect_attempt_count.saturating_add(1);
        if self.dead[i] {
            return None;
        }
        if self.conns[i].is_none() {
            // 健康記録は下の mark_answered / mark_error が世代確認つきで行う。
            match connect_node_with_health(self.state, &self.addrs[i], self.route, false, false) {
                Ok(c) => self.conns[i] = Some(c),
                Err(_) => {
                    self.dead[i] = true;
                    return None;
                }
            }
        }
        self.conns[i].as_mut()
    }

    /// この回の途中で切れたノードがあるか(以後の取得はそのノードを当たれない)。
    fn interrupted(&self) -> bool {
        self.dropped.iter().any(|d| *d)
    }

    /// 接続を試みたノードがすべて接続できなかった(ネットワーク不通など)。
    fn all_dead(&self) -> bool {
        !self.addrs.is_empty() && self.dead.iter().all(|d| *d)
    }

    /// この回で `get` が呼ばれた回数(クレームごとの前後差分で通信試行の有無を見る)。
    fn connect_attempts(&self) -> u64 {
        self.connect_attempt_count
    }

    fn mark_failed(&mut self, i: usize) {
        self.mark_error(i, None);
    }

    /// 接続が切れたノードの処理(この回では張り直さない)と、原因エラーに応じた健康記録。
    /// 中継経路の一時的な混雑や拒否をノード本体の「応答なし(hung)」と混同しない。
    fn mark_error(&mut self, i: usize, err: Option<&kamelio_net::client::NetError>) {
        // 接続が切れた。この回の残りでは張り直さない(Tor の待ちを繰り返さない)。
        self.conns[i] = None;
        self.dead[i] = true;
        self.dropped[i] = true;
        // ブラウザ版は接続が遅延評価で、ゲートウェイ中継のタイムアウトも
        // ここで初めて分かる。失敗をノードの健康記録にも残し、次の回から
        // バックオフで間引く(残さないと同じ停止ノードを毎回待ち続ける)。
        let ev = match err {
            Some(e) => nodes::net_error_event(e),
            None => Some(nodes::Event::NoAnswer),
        };
        if let (Some(ev), Some(addr)) = (ev, self.addrs.get(i)) {
            if self.state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == self.gen {
                nodes::record(self.state, addr, ev);
            }
        }
    }

    /// ノードから応答があったことを健康記録に残す(この回の最初の 1 回だけ)。
    /// 接続できたこと(`Connected`)だけでは `hung` の印を消さないため、応答で
    /// 失敗数を戻す。これが無いと一度 `NoAnswer` になったノードは、以後成功しても
    /// 失敗数が積み上がり続け、孤立した失敗のたびにバックオフが延びてしまう。
    fn mark_answered(&mut self, i: usize) {
        if self.answered.get(i).copied().unwrap_or(true) {
            return;
        }
        self.answered[i] = true;
        if let Some(addr) = self.addrs.get(i) {
            if self.state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == self.gen {
                nodes::record(self.state, addr, nodes::Event::Answered);
            }
        }
    }

    /// 投稿キーの内容を、検証できるものが見つかるまでノードを順に当たって得る。
    /// 戻り値: Ok(Some) = 見つかった、Ok(None) = 応答したノードのどれにも本物が無い、
    /// Err(()) = 確かめられなかった(応答したノードが無い、またはこの回の途中で切れた
    /// ノードがある — そこにだけ在ったかもしれないので欠落と決めつけない)。最初から
    /// 接続できないノードは数えない(ずっと落ちているノードで同期を止めない)。
    fn fetch_post(
        &mut self,
        key: &[u8],
        check: &dyn Fn(
            &[u8],
        ) -> Option<
            kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>,
        >,
    ) -> Result<Option<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>>, ()>
    {
        let mut answered = false;
        let mut failed = false;
        for i in 0..self.addrs.len() {
            let Some(c) = self.get(i) else {
                failed |= self.dropped[i];
                continue;
            };
            match c.get_object(kamelio_net::protocol::objkind::POST, key) {
                Ok(Some((_v, bytes))) => {
                    self.mark_answered(i);
                    answered = true;
                    if let Some(obj) = check(&bytes) {
                        return Ok(Some(obj));
                    }
                }
                Ok(None) | Err(kamelio_net::client::NetError::NodeError(_)) => {
                    self.mark_answered(i);
                    answered = true;
                }
                Err(e) => {
                    self.mark_error(i, Some(&e));
                    failed = true;
                }
            }
        }
        if failed || !answered {
            Err(())
        } else {
            Ok(None)
        }
    }

    /// 投稿 1 件を削除の印まで区別して取る(連鎖の窓の外の末端用)。
    /// あるノードに印があっても、別のノードに本物が残っているかもしれないので
    /// 全部当たってから印に倒す(版の競合で一時的に食い違うことがある)。
    fn fetch_post_item(
        &mut self,
        key: &[u8],
        check: &dyn Fn(
            &[u8],
        ) -> Option<
            kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>,
        >,
    ) -> Result<FeedItem, ()> {
        let mut answered = false;
        let mut failed = false;
        let mut tombstone = false;
        for i in 0..self.addrs.len() {
            let Some(c) = self.get(i) else {
                failed |= self.dropped[i];
                continue;
            };
            match c.get_object(kamelio_net::protocol::objkind::POST, key) {
                Ok(Some((_v, bytes))) => {
                    self.mark_answered(i);
                    answered = true;
                    if bytes.as_slice() == extras::DELETED_MARKER {
                        tombstone = true;
                    } else if let Some(obj) = check(&bytes) {
                        return Ok(FeedItem::Post(Box::new(obj)));
                    }
                }
                Ok(None) | Err(kamelio_net::client::NetError::NodeError(_)) => {
                    self.mark_answered(i);
                    answered = true;
                }
                Err(e) => {
                    self.mark_error(i, Some(&e));
                    failed = true;
                }
            }
        }
        if failed || !answered {
            Err(())
        } else if tombstone {
            Ok(FeedItem::Deleted)
        } else {
            Ok(FeedItem::Hole)
        }
    }

    /// オブジェクトを一括取得し、検証に通ったものだけを返す。
    /// 戻り値: (キー → 検証済みの値), 確かめられなかったキーがあるか
    /// (応答したノードが無い・途中で切れたノードがある)。
    ///
    /// キーは内容アドレスとは限らず誰でも置けるので、あるノードの内容が検証に
    /// 落ちても次のノードを当たる(検証に通るものが見つかるまで)。バッチに対応した
    /// ノードでは 1 往復でまとめて取る。バッチを知らない古いノードはその場で
    /// 1 件ずつの取得に落とし、この NodeConns の中では以後そう扱う。
    fn fetch_objects_verified<T>(
        &mut self,
        kind: u64,
        keys: &[Vec<u8>],
        verify: VerifyFn<'_, T>,
    ) -> (std::collections::HashMap<Vec<u8>, T>, bool) {
        self.fetch_objects_verified_inner(kind, keys, verify, None)
    }

    /// 全ノードを当たり、同じキーで複数の検証済み候補があれば `better` が真を返す方
    /// (より新しい版など)を採用する。端末リストのようにノード間で版がずれるもの用。
    fn fetch_objects_verified_best<T, F: Fn(&T, &T) -> bool>(
        &mut self,
        kind: u64,
        keys: &[Vec<u8>],
        verify: VerifyFn<'_, T>,
        better: F,
    ) -> (std::collections::HashMap<Vec<u8>, T>, bool) {
        self.fetch_objects_verified_inner(kind, keys, verify, Some(&better))
    }

    fn fetch_objects_verified_inner<T>(
        &mut self,
        kind: u64,
        keys: &[Vec<u8>],
        verify: VerifyFn<'_, T>,
        better: Option<BetterFn<'_, T>>,
    ) -> (std::collections::HashMap<Vec<u8>, T>, bool) {
        let best_mode = better.is_some();
        // 重複を除きつつ順序を保つ(キーが数千件になりうるので集合で調べる)。
        let mut want: Vec<Vec<u8>> = Vec::with_capacity(keys.len());
        let mut seen: std::collections::HashSet<&[u8]> =
            std::collections::HashSet::with_capacity(keys.len());
        for k in keys {
            if seen.insert(k.as_slice()) {
                want.push(k.clone());
            }
        }
        let mut want_set: std::collections::HashSet<&[u8]> =
            std::collections::HashSet::with_capacity(want.len());
        for k in &want {
            want_set.insert(k.as_slice());
        }
        let mut out: std::collections::HashMap<Vec<u8>, T> = std::collections::HashMap::new();
        // 応答のバイト予算で省略された可能性のあるキー(「無い」と区別する)。
        // サーバは要求の順に処理してバジェット超過で打ち切るので、省略が起きるのは
        // 応答に載った最後のキーより後ろだけ。その位置より後ろで欠けているものは
        // 在ないのではなく確かめられなかった、として扱う。
        let mut inconclusive: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        // 同じ (キー, 内容ハッシュ) の検証を呼び出し内でやり直さない。
        // best_mode は全ノードを当たるため、各ノードが同じオブジェクトを返すと
        // 高価な署名検証をノード数ぶん繰り返していた。検証結果は内容に対して
        // 一意(同じ入力なら同じ結果)なので、成否をキーと内容ハッシュで覚える。
        let mut verified_inputs: std::collections::HashMap<(Vec<u8>, [u8; 32]), bool> =
            std::collections::HashMap::new();
        let mut answered = false;
        let mut failed = false;
        for i in 0..self.addrs.len() {
            let missing: Vec<Vec<u8>> = want
                .iter()
                .filter(|k| best_mode || !out.contains_key(*k))
                .cloned()
                .collect();
            if missing.is_empty() {
                break;
            }
            if self.budget_exhausted() {
                failed = true;
                break;
            }
            if !self.legacy[i] {
                let mut conn_failed = false;
                'chunks: for chunk in missing.chunks(kamelio_net::protocol::MAX_BATCH_KEYS) {
                    // このノードで処理済みと分かったキー(検証に通った・確かめたうえで無い)。
                    let mut handled_here: std::collections::HashSet<Vec<u8>> =
                        std::collections::HashSet::new();
                    // 応答のバイト予算で切られた分は、進展がある限り同じノードに聞き直す。
                    // 1 応答に収まるのは大きいオブジェクトで数件だけ(200 KiB の断片なら
                    // 6〜7 個)なので、1 回きりでは単一ノード環境で永久に取れないキーが出る。
                    // 聞き直しはバジェット超過分だけ(無いと分かったキーは外す)で、
                    // 進展が止まったら終える(全部無い・検証落ちの聞き直しは無駄)。
                    for _round in 0..32 {
                        let keys_chunk: Vec<Vec<u8>> = chunk
                            .iter()
                            .filter(|k| {
                                !handled_here.contains(*k) && (best_mode || !out.contains_key(*k))
                            })
                            .cloned()
                            .collect();
                        if keys_chunk.is_empty() {
                            break;
                        }
                        if self.budget_exhausted() {
                            failed = true;
                            conn_failed = true;
                            break 'chunks;
                        }
                        let Some(c) = self.get(i) else {
                            conn_failed = true;
                            break;
                        };
                        match c.get_objects(kind, &keys_chunk) {
                            Ok(items) => {
                                self.mark_answered(i);
                                answered = true;
                                // 応答に載ったキーの、要求内での最後の位置。
                                let mut last_pos: Option<usize> = None;
                                let before = out.len();
                                let handled_before = handled_here.len();
                                for (key, _ver, object) in items {
                                    if let Some(pos) = keys_chunk.iter().position(|k| k == &key) {
                                        last_pos = Some(last_pos.map_or(pos, |p: usize| p.max(pos)));
                                    }
                                    if !want_set.contains(key.as_slice())
                                        || (!best_mode && out.contains_key(&key))
                                    {
                                        continue;
                                    }
                                    let cache_key =
                                        (key.clone(), kamelio_crypto::hash::sha256(&object));
                                    if let Some(&ok) = verified_inputs.get(&cache_key) {
                                        if ok {
                                            inconclusive.remove(&key);
                                            handled_here.insert(key);
                                        }
                                        continue;
                                    }
                                    let verified = verify(&key, &object);
                                    verified_inputs.insert(cache_key, verified.is_some());
                                    if let Some(v) = verified {
                                        inconclusive.remove(&key);
                                        let replace = match out.get(&key) {
                                            None => true,
                                            Some(old) => better.is_some_and(|b| b(&v, old)),
                                        };
                                        if replace {
                                            out.insert(key.clone(), v);
                                        }
                                        handled_here.insert(key);
                                    }
                                }
                                // 最後に返ったキーより後ろで欠けているものは、バジェットで
                                // 省略された可能性がある(このノードでは確かめられなかった)。
                                // それ以前(・応答が空なら全部)は確かめたうえで無かったものなので、
                                // 前のノードで残っていた未確定の印もここで外す。
                                for (pos, k) in keys_chunk.iter().enumerate() {
                                    if handled_here.contains(k) {
                                        continue;
                                    }
                                    if last_pos.is_some_and(|lp| pos > lp) {
                                        inconclusive.insert(k.clone());
                                    } else {
                                        inconclusive.remove(k);
                                        handled_here.insert(k.clone());
                                    }
                                }
                                // 進展の判定: 取得できたキーが増えたか、「無い」と確定して
                                // 聞き直し対象が減ったか。検証落ちだけの応答でも後者は進展で、
                                // 止まると後ろのキーを確かめる次のラウンドに進めない
                                // (単一ノード環境で取りこぼす)。
                                if out.len() == before && handled_here.len() == handled_before {
                                    break;
                                }
                            }
                            Err(kamelio_net::client::NetError::NodeError(_)) => {
                                // バッチを知らない古いノード。1 件ずつに落とす。
                                self.mark_answered(i);
                                self.legacy[i] = true;
                                break 'chunks;
                            }
                            Err(e) => {
                                self.mark_error(i, Some(&e));
                                failed = true;
                                conn_failed = true;
                                break 'chunks;
                            }
                        }
                    }
                    if conn_failed || self.legacy[i] {
                        break;
                    }
                }
                if conn_failed {
                    continue;
                }
                if !self.legacy[i] {
                    continue;
                }
            }
            // 1 件ずつの取得(バッチ非対応ノード用)。
            for key in &missing {
                if !best_mode && out.contains_key(key) {
                    continue;
                }
                if self.budget_exhausted() {
                    failed = true;
                    break;
                }
                let Some(c) = self.get(i) else { break };
                match c.get_object(kind, key) {
                    Ok(Some((_v, bytes))) => {
                        self.mark_answered(i);
                        answered = true;
                        let cache_key = (key.clone(), kamelio_crypto::hash::sha256(&bytes));
                        if let Some(&ok) = verified_inputs.get(&cache_key) {
                            if ok {
                                inconclusive.remove(key);
                            }
                            continue;
                        }
                        let verified = verify(key, &bytes);
                        verified_inputs.insert(cache_key, verified.is_some());
                        if let Some(v) = verified {
                            inconclusive.remove(key);
                            let replace = match out.get(key) {
                                None => true,
                                Some(old) => better.is_some_and(|b| b(&v, old)),
                            };
                            if replace {
                                out.insert(key.clone(), v);
                            }
                        }
                    }
                    Ok(None) => {
                        self.mark_answered(i);
                        answered = true;
                        inconclusive.remove(key);
                    }
                    Err(kamelio_net::client::NetError::NodeError(_)) => {
                        self.mark_answered(i);
                        answered = true;
                    }
                    Err(e) => {
                        self.mark_error(i, Some(&e));
                        failed = true;
                        break;
                    }
                }
            }
        }
        // 確かめられなかったキーが残っているときは incomplete(欠けているものを
        // 「無い」と確定せず、呼び出し側に次回へ回す判断をさせる)。
        let leftover = inconclusive.iter().any(|k| !out.contains_key(k));
        (out, failed || !answered || leftover)
    }

    /// 投稿オブジェクトの生の本文を一括取得する(検証は呼び出し側で行う)。
    /// 候補は応答のあったノードの順に全部返す(検証に通るものを呼び出し側が選ぶ)。
    fn fetch_posts_raw_batch(
        &mut self,
        keys: &[Vec<u8>],
    ) -> (std::collections::HashMap<Vec<u8>, Vec<Vec<u8>>>, bool) {
        let mut want: Vec<Vec<u8>> = Vec::with_capacity(keys.len());
        for k in keys {
            if !want.contains(k) {
                want.push(k.clone());
            }
        }
        let mut out: std::collections::HashMap<Vec<u8>, Vec<Vec<u8>>> =
            std::collections::HashMap::new();
        let mut answered = false;
        let mut failed = false;
        // 応答のバイト予算(MAX_BATCH_OBJECT_BYTES)で省略された可能性のあるキー。
        // サーバは要求の順に処理してバジェット超過で打ち切るので、応答に載った
        // 最後のキーより後ろで欠けているものは「無い」のでなく確かめられなかった
        // (大きい投稿が混ざると後続がまとめて落ちる)。取れないまま残れば
        // incomplete にして、呼び出し側の従来経路での確かめ直しに回す。
        let mut truncated: std::collections::HashSet<Vec<u8>> =
            std::collections::HashSet::new();
        for i in 0..self.addrs.len() {
            let missing: Vec<Vec<u8>> = want
                .iter()
                .filter(|k| !out.contains_key(*k))
                .cloned()
                .collect();
            if missing.is_empty() {
                break;
            }
            if !self.legacy[i] {
                let mut conn_failed = false;
                for chunk in missing.chunks(kamelio_net::protocol::MAX_BATCH_KEYS) {
                    let keys_chunk: Vec<Vec<u8>> = chunk
                        .iter()
                        .filter(|k| !out.contains_key(*k))
                        .cloned()
                        .collect();
                    if keys_chunk.is_empty() {
                        continue;
                    }
                    let Some(c) = self.get(i) else {
                        conn_failed = true;
                        break;
                    };
                    match c.get_objects(kamelio_net::protocol::objkind::POST, &keys_chunk) {
                        Ok(items) => {
                            self.mark_answered(i);
                            answered = true;
                            // 応答に載ったキーの、要求内での最後の位置。
                            let mut last_pos: Option<usize> = None;
                            for (key, _ver, object) in items {
                                if let Some(pos) = keys_chunk.iter().position(|k| k == &key) {
                                    last_pos = Some(last_pos.map_or(pos, |p: usize| p.max(pos)));
                                }
                                if want.contains(&key) {
                                    out.entry(key.clone()).or_default().push(object);
                                    truncated.remove(&key);
                                }
                            }
                            // 最後に返ったキーより後ろで欠けているものは、バジェットで
                            // 省略された可能性がある(確かめられなかった)。それ以前の
                            // 欠けは、このノードで確かめたうえで無かったもの — 前のノードで
                            // 残っていた省略の疑いもここで解ける(疑いのまま残すと、無いだけの
                            // キーまで呼び出し側の従来経路での確かめ直しに回り往復が増える)。
                            for (pos, k) in keys_chunk.iter().enumerate() {
                                if out.contains_key(k) {
                                    continue;
                                }
                                if last_pos.is_some_and(|lp| pos > lp) {
                                    truncated.insert(k.clone());
                                } else {
                                    truncated.remove(k);
                                }
                            }
                        }
                        Err(kamelio_net::client::NetError::NodeError(_)) => {
                            self.mark_answered(i);
                            self.legacy[i] = true;
                            break;
                        }
                        Err(e) => {
                            self.mark_error(i, Some(&e));
                            failed = true;
                            conn_failed = true;
                            break;
                        }
                    }
                }
                if conn_failed {
                    continue;
                }
                if !self.legacy[i] {
                    continue;
                }
            }
            // 1 件ずつの取得(バッチ非対応ノード用)。
            for key in &missing {
                if out.contains_key(key) {
                    continue;
                }
                let Some(c) = self.get(i) else { break };
                match c.get_object(kamelio_net::protocol::objkind::POST, key) {
                    Ok(Some((_v, bytes))) => {
                        self.mark_answered(i);
                        answered = true;
                        out.entry(key.clone()).or_default().push(bytes);
                    }
                    Ok(None) | Err(kamelio_net::client::NetError::NodeError(_)) => {
                        self.mark_answered(i);
                        answered = true;
                    }
                    Err(e) => {
                        self.mark_error(i, Some(&e));
                        failed = true;
                        break;
                    }
                }
            }
        }
        // バジェット省略の疑いが残ったまま取れなかったキーがあるときは incomplete
        // (「無い」と確定せず、呼び出し側が従来経路で確かめ直す)。
        let leftover = truncated.iter().any(|k| !out.contains_key(k));
        (out, failed || !answered || leftover)
    }

    /// `prefix`(著者 ‖ 端末)の投稿キーのうち、連番が `from` 以上のものを昇順で返す。
    /// 応答した最大 2 ノードの一覧を合わせる(1 つのノードの欠けを補う)。1 回で
    /// 返る件数には上限があるので、`max_pages` までページをたどる。どのノードも
    /// 応答しなければ None。
    fn list_seqs(&mut self, prefix: &[u8], from: u64, max_pages: usize) -> Option<Vec<u64>> {
        let mut seqs: Vec<u64> = Vec::new();
        let mut answered = 0usize;
        for i in 0..self.addrs.len() {
            if answered >= 2 {
                break;
            }
            // 既に clearnet ノードから応答を得ているときは、2 軒目のために
            // 廃止済みの .onion アドレスを待たない。
            if answered >= 1 && is_onion_node_addr(&self.addrs[i]) {
                break;
            }
            // ページは生のキーで進める(正しい形でないキー — 第三者のごみ — ばかりの
            // ページでも、その先へ進めるように)。
            let mut start_key = [prefix, &from.to_be_bytes()].concat();
            let mut ok = false;
            for _ in 0..max_pages {
                let Some(c) = self.get(i) else { break };
                let keys = match c.list_objects_from(
                    kamelio_net::protocol::objkind::POST,
                    prefix,
                    Some(&start_key),
                ) {
                    Ok(k) => {
                        self.mark_answered(i);
                        k
                    }
                    Err(kamelio_net::client::NetError::NodeError(_)) => {
                        self.mark_answered(i);
                        break;
                    }
                    Err(e) => {
                        self.mark_error(i, Some(&e));
                        break;
                    }
                };
                ok = true;
                let full = keys.len() >= LIST_PAGE;
                let Some(last_raw) = keys.iter().map(|(k, _)| k).max().cloned() else {
                    break;
                };
                // 古いノードは start を無視して先頭から返すので、from 未満は捨てる。
                seqs.extend(
                    keys.iter()
                        .filter(|(k, _)| k.starts_with(prefix))
                        .filter_map(|(k, _)| key_seq(k))
                        .filter(|&q| q >= from),
                );
                if !full || last_raw < start_key {
                    // 最後のページ、または start を無視する古いノード(先へは進めない)。
                    break;
                }
                // 次のページは、このページの最後のキーの直後から。
                start_key = last_raw;
                start_key.push(0);
            }
            if ok {
                answered += 1;
            }
        }
        if answered == 0 {
            return None;
        }
        seqs.sort_unstable();
        seqs.dedup();
        Some(seqs)
    }
}

/// 投稿キーの末尾 8 バイトの連番。
fn key_seq(key: &[u8]) -> Option<u64> {
    if key.len() != 56 {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&key[48..]);
    Some(u64::from_be_bytes(b))
}

/// 招待リンクの形式。`kamelio://add?a=<アカウント ID>&n=<ノード>&n=<ノード>`。
const INVITE_PREFIX: &str = "kamelio://add?";
/// 招待リンクに載せるノードの数。
const INVITE_NODES: usize = 2;

/// アカウント ID か招待リンクを解釈する。戻り値は (小文字の ID, 相手のノード)。
/// ノードは形式と「手元のネットワークを指さない」ことを検査したものだけ。
fn parse_invite(input: &str) -> Option<(String, Vec<String>)> {
    let input = input.trim();
    // kamelio://add? に加えて、ブラウザ版の https URL(.../#/add? や .../add?)も
    // 受け付ける。アカウント・ノードの検査は共通なので、開ける場所が違うだけで
    // 確かさは変わらない。
    let query = if let Some(q) = input.strip_prefix(INVITE_PREFIX) {
        q
    } else if (input.starts_with("https://") || input.starts_with("http://"))
        && input.find("/add?").is_some()
    {
        let pos = input.find("/add?")?;
        &input[pos + 5..]
    } else {
        let hex = input.to_ascii_lowercase();
        return hex_to_account(&hex).map(|_| (hex, Vec::new()));
    };
    let query = query.split('#').next().unwrap_or(query);
    let mut account: Option<String> = None;
    let mut nodes = Vec::new();
    for part in query.split('&') {
        // 空の部分や '=' の無い部分(メッセンジャーが足した末尾の '&' など)は飛ばす。
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k {
            // 最初の a= だけを採用(重複パラメータによる上書き注入を防ぐ)。
            "a" if account.is_none() => account = Some(v.to_ascii_lowercase()),
            "n" if nodes.len() < INVITE_NODES => {
                let decoded = v.replace("%3A", ":").replace("%3a", ":");
                if valid_node_addr(&decoded) && kamelio_delivery::routable_discovered_addr(&decoded)
                {
                    nodes.push(decoded);
                }
            }
            _ => {}
        }
    }
    let account = account?;
    hex_to_account(&account)?;
    Some((account, nodes))
}

/// 自分の招待リンク(アカウント ID と、自分が公開しているノード)。
#[tauri::command(async)]
pub fn get_invite_link(state: tauri::State<AppState>) -> Result<String, String> {
    let account = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    let mut link = format!("{INVITE_PREFIX}a={account}");
    for n in nodes
        .iter()
        .filter(|n| kamelio_delivery::routable_discovered_addr(n))
        .take(INVITE_NODES)
    {
        link.push_str("&n=");
        link.push_str(n);
    }
    Ok(link)
}

/// 端末検証鍵(16 進)の指紋(SHA-256 の 16 進)。
fn vk_fingerprint_hex(vk_hex: &str) -> Option<String> {
    hex_decode(vk_hex).map(|b| hex_encode(&kamelio_crypto::hash::sha256(&b)))
}

/// アカウントをブロックする。DM は受信時に捨て、投稿は表示しない。
#[tauri::command(async)]
pub fn block_account(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let hex = account_hex.trim().to_ascii_lowercase();
    hex_to_account(&hex).ok_or("invalid account id")?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        if d.blocked.contains(&hex) {
            return Ok(((), false));
        }
        if d.blocked.len() >= MAX_BLOCKED {
            return Err("block list full".to_string());
        }
        d.blocked.push(hex.clone());
        // 公開するフォロー・フォロワー一覧からも外す(次の自動再公開でノードへ反映する)。
        d.profile_ext_dirty = true;
        // 端末鍵も覚える(あとで連絡先から外しても、その端末からの DM を捨てられるように)。
        let vks: Vec<String> = d
            .contacts
            .iter()
            .filter(|c| c.account_hex == hex)
            .flat_map(|c| {
                c.devices
                    .iter()
                    .filter_map(|dev| vk_fingerprint_hex(&dev.vk_hex))
            })
            .collect();
        for vk in vks {
            let entry = (hex.clone(), vk);
            if !d.blocked_vks.contains(&entry) && d.blocked_vks.len() < MAX_BLOCKED * 4 {
                d.blocked_vks.push(entry);
            }
        }
        Ok(((), true))
    })
}

#[tauri::command(async)]
pub fn unblock_account(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let hex = account_hex.trim().to_ascii_lowercase();
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    update_app_data_for_gen(&state, gen, |d| {
        let before = d.blocked.len();
        d.blocked.retain(|b| *b != hex);
        d.blocked_vks.retain(|(a, _)| *a != hex);
        let changed = d.blocked.len() != before;
        if changed {
            d.profile_ext_dirty = true;
        }
        Ok(((), changed))
    })
}

#[tauri::command(async)]
pub fn list_blocked(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.blocked.clone())
        .unwrap_or_default()
}

/// 相互検証コード(§14)を計算する。連絡先の最初の端末とのペアで導出する。
///
/// 相手と会うか通話しながら、12 組すべてが一致することを確認する。
/// 一致すれば、その端末との間に中間者がいないことが確認できる。
/// 複数端末がある相手は端末ごとにコードが異なる(現状は最初の端末)。
#[tauri::command]
pub fn verification_code_cmd(
    account_hex: String,
    state: tauri::State<AppState>,
) -> Result<Vec<String>, String> {
    let peer_account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    // 連絡先の端末鍵を取得する。
    let peer_vk_hex = {
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        d.contacts
            .iter()
            .find(|c| c.account_hex == account_hex.trim())
            .and_then(|c| c.devices.first())
            .map(|dev| dev.vk_hex.clone())
            .ok_or("連絡先にありません。先に追加してください")?
    };
    let peer_vk = hex_decode(&peer_vk_hex).ok_or("bad contact key")?;
    let (own_account, own_vk) = with_client(&state, |c| {
        Ok((
            c.account().account_id(),
            c.account().device().verifying_key().to_bytes(),
        ))
    })?;
    // コンタクト検証のナンスは固定。ナンスは端末リンク(§18)のセッション
    // 束縛用で、鍵そのものが入力なので中間者はコードを一致させられない。
    let code = kamelio_core::verify::verification_code(
        &own_account,
        &own_vk,
        &peer_account,
        &peer_vk,
        b"kamelio-contact-verify-v1",
    );
    Ok(code.split(' ').map(str::to_string).collect())
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    #[test]
    fn object_ttl_fits_node_cap_with_clock_skew() {
        use kamelio_delivery::objects::{ObjectStore, MAX_OBJECT_TTL_SECS};
        // ノードの上限(90 日)から 1 日以上の余裕があり、端末リストの署名期限も揃っていること。
        const { assert!(OBJECT_TTL_SECS + 86400 <= MAX_OBJECT_TTL_SECS) }
        assert_eq!(DEVICE_LIST_TTL_SECS, OBJECT_TTL_SECS);
        let client_now = 1_800_000_000i64;
        // ノードの時計が 23 時間遅れていても進んでいても put・put_immutable が受け付けること。
        for skew in [-3600i64, 0, 3600, 23 * 3600] {
            let node_now = (client_now + skew) as u64;
            let expires = (client_now as u64) + OBJECT_TTL_SECS;
            let mut store = ObjectStore::new();
            store
                .put(1, b"k", 1, b"v".to_vec(), expires, node_now)
                .expect("put should accept OBJECT_TTL_SECS");
            store
                .put_immutable(1, b"k", 1, b"v".to_vec(), expires, node_now + 3600)
                .expect("same-content extension should succeed");
            let mut fresh = ObjectStore::new();
            fresh
                .put_immutable(1, b"k", 1, b"v".to_vec(), expires, node_now)
                .expect("put_immutable should accept OBJECT_TTL_SECS");
        }
    }

    fn sample_app_data() -> AppData {
        let mut d = AppData::new();
        d.nodes = vec![
            "127.0.0.1:9393".to_string(),
            "example.onion:9393".to_string(),
        ];
        d.contacts.push(Contact {
            account_hex: hex_encode(&[7u8; 32]),
            display_name: "テスト相手".to_string(),
            devices: vec![ContactDevice {
                device_id_hex: hex_encode(&[1u8; 16]),
                vk_hex: hex_encode(&[2u8; 64]),
            }],
            bio: String::new(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });
        d.messages.push(StoredMessage {
            id: "abcd".to_string(),
            peer_hex: hex_encode(&[7u8; 32]),
            from_me: true,
            body: "こんにちは".to_string(),
            at: 12345,
            atts: vec!["km1|image/png|1|1|aa|bb|cc".to_string()],
            unsent: false,
        });
        d
    }

    /// 実際に署名した投稿列(キー = device_sequence + 1、アプリの取り決め)。
    fn signed_posts(
        n: usize,
    ) -> Vec<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>> {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let account = kamelio_core::account::Account::create(1_000)
            .unwrap()
            .account;
        let mut client = Client::new(account, 1, 1);
        (0..n)
            .map(|i| {
                let env = client
                    .publish_post(&format!("post {i}"), "public", 1_000 + i as u64)
                    .unwrap();
                SignedObject::<PublicPost>::decode_envelope(&env).unwrap()
            })
            .collect()
    }

    fn cursor_at(key: u64) -> FeedCursor {
        FeedCursor {
            author_hex: "a".into(),
            device_hex: "d".into(),
            next_key: key,
            last_hash: [0; 32],
            next_seq: 0,
            unanchored: true,
            broken: false,
            search_below: 0,
        }
    }

    /// テスト用のオラクル変換: Option<投稿> を FeedItem に(Some=Post, None=Hole)。
    fn as_item(
        o: Option<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>>,
    ) -> Result<FeedItem, ()> {
        Ok(match o {
            Some(o) => FeedItem::Post(Box::new(o)),
            None => FeedItem::Hole,
        })
    }

    #[test]
    fn replayed_old_post_at_a_higher_key_is_ignored_not_a_fork() {
        let posts = signed_posts(10);
        // 正規: キー 1..=10。第三者が 3 番目の投稿(連番 2)をキー 500 に再掲した。
        let get = |k: u64| match k {
            500 => posts.get(2).cloned(),
            _ => posts.get((k as usize).checked_sub(1)?).cloned(),
        };
        let mut cur = cursor_at(1);
        let keys: Vec<u64> = (1..=10).chain(std::iter::once(500)).collect();
        assert_eq!(advance_feed(&mut cur, &keys, 100, |k| as_item(get(k))).len(), 10);
        assert!(!cur.broken, "a replay must not stop the author's stream");
        assert_eq!(cur.next_key, 11);
    }

    #[test]
    fn feed_sync_reads_past_256_posts_incrementally() {
        let posts = signed_posts(300);
        let get = |k: u64| posts.get((k as usize).checked_sub(1)?).cloned();
        let keys: Vec<u64> = (1..=300).collect();
        let mut cur = cursor_at(1);
        // 上限ずつ進み、全件(256 件を超えても)受理できる。
        let mut total = 0;
        for _ in 0..4 {
            total += advance_feed(&mut cur, &keys, 100, |k| as_item(get(k))).len();
        }
        assert_eq!(total, 300);
        assert!(!cur.broken);
        assert_eq!(cur.next_seq, 300);
        // 追いついた後は何も取らない(新着だけを取る)。
        assert!(advance_feed(&mut cur, &keys, 100, |k| as_item(get(k))).is_empty());
    }

    #[test]
    fn feed_sync_rebases_over_long_gaps_and_ignores_junk() {
        let posts = signed_posts(60);
        // 6〜40 番目(キー 6..=40)が期限切れで消え、キー 1000 には第三者のごみ(検証に
        // 通らない = None)がある。一覧には残っている 1..=5, 41..=60, 1000 が載る。
        let get = |k: u64| {
            if (6..=40).contains(&k) || k > 60 {
                None
            } else {
                posts.get((k as usize).checked_sub(1)?).cloned()
            }
        };
        let keys: Vec<u64> = (1..=5)
            .chain(41..=60)
            .chain(std::iter::once(1000))
            .collect();
        let mut cur = cursor_at(1);
        let got = advance_feed(&mut cur, &keys, 100, |k| as_item(get(k)));
        // 長い欠落を越えて最後まで進む(以前の実装は 8 件より先を見ず、止まっていた)。
        assert_eq!(got.len(), 25);
        assert!(!cur.broken);
        assert_eq!(cur.next_key, 61, "junk key must not move the cursor");
    }

    #[test]
    fn transient_fetch_failure_does_not_skip_a_post() {
        let posts = signed_posts(5);
        let keys: Vec<u64> = (1..=5).collect();
        let mut cur = cursor_at(1);
        // キー 3 だけ通信の失敗で確かめられない。飛ばして先へ進んではいけない。
        let flaky = |k: u64| {
            if k == 3 {
                Err(())
            } else {
                as_item(posts.get(k as usize - 1).cloned())
            }
        };
        assert_eq!(advance_feed(&mut cur, &keys, 100, flaky).len(), 2);
        assert_eq!(
            cur.next_key, 3,
            "must stop at the unknown key and retry later"
        );
        // 次の同期で取れれば、連鎖どおりに続きを受理する。
        let ok = |k: u64| as_item(posts.get(k as usize - 1).cloned());
        assert_eq!(advance_feed(&mut cur, &keys, 100, ok).len(), 3);
        assert!(!cur.broken);
    }

    /// 配布の遅れで欠けた投稿を、新しい投稿のリベースで越えない。
    /// 越えるとカーソルは戻らず、遅れて置かれた投稿(反応など)は永久に読めない。
    #[test]
    fn fresh_gap_is_not_crossed_until_the_missing_post_arrives() {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let account = kamelio_core::account::Account::create(1_000)
            .unwrap()
            .account;
        let mut client = Client::new(account, 1, 1);
        let t = now();
        let posts: Vec<_> = (0..5)
            .map(|i| {
                let env = client
                    .publish_post(&format!("post {i}"), "public", t + i as u64)
                    .unwrap();
                SignedObject::<PublicPost>::decode_envelope(&env).unwrap()
            })
            .collect();
        let keys: Vec<u64> = (1..=5).collect();
        let mut cur = cursor_at(1);
        // キー 3 がまだどのノードにも無い(配布途中)が、後続の 4・5 は見える。
        let straggler = |k: u64| {
            if k == 3 {
                Ok(FeedItem::Hole)
            } else {
                as_item(posts.get(k as usize - 1).cloned())
            }
        };
        let got = advance_feed(&mut cur, &keys, 100, straggler);
        assert_eq!(got.len(), 2, "must stop at the fresh gap");
        assert_eq!(cur.next_key, 3, "must not cross the gap while it is fresh");
        assert!(!cur.broken);
        // 何度同期しても欠落が埋まるまでは進まない(新しい投稿で越えない)。
        let got = advance_feed(&mut cur, &keys, 100, straggler);
        assert!(got.is_empty());
        assert_eq!(cur.next_key, 3);
        // 配布が追いついて欠落が埋まれば、連鎖どおりに全部受理する。
        let complete = |k: u64| as_item(posts.get(k as usize - 1).cloned());
        let got = advance_feed(&mut cur, &keys, 100, complete);
        assert_eq!(got.len(), 3);
        assert_eq!(cur.next_key, 6);
        assert!(!cur.broken);
    }

    /// 欠落が確実に永久なもの(古い投稿。期限切れ・配布断念)は従来どおり越える。
    #[test]
    fn old_gap_is_crossed_by_rebase() {
        let posts = signed_posts(5); // created_at は 1970 年で古い
        let keys: Vec<u64> = (1..=5).collect();
        let mut cur = cursor_at(1);
        let holed = |k: u64| {
            if k == 3 {
                Ok(FeedItem::Hole)
            } else {
                as_item(posts.get(k as usize - 1).cloned())
            }
        };
        let got = advance_feed(&mut cur, &keys, 100, holed);
        assert_eq!(got.len(), 4, "permanent holes are crossed as before");
        assert_eq!(cur.next_key, 6);
    }

    /// 削除の印だけの欠落は、新しくても待たずにリベースで越える。
    /// 印は著者の削除が確かめられた恒久な欠落で、配布途中の投稿ではない。
    /// 待つと削除の多い連鎖で停滞が連鎖し、タイムラインが何日も更新されない。
    #[test]
    fn fresh_gap_of_tombstones_is_crossed_without_waiting() {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let account = kamelio_core::account::Account::create(1_000)
            .unwrap()
            .account;
        let mut client = Client::new(account, 1, 1);
        let t = now();
        let posts: Vec<_> = (0..5)
            .map(|i| {
                let env = client
                    .publish_post(&format!("post {i}"), "public", t + i as u64)
                    .unwrap();
                SignedObject::<PublicPost>::decode_envelope(&env).unwrap()
            })
            .collect();
        let keys: Vec<u64> = (1..=5).collect();
        let mut cur = cursor_at(1);
        // キー 3(連番 2)は著者が消した。後続の 4・5 は新しい。
        let tombstoned = |k: u64| {
            if k == 3 {
                Ok(FeedItem::Deleted)
            } else {
                as_item(posts.get(k as usize - 1).cloned())
            }
        };
        let got = advance_feed(&mut cur, &keys, 100, tombstoned);
        assert_eq!(got.len(), 4, "a fully-tombstoned gap is crossed at once");
        assert_eq!(cur.next_key, 6);
        assert!(!cur.broken);
    }

    /// 欠落に印の無いキー(未配置・ごみ)が混ざるなら、新しいうちは従来どおり待つ。
    /// そのキーには配布途中の本物が届きうる。
    #[test]
    fn fresh_gap_with_an_unaccounted_key_still_waits() {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let account = kamelio_core::account::Account::create(1_000)
            .unwrap()
            .account;
        let mut client = Client::new(account, 1, 1);
        let t = now();
        // アプリの取り決め(キー = 連番 + 1)で 6 件。連番 2・3 が欠けてキー 3 は印、
        // キー 4 は印が無い(未配置 — 配布途中かもしれない)。
        let posts: Vec<_> = (0..6)
            .map(|i| {
                let env = client
                    .publish_post(&format!("post {i}"), "public", t + i as u64)
                    .unwrap();
                SignedObject::<PublicPost>::decode_envelope(&env).unwrap()
            })
            .collect();
        let keys: Vec<u64> = (1..=6).collect();
        let mut cur = cursor_at(1);
        let mixed = |k: u64| match k {
            3 => Ok(FeedItem::Deleted),
            4 => Ok(FeedItem::Hole),
            _ => as_item(posts.get(k as usize - 1).cloned()),
        };
        let got = advance_feed(&mut cur, &keys, 100, mixed);
        assert_eq!(got.len(), 2, "must stop: one key may still be in transit");
        assert_eq!(cur.next_key, 3);
    }

    /// 削除の印は取得予算(MAX_FAILED_FETCHES)を消費しない。印の連続で
    /// 本来の収穫が止まらない。
    #[test]
    fn tombstones_do_not_consume_the_failure_budget() {
        let posts = signed_posts(40); // created_at は古い → 欠落は即座に越えられる
        let keys: Vec<u64> = (1..=40).collect();
        let mut cur = cursor_at(1);
        // キー 2..=39 が全部印(38 件 — 予算 16 を大きく超える)。印が予算を食うなら
        // キー 40 の本物に届かない。
        let mostly_deleted = |k: u64| {
            if (2..=39).contains(&k) {
                Ok(FeedItem::Deleted)
            } else {
                as_item(posts.get(k as usize - 1).cloned())
            }
        };
        let got = advance_feed(&mut cur, &keys, 100, mostly_deleted);
        assert_eq!(got.len(), 2, "post 1 and post 40 are accepted");
        assert_eq!(cur.next_key, 41);
    }

    #[test]
    fn cursor_supersedes_carries_fork_resets_into_the_vault() {
        let cur = |next_key: u64, unanchored: bool, search_below: u64| FeedCursor {
            author_hex: "a".into(),
            device_hex: "d".into(),
            next_key,
            last_hash: [0; 32],
            next_seq: 0,
            unanchored,
            broken: false,
            search_below,
        };
        let anchored = cur(50, false, 0);
        let reset = cur(0, true, u64::MAX);
        // 分岐を確かめてのやり直しは、確かめた位置より新しい情報なので必ず採る
        // (採らないとやり直しが Vault に残らず分岐の手前で永久に止まる)。
        assert!(cursor_supersedes(&anchored, &reset));
        // やり直しから起点が決まり直したものは、やり直しに勝つ(位置が進む)。
        // 逆向きにやり直しはどの位置にも勝つ — 分岐を確かめたという新しい情報なので
        // (並行した回同士で勝敗が揺れることはあるが、次の回で必ず収束する)。
        let reanchored = cur(30, false, 0);
        assert!(cursor_supersedes(&reset, &reanchored));
        assert!(cursor_supersedes(&reanchored, &reset));
        // 起点探しの途中経過もやり直しに勝つ(より下まで進んだ分)。
        let scanning = cur(0, true, 500);
        assert!(cursor_supersedes(&reset, &scanning));
        // 通常の進行はこれまでどおり位置の大きい方が勝つ。
        let further = cur(60, false, 0);
        assert!(cursor_supersedes(&anchored, &further));
        assert!(!cursor_supersedes(&further, &anchored));
    }

    #[test]
    fn feed_sync_detects_forks() {
        let posts = signed_posts(5);
        // 別の連鎖の連番 2(直前のハッシュが違う)。同じ連番で別内容 = 分岐。
        let other = signed_posts(3);
        let mut cur = cursor_at(1);
        let keys = [1u64, 2, 3];
        let first_two = |k: u64| {
            if k <= 2 {
                posts.get(k as usize - 1).cloned()
            } else {
                None
            }
        };
        assert_eq!(
            advance_feed(&mut cur, &keys, 100, |k| as_item(first_two(k))).len(),
            2
        );
        let forked = |k: u64| if k == 3 { other.get(2).cloned() } else { None };
        assert!(advance_feed(&mut cur, &keys, 100, |k| as_item(forked(k))).is_empty());
        // 分岐を確かめると恒久には止めず、最新からのやり直しに戻る(可用性を優先)。
        assert!(!cur.broken, "forks no longer kill the cursor permanently");
        assert!(cur.unanchored && cur.search_below == u64::MAX && cur.next_key == 0);
        // やり直し後は正規の連鎖を再び取り込める(重複は投稿 ID で除かれる)。
        let mut cur2 = cur.clone();
        let ok = |k: u64| as_item(posts.get(k as usize - 1).cloned());
        assert!(!advance_feed(&mut cur2, &keys, 100, ok).is_empty() || cur2.next_key > 0);
    }

    #[test]
    fn message_body_limit_counts_graphemes_and_bytes() {
        assert!(validate_message_body(&"あ".repeat(MAX_MESSAGE_GRAPHEMES)).is_ok());
        let err = validate_message_body(&"あ".repeat(MAX_MESSAGE_GRAPHEMES + 1)).unwrap_err();
        assert!(err.contains("1000 文字まで"));

        // 国旗 1 つは 2 つの地域指標文字で 1 書記素(8 バイト)。1000 個でも書記素基準では通る。
        assert!(validate_message_body(&"🇯🇵".repeat(1000)).is_ok());
        assert!(validate_message_body(&"🇯🇵".repeat(1001)).is_err());

        // 家族絵文字のような ZWJ 連鎖は 1 書記素でも数十バイトになるので、
        // 書記素 1000 文字未満でもバイトの硬性上限で止まる。
        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        assert!(validate_message_body(&family.repeat(320)).is_ok());
        let err = validate_message_body(&family.repeat(328)).unwrap_err();
        assert!(err.contains("結合文字"));
    }

    #[test]
    fn invite_links_parse_and_reject_local_nodes() {
        let id = "ab".repeat(32);
        assert_eq!(parse_invite(&id.to_uppercase()), Some((id.clone(), vec![])));
        let link = format!(
            "kamelio://add?a={id}&n=8.8.4.4:9393&n=192.168.1.5:9393&n=x.onion:9393&n=1.1.1.1:9393"
        );
        let (a, nodes) = parse_invite(&link).unwrap();
        assert_eq!(a, id);
        // 手元のネットワークと廃止した .onion は捨てる(上限 2 件)。
        assert_eq!(
            nodes,
            vec!["8.8.4.4:9393".to_string(), "1.1.1.1:9393".to_string()]
        );
        assert!(parse_invite("kamelio://add?n=8.8.4.4:9393").is_none());
        assert!(parse_invite("not an id").is_none());
        // ブラウザ版の https URL(フラグメントつき・フラグメントなし)も同じ解釈。
        for u in [
            format!("https://kamelio.top/#/add?a={id}&n=8.8.4.4:9393"),
            format!("https://kamelio.top/add?a={id}"),
        ] {
            let (a2, n2) = parse_invite(&u).unwrap_or_else(|| panic!("{u}"));
            assert_eq!(a2, id);
            assert_eq!(n2.len(), if u.contains("&n=") { 1 } else { 0 });
        }
    }

    #[test]
    fn reaction_ops_roundtrip_and_legacy_migration() {
        use kamelio_cbor::Value;
        // 新形式: スタンプつきの操作がそのまま往復する。
        let mut d = AppData::new();
        d.my_like_ops.push(ReactionOp {
            target: "aa".repeat(32),
            on: false,
            at: 1_700_000_000,
            seq: 42,
            dev: "bb".repeat(16),
        });
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(back.my_like_ops.len(), 1);
        let op = &back.my_like_ops[0];
        assert!(!op.on && op.at == 1_700_000_000 && op.seq == 42 && op.dev == "bb".repeat(16));
        // 旧形式(mlk/mrp)は時刻 0 の「つけた」操作に移行する。
        let legacy = kamelio_cbor::encode(&Value::map(vec![
            ("mlk", Value::Array(vec![Value::text("cc".repeat(32))])),
            ("mrp", Value::Array(vec![Value::text("dd".repeat(32))])),
        ]))
        .unwrap();
        let migrated = app_data_from_cbor(&legacy);
        assert_eq!(migrated.my_like_ops.len(), 1);
        assert!(migrated.my_like_ops[0].on);
        assert_eq!(migrated.my_like_ops[0].at, 0);
        assert_eq!(migrated.my_repost_ops.len(), 1);
        // 新形式に 1 度でも載れば、旧形式のキーはもう書かない。
        let rewritten = app_data_to_cbor(&migrated);
        // 信頼できる AppData の密な CBOR なので、未信頼入力向けの厳格なノード予算では
        // なく信頼側のデコーダで読む(app_data_from_cbor と同じ上限)。
        let v = kamelio_cbor::decode_trusted_with_limits(
            &rewritten,
            kamelio_core::vault::MAX_PAYLOAD_LEN,
            64,
        )
        .unwrap();
        assert!(v.get("mlk").is_none() && v.get("mrp").is_none());
    }

    #[test]
    fn indeterminate_poll_survives_save_reload_cycle() {
        // poll 不明(旧版の保存分)のキャッシュは、保存・読み直しを経ても
        // 「poll なし確定」に化けない。化けると旧キャッシュの poll に二度と
        // 投票できなくなる(エンコードが無条件に "poll": null を書いていた)。
        let mut d = AppData::new();
        let at = 1_700_000_001;
        d.timeline.push(CachedPost {
            id: "cc".repeat(32),
            author_hex: "aa".repeat(32),
            device_hex: "bb".repeat(16),
            body: "旧版の投稿".into(),
            at,
            created_at: at,
            key_seq: 7,
            device_sequence: 6,
            refs: Vec::new(),
            cw: None,
            poll: None,
            poll_known: false, // 旧版の保存分(不明)
        });
        d.inbound.push(CachedPost {
            id: "dd".repeat(32),
            author_hex: "aa".repeat(32),
            device_hex: "bb".repeat(16),
            body: "".into(),
            at,
            created_at: at,
            key_seq: 8,
            device_sequence: 7,
            refs: Vec::new(),
            cw: None,
            poll: None,
            poll_known: false,
        });
        d.bookmarks.push(Bookmark {
            key: social::post_key_str(&"aa".repeat(32), &"bb".repeat(16), 7, &"cc".repeat(32)),
            author_hex: "aa".repeat(32),
            body: "旧版の投稿".into(),
            at,
            atts: Vec::new(),
            created_at: at,
            device_sequence: 6,
            poll: None,
            poll_known: false,
        });
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert!(
            !back.timeline[0].poll_known,
            "timeline: 不明のまま(確定に化けない)"
        );
        assert!(!back.inbound[0].poll_known, "inbound: 不明のまま");
        assert!(!back.bookmarks[0].poll_known, "bookmark: 不明のまま");
        // 確定している(poll あり・なし確定)ものは往復で保たれる。
        let mut d2 = AppData::new();
        d2.timeline.push(CachedPost {
            id: "ee".repeat(32),
            author_hex: "aa".repeat(32),
            device_hex: "bb".repeat(16),
            body: "確定".into(),
            at,
            created_at: at,
            key_seq: 9,
            device_sequence: 8,
            refs: Vec::new(),
            cw: None,
            poll: None,
            poll_known: true, // poll なし確定
        });
        let back2 = app_data_from_cbor(&app_data_to_cbor(&d2));
        assert!(back2.timeline[0].poll_known, "確定は確定のまま");
        assert!(back2.timeline[0].poll.is_none());
    }

    #[test]
    fn vote_ops_and_cached_poll_roundtrip() {
        let mut d = AppData::new();
        let target = social::post_key_str(&"aa".repeat(32), &"bb".repeat(16), 7, &"cc".repeat(32));
        d.my_vote_ops.push(VoteOp {
            target: target.clone(),
            post_key: social::post_key_str(&"aa".repeat(32), &"bb".repeat(16), 8, &"cc".repeat(32)),
            choices: vec![0, 2],
            at: 1_700_000_000,
            seq: 42,
            dev: "bb".repeat(16),
        });
        let at = 1_700_000_001;
        let poll = Poll {
            options: vec!["甲".into(), "乙".into(), "丙".into()],
            end: at + 86400,
            multi: true,
        };
        d.timeline.push(CachedPost {
            id: "cc".repeat(32),
            author_hex: "aa".repeat(32),
            device_hex: "bb".repeat(16),
            body: "質問".into(),
            at,
            created_at: at,
            key_seq: 7,
            device_sequence: 6,
            refs: Vec::new(),
            cw: None,
            poll: Some(poll.clone()),
            poll_known: true,
        });
        d.bookmarks.push(Bookmark {
            key: target.clone(),
            author_hex: "aa".repeat(32),
            body: "質問".into(),
            at,
            atts: Vec::new(),
            created_at: at,
            device_sequence: 6,
            poll: Some(poll),
            poll_known: true,
        });
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(back.my_vote_ops.len(), 1);
        let op = &back.my_vote_ops[0];
        assert_eq!(op.target, target);
        assert_eq!(op.choices, vec![0, 2]);
        assert_eq!(op.at, 1_700_000_000);
        assert_eq!(op.seq, 42);
        assert_eq!(back.timeline[0].created_at, at);
        assert_eq!(back.timeline[0].device_sequence, 6);
        let poll = back.timeline[0].poll.as_ref().unwrap();
        assert_eq!(poll.options, vec!["甲", "乙", "丙"]);
        assert_eq!(poll.end, at + 86400);
        assert!(poll.multi);
        let bookmark = &back.bookmarks[0];
        assert!(bookmark.poll_known);
        assert_eq!(bookmark.poll.as_ref().unwrap().options, vec!["甲", "乙", "丙"]);
        assert_eq!(bookmark.created_at, at);
        assert_eq!(bookmark.device_sequence, 6);
    }

    
    /// 削除の記録(保護・投機の両レーン)は Vault に永続化される — ないと再起動で
    /// 取消しの知識が消え、inbound に残った取消し済みの票が復活する。
    #[test]
    fn deletion_records_roundtrip() {
        let mut d = AppData::new();
        d.inbound_deleted.push(format!("{}.{}.{}", "aa".repeat(32), "bb".repeat(16), 5));
        d.inbound_deleted_speculative
            .push(format!("{}.{}.{}", "cc".repeat(32), "dd".repeat(16), 7));
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.inbound_deleted, d.inbound_deleted, "保護レーンが残る");
        assert_eq!(
            back.inbound_deleted_speculative, d.inbound_deleted_speculative,
            "投機的レーンが残る"
        );
    }

    #[test]
    fn legacy_bookmark_marks_poll_unknown_and_legacy_vote_op_is_dropped() {
        use kamelio_cbor::Value;
        let key = social::post_key_str(&"aa".repeat(32), &"bb".repeat(16), 7, &"cc".repeat(32));
        let legacy = kamelio_cbor::encode(&Value::map(vec![
            (
                "bmk",
                Value::Array(vec![Value::map(vec![
                    ("k", Value::text(key)),
                    ("a", Value::text("aa".repeat(32))),
                    ("body", Value::text("質問")),
                    ("at", Value::Uint(100)),
                    ("att", Value::Array(vec![])),
                ])]),
            ),
            (
                "mvo",
                Value::Array(vec![Value::map(vec![
                    ("t", Value::text(social::post_key_str(
                        &"aa".repeat(32),
                        &"bb".repeat(16),
                        7,
                        &"cc".repeat(32),
                    ))),
                    ("ch", Value::Array(vec![Value::Uint(0)])),
                    ("at", Value::Uint(90)),
                    ("sq", Value::Uint(6)),
                    ("dv", Value::text("bb".repeat(16))),
                ])]),
            ),
        ]))
        .unwrap();
        let back = app_data_from_cbor(&legacy);
        assert_eq!(back.bookmarks.len(), 1);
        assert!(back.bookmarks[0].poll.is_none());
        assert!(!back.bookmarks[0].poll_known, "古いブックマークの poll 不在は確定扱いしない");
        assert!(
            back.my_vote_ops.is_empty(),
            "投票投稿のキーを持たない旧 VoteOp は削除追跡できないため引き継がない"
        );
    }

    #[test]
    fn future_dated_poll_survives_restart() {
        // 作者の時計が進んでいて created_at が未来でも、永続化時の再検証は署名済みの
        // created_at で行う。clamp 済みの表示時刻で検査すると、end が created_at + 14 日に
        // 近い poll は再起動で消えてしまう(R1 M4)。
        let mut d = AppData::new();
        let created = crate::now() + 10 * 86400;
        let at = created.min(crate::now() + 300); // 表示用は clamp 済み
        let poll = Poll {
            options: vec!["甲".into(), "乙".into()],
            end: created + 13 * 86400,
            multi: false,
        };
        d.timeline.push(CachedPost {
            id: "cc".repeat(32),
            author_hex: "aa".repeat(32),
            device_hex: "bb".repeat(16),
            body: "未来の質問".into(),
            at,
            created_at: created,
            key_seq: 7,
            device_sequence: 6,
            refs: Vec::new(),
            cw: None,
            poll: Some(poll),
            poll_known: true,
        });
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert!(
            back.timeline[0].poll.is_some(),
            "未来日付の poll は署名済み created_at で再検証され再起動後も残る"
        );
    }

    #[test]
    fn republish_fields_roundtrip() {
        let mut d = AppData::new();
        d.profile_name = "なまえ".to_string();
        d.profile_bio = "自己紹介".to_string();
        d.last_identity_publish = 1_700_000_000;
        d.last_post_refresh = 1_700_000_123;
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(back.profile_name, "なまえ");
        assert_eq!(back.profile_bio, "自己紹介");
        assert_eq!(back.last_identity_publish, 1_700_000_000);
        assert_eq!(back.last_post_refresh, 1_700_000_123);
        // 旧形式(フィールドなし)は未公開扱い。
        let old = app_data_from_cbor(&app_data_to_cbor(&AppData::new()));
        assert!(old.profile_name.is_empty());
        assert_eq!(old.last_identity_publish, 0);
    }

    #[test]
    fn own_node_is_never_an_effective_node() {
        let mut d = AppData::new();
        let own_addr = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvw.onion:9393";
        d.nodes = vec!["127.0.0.1:9393".to_string()];
        d.discovered_nodes = vec![
            own_addr.to_uppercase(), // 大文字小文字の違いでもすり抜けない(しかも onion は除外)
            "192.0.2.1:9393".to_string(),
        ];
        let own = vec![own_addr.to_string()];
        let eff = effective_nodes(&d, &own);
        // 順序は 手動 → 公式シード → 自動発見。onion は実効ノードに入らない。
        let mut expected = vec!["127.0.0.1:9393".to_string()];
        expected.extend(builtin_seeds());
        expected.push("192.0.2.1:9393".to_string());
        assert_eq!(eff, expected);
        // 手動設定に入れても除外される(配送先として公開させない)。
        d.nodes.push(own_addr.to_string());
        assert!(!effective_nodes(&d, &own)
            .iter()
            .any(|a| is_own_node(a, &own)));
        // 自分のノードでなくても onion は実効ノードに入らない(手動 1 + 公式シード + 発見 1)。
        assert_eq!(effective_nodes(&d, &[]).len(), 2 + builtin_seeds().len());
    }

    #[test]
    fn builtin_seeds_are_unique_valid_clearnet_addresses() {
        assert!(BUILTIN_SEEDS.len() >= 2, "複数のフォールバックシードを持つ");
        let mut seen: Vec<&str> = Vec::new();
        for addr in BUILTIN_SEEDS {
            assert!(valid_node_addr(addr), "invalid builtin seed: {addr}");
            assert!(!is_onion_node_addr(addr), "onion seed is forbidden: {addr}");
            assert!(!seen.contains(addr), "duplicate builtin seed: {addr}");
            seen.push(addr);
        }
    }

    #[test]
    fn legacy_image_safety_default_true_migrates_to_off() {
        use kamelio_cbor::Value;
        // 旧版は既定オンを明示操作なしで "mise" に書いていたため、旧キーは無視して
        // 新キー "mis2" が無ければオフにする。
        let legacy = kamelio_cbor::encode(&Value::map(vec![("mise", Value::Uint(1))])).unwrap();
        assert!(!app_data_from_cbor(&legacy).mod_image_safety_enabled);
        let on = kamelio_cbor::encode(&Value::map(vec![("mis2", Value::Uint(1))])).unwrap();
        assert!(app_data_from_cbor(&on).mod_image_safety_enabled);
        let off = kamelio_cbor::encode(&Value::map(vec![("mis2", Value::Uint(0))])).unwrap();
        assert!(!app_data_from_cbor(&off).mod_image_safety_enabled);
    }

    #[test]
    fn legacy_lock_mins_default_15_migrates_to_off() {
        use kamelio_cbor::Value;
        // 旧版の既定 15 分は lk2 が無ければ「ロックしない」へ移行する。
        let legacy15 = kamelio_cbor::encode(&Value::map(vec![("lkm", Value::Uint(15))])).unwrap();
        assert_eq!(app_data_from_cbor(&legacy15).lock_mins, 0);
        // 旧版で明示的に選んだ 15 以外の値は維持する。
        let legacy30 = kamelio_cbor::encode(&Value::map(vec![("lkm", Value::Uint(30))])).unwrap();
        assert_eq!(app_data_from_cbor(&legacy30).lock_mins, 30);
        // 新形式で明示的に選んだ 15 分は維持する。
        let explicit15 = kamelio_cbor::encode(&Value::map(vec![
            ("lkm", Value::Uint(15)),
            ("lk2", Value::Uint(1)),
        ]))
        .unwrap();
        assert_eq!(app_data_from_cbor(&explicit15).lock_mins, 15);
        // 新形式で保存したデータの往復では 15 分がそのまま残る。
        let mut d = AppData::new();
        assert_eq!(d.lock_mins, 0);
        d.lock_mins = 15;
        assert_eq!(app_data_from_cbor(&app_data_to_cbor(&d)).lock_mins, 15);
    }

    #[test]
    fn onion_nodes_are_rejected_in_settings() {
        assert!(is_onion_node_addr("x.onion:9393"));
        assert!(is_onion_node_addr("X.ONION:9393"));
        assert!(is_onion_node_addr("x.onion.:9393"));
        assert!(is_onion_node_addr("X.ONION.:9393"));
        assert!(!is_onion_node_addr("1.2.3.4:9393"));
        assert!(reject_onion_nodes(&["1.2.3.4:9393".to_string()]).is_ok());
        assert!(reject_onion_nodes(&["1.2.3.4:9393".to_string(), "x.onion:9393".to_string()]).is_err());
        assert!(reject_onion_nodes(&["x.onion.:9393".to_string()]).is_err());
    }

    #[test]
    fn unknown_sender_messages_survive_reload() {
        let mut d = AppData::new();
        for (i, peer) in ["unknown:0123456789abcdef", "unknown:zz", "unknown:", "x"]
            .iter()
            .enumerate()
        {
            d.messages.push(StoredMessage {
                id: format!("m{i}"),
                peer_hex: peer.to_string(),
                from_me: false,
                body: "hi".into(),
                at: 1,
                atts: Vec::new(),
                unsent: false,
            });
        }
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        let peers: Vec<&str> = back.messages.iter().map(|m| m.peer_hex.as_str()).collect();
        assert_eq!(peers, vec!["unknown:0123456789abcdef"]);
    }

    #[test]
    fn legacy_message_without_delivery_state_decodes_as_sent() {
        use kamelio_cbor::Value;
        let peer = "11".repeat(32);
        let payload = kamelio_cbor::encode(&Value::map(vec![(
            "messages",
            Value::Array(vec![Value::map(vec![
                ("id", Value::text("legacy")),
                ("peer", Value::text(peer)),
                ("me", Value::Uint(1)),
                ("body", Value::text("旧形式")),
                ("at", Value::Uint(1)),
            ])]),
        )]))
        .unwrap();
        let d = app_data_from_cbor(&payload);
        assert_eq!(d.messages.len(), 1);
        assert!(!d.messages[0].unsent, "uns フィールドのない旧履歴は送信済み扱い");
    }

    #[test]
    fn app_data_roundtrip() {
        let mut d = sample_app_data();
        d.unverified_dm_reads.push(UnverifiedDmRead {
            tag: "unknown:0123456789abcdef".into(),
            account_hex: hex_encode(&[9u8; 32]),
            wm: 12345,
        });
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.nodes, d.nodes);
        assert_eq!(back.contacts.len(), 1);
        assert_eq!(back.contacts[0].display_name, "テスト相手");
        assert_eq!(back.contacts[0].devices.len(), 1);
        assert_eq!(back.messages.len(), 1);
        assert_eq!(back.messages[0].body, "こんにちは");
        assert!(back.messages[0].from_me);
        assert_eq!(back.unverified_dm_reads.len(), 1);
        assert_eq!(back.unverified_dm_reads[0].tag, "unknown:0123456789abcdef");
        assert_eq!(
            back.unverified_dm_reads[0].account_hex,
            hex_encode(&[9u8; 32])
        );
        assert_eq!(back.unverified_dm_reads[0].wm, 12345);
    }

    #[test]
    fn envelope_roundtrip() {
        let d = sample_app_data();
        let client = b"fake-client-snapshot";
        let app = app_data_to_cbor(&d);
        let env = wrap_envelope(client, &app);
        let (c, a) = unwrap_envelope(&env).unwrap();
        assert_eq!(&c[..], &client[..]);
        assert_eq!(a.nodes, d.nodes);
        assert_eq!(a.messages.len(), 1);
    }

    #[test]
    fn legacy_envelope_is_bare_snapshot() {
        // 旧形式: クライアントスナップショット(CBOR マップ)が直接入っている。
        // 先頭がマップのペイロードはクライアントとして返し、アプリデータは空。
        use kamelio_cbor::Value;
        let legacy =
            kamelio_cbor::encode(&Value::map(vec![("entropy", Value::bytes(vec![1u8; 32]))]))
                .unwrap();
        let (c, a) = unwrap_envelope(&legacy).unwrap();
        assert_eq!(&c[..], &legacy[..]);
        assert!(a.nodes.is_empty());
        assert!(a.contacts.is_empty());
    }

    #[test]
    fn comm_mode_roundtrip() {
        let mut d = AppData::new();
        d.comm_mode = CommMode::Relay;
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.comm_mode, CommMode::Relay);
        // モード情報がない古いデータは standard に落ちる。
        let d2 = AppData::new();
        let bytes2 = app_data_to_cbor(&d2);
        let back2 = app_data_from_cbor(&bytes2);
        assert_eq!(back2.comm_mode, CommMode::Standard);
        // 廃止した Onion / Strict は読み込み時に Standard へ読み替える。
        for legacy in ["onion", "strict"] {
            use kamelio_cbor::Value;
            let payload = kamelio_cbor::encode(&Value::map(vec![(
                "mode",
                Value::text(legacy),
            )]))
            .unwrap();
            assert_eq!(app_data_from_cbor(&payload).comm_mode, CommMode::Standard, "{legacy}");
            assert!(!app_data_from_cbor(&payload).tor_enabled, "{legacy}");
        }
    }

    #[test]
    fn tor_enabled_is_independent_of_comm_mode_and_default_false() {
        let mut d = AppData::new();
        assert!(!d.tor_enabled);
        d.comm_mode = CommMode::Relay;
        d.tor_enabled = true;
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(back.comm_mode, CommMode::Relay);
        // デスクトップ版(このテストのビルド)では保存した値が残る。
        assert!(back.tor_enabled);
        // 未知の値・旧データは false。
        let legacy = kamelio_cbor::encode(&kamelio_cbor::Value::map(vec![(
            "mode",
            kamelio_cbor::Value::text("standard"),
        )]))
        .unwrap();
        assert!(!app_data_from_cbor(&legacy).tor_enabled);
    }

    #[test]
    fn tor_route_fails_closed_instead_of_connecting_directly() {
        // Tor が止まっていても、Tor 経路のスナップショットは直通に落ちない。
        crate::platform::tor_stop();
        let dir = std::env::temp_dir().join(format!(
            "kamelio-tor-route-test-{}",
            std::process::id()
        ));
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        let route = NetRoute { tor: true };
        let err = match connect_node(&state, "127.0.0.1:9", route) {
            Err(e) => e,
            Ok(_) => panic!("must not fall back to a direct connection"),
        };
        assert!(
            err == crate::platform::TOR_NOT_READY || err == crate::platform::TOR_UNAVAILABLE,
            "{err}"
        );
        // 現在の設定が Tor 有効なら、古い直通スナップショットでも直通しない。
        with_app_data(&state, |d| d.tor_enabled = true).unwrap();
        let stale_direct = NetRoute { tor: false };
        let err = match connect_node(&state, "127.0.0.1:9", stale_direct) {
            Err(e) => e,
            Ok(_) => panic!("must not fall back to a direct connection"),
        };
        assert!(
            err == crate::platform::TOR_NOT_READY || err == crate::platform::TOR_UNAVAILABLE,
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tor_enabled_query_fails_closed_while_locked() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-tor-locked-test-{}",
            std::process::id()
        ));
        let state = AppState::new(dir.clone(), dir.join("kamelio-vault.bin"), None);
        // ロック中は Tor 設定を読めないため、更新確認が直接通信しないよう有効扱い。
        assert!(get_tor_enabled_core(&state));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_validation() {
        assert!(hex_to_account(&hex_encode(&[0u8; 32])).is_some());
        assert!(hex_to_account("zzzz").is_none());
        assert!(hex_to_account("abcd").is_none()); // 32 バイトでない
        assert!(hex_decode("abc").is_none()); // 奇数長
    }

    #[test]
    fn corrupt_app_data_does_not_panic() {
        // 壊れたバイト列・型違いの値でもパニックせず空に落ちる。
        let _ = app_data_from_cbor(&[0xff, 0x00, 0x01]);
        let _ = app_data_from_cbor(&[]);
        use kamelio_cbor::Value;
        let wrong_type = kamelio_cbor::encode(&Value::Uint(42)).unwrap();
        let out = app_data_from_cbor(&wrong_type);
        assert!(out.nodes.is_empty());
    }

    #[test]
    fn cbor_budget_sheds_cache_before_history() {
        let mut d = AppData::new();
        // 予算(8 MiB)を超えるように並べる。本文 4 万文字のタイムライン 300 件で約 12 MiB。
        for i in 0..300 {
            d.timeline.push(CachedPost {
                id: format!("t{i}"),
                author_hex: "a".into(),
                device_hex: "d".into(),
                body: "x".repeat(40_000),
                at: i as u64,
                created_at: i as u64,
                key_seq: i as u64,
                device_sequence: (i as u64).saturating_sub(1),
                refs: Vec::new(),
                cw: None,
                poll: None,
                poll_known: true,
            });
        }
        d.messages.push(StoredMessage {
            id: "m".into(),
            peer_hex: "p".into(),
            from_me: false,
            body: "大事なメッセージ".into(),
            at: 1,
            atts: Vec::new(),
            unsent: false,
        });
        enforce_cbor_budget(&mut d);
        assert!(app_data_to_cbor(&d).len() <= 8 * 1024 * 1024);
        // 再取得できるキャッシュは捨てられても、DM の履歴は残る。
        assert!(d.timeline.len() < 300);
        assert_eq!(d.messages.len(), 1);
    }

    #[test]
    fn unread_opened_roundtrip_and_rules() {
        let peer = hex_encode(&[7u8; 32]);
        let other = hex_encode(&[8u8; 32]);
        let self_hex = hex_encode(&[6u8; 32]);
        let group = hex_encode(&[9u8; 32]);
        let mut d = AppData::new();
        d.contacts.push(Contact {
            account_hex: peer.clone(),
            display_name: "相手".into(),
            devices: Vec::new(),
            bio: String::new(),
            avatar: String::new(),
            follow: true,
            verified_fp: String::new(),
            profile_version: 0,
        });

        // 自分の発言だけでは未読にならない。
        d.messages.push(StoredMessage {
            id: "own".into(),
            peer_hex: peer.clone(),
            from_me: true,
            body: "自分".into(),
            at: 100,
            atts: Vec::new(),
            unsent: false,
        });
        assert!(!dm_has_unread(&d, &peer));
        assert_eq!(unread_dm_count(&d), 0);

        // 相手の新しい発言で未読になり、開いた時刻以降でなければ未読に戻らない。
        d.messages.push(StoredMessage {
            id: "in1".into(),
            peer_hex: peer.clone(),
            from_me: false,
            body: "相手".into(),
            at: 200,
            atts: Vec::new(),
            unsent: false,
        });
        assert!(dm_has_unread(&d, &peer));
        assert_eq!(unread_dm_count(&d), 1);
        upsert_opened(&mut d.dm_opened, &peer, 300);
        assert!(!dm_has_unread(&d, &peer));
        d.messages.push(StoredMessage {
            id: "old".into(),
            peer_hex: peer.clone(),
            from_me: false,
            body: "遅れて届いた古い発言".into(),
            at: 250,
            atts: Vec::new(),
            unsent: false,
        });
        assert!(!dm_has_unread(&d, &peer));
        d.messages.push(StoredMessage {
            id: "in2".into(),
            peer_hex: peer.clone(),
            from_me: false,
            body: "新しい発言".into(),
            at: 400,
            atts: Vec::new(),
            unsent: false,
        });
        assert!(dm_has_unread(&d, &peer));

        // ミュートした相手では立たない。戻すと判定は残っている発言に従う。
        d.muted_accounts.push(peer.clone());
        assert!(!dm_has_unread(&d, &peer));
        assert_eq!(unread_dm_count(&d), 0);
        d.muted_accounts.pop();
        assert!(dm_has_unread(&d, &peer));

        // グループも同じく、自分の発言では立たず他メンバーの発言で立つ。
        d.group_messages.push(StoredGroupMessage {
            id: "g-own".into(),
            group_hex: group.clone(),
            sender_hex: self_hex.clone(),
            body: "自分".into(),
            at: 100,
            mid: None,
            reply: None,
        });
        assert!(!group_has_unread(&d, &group, &self_hex));
        d.group_messages.push(StoredGroupMessage {
            id: "g-in".into(),
            group_hex: group.clone(),
            sender_hex: other.clone(),
            body: "他メンバー".into(),
            at: 200,
            mid: None,
            reply: None,
        });
        assert!(group_has_unread(&d, &group, &self_hex));
        upsert_opened(&mut d.group_opened, &group, 300);
        assert!(!group_has_unread(&d, &group, &self_hex));
        d.muted_accounts.push(other.clone());
        d.group_messages.push(StoredGroupMessage {
            id: "g-muted".into(),
            group_hex: group.clone(),
            sender_hex: other.clone(),
            body: "ミュートしたメンバー".into(),
            at: 400,
            mid: None,
            reply: None,
        });
        assert!(!group_has_unread(&d, &group, &self_hex));

        // Vault の CBOR に残り、返信を省く表示設定の既定は false。
        d.public_hide_replies = true;
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(opened_at(&back.dm_opened, &peer), 300);
        assert_eq!(opened_at(&back.group_opened, &group), 300);
        assert!(back.public_hide_replies);
        assert!(!app_data_from_cbor(&app_data_to_cbor(&AppData::new())).public_hide_replies);

        // 開いた記録は LRU で 256 件に有界。
        let mut items = Vec::new();
        for i in 0..(MAX_OPENED + 20) {
            upsert_opened(&mut items, &format!("{i:064x}"), i as u64);
        }
        assert_eq!(items.len(), MAX_OPENED);
        assert!(!items.iter().any(|(k, _)| k == &format!("{:064x}", 0)));
        assert!(items
            .iter()
            .any(|(k, _)| k == &format!("{:064x}", MAX_OPENED + 19)));
    }

    #[test]
    fn small_app_data_is_not_shed() {
        let mut d = sample_app_data();
        let before = app_data_to_cbor(&d).len();
        enforce_cbor_budget(&mut d);
        assert_eq!(app_data_to_cbor(&d).len(), before);
    }

    #[test]
    fn trim_timeline_preserves_own_replies_under_flood() {
        let self_hex = "a".repeat(64);
        let peer_hex = "b".repeat(64);
        let mut tl = Vec::new();
        // 自分の古い返信を 10 件入れる。
        for i in 0..10u64 {
            tl.push(CachedPost {
                id: format!("own-reply-{i}"),
                author_hex: self_hex.clone(),
                device_hex: "1".repeat(32),
                body: format!("my reply {i}"),
                at: 100 + i,
                created_at: 100 + i,
                key_seq: i,
                device_sequence: i,
                refs: vec![format!("re:{peer_hex}.{}.0.target", "2".repeat(32))],
                cw: None,
                poll: None,
                poll_known: true,
            });
        }
        // 他アカウントの新しい投稿を上限超え(MAX_TIMELINE_CACHE + 200 件)流し込む。
        for i in 0..(MAX_TIMELINE_CACHE as u64 + 200) {
            tl.push(CachedPost {
                id: format!("peer-post-{i}"),
                author_hex: peer_hex.clone(),
                device_hex: "2".repeat(32),
                body: format!("peer {i}"),
                at: 10_000 + i,
                created_at: 10_000 + i,
                key_seq: i,
                device_sequence: i,
                refs: Vec::new(),
                cw: None,
                poll: None,
                poll_known: true,
            });
        }
        trim_timeline(&mut tl, &self_hex);
        assert_eq!(tl.len(), MAX_TIMELINE_CACHE);
        for i in 0..10u64 {
            assert!(
                tl.iter().any(|p| p.id == format!("own-reply-{i}")),
                "own reply {i} should be preserved"
            );
        }
    }

    #[test]
    fn operator_node_is_normalized_and_restricted_to_public_ip_literals() {
        assert_eq!(normalize_operator_node("").unwrap(), "");
        assert_eq!(
            normalize_operator_node(" 8.8.8.8:9393 ").unwrap(),
            "8.8.8.8:9393"
        );
        assert_eq!(
            normalize_operator_node("[2606:4700:4700:0:0:0:0:1111]:9393").unwrap(),
            "[2606:4700:4700::1111]:9393"
        );
        let long = format!("8.8.8.8:{}", "9".repeat(64));
        for bad in [
            "127.0.0.1:9393",
            "192.168.1.2:9393",
            "10.0.0.1:9393",
            "169.254.1.1:9393",
            "100.64.0.1:9393",
            "203.0.113.10:9393",
            "[::1]:9393",
            "[fe80::1]:9393",
            "example.com:9393",
            "abc.onion:9393",
            "8.8.8.8:0",
            "8.8.8.8",
            "8.8.8.8:9393/evil",
            long.as_str(),
        ] {
            assert!(
                normalize_operator_node(bad).is_err(),
                "should reject {bad}: {:?}",
                normalize_operator_node(bad)
            );
        }
        let mut d = AppData::new();
        d.operator_nodes = vec![
            "[2606:4700:4700:0:0:0:0:1111]:9393".into(),
            "8.8.8.8:9393".into(),
        ];
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        assert_eq!(
            back.operator_nodes,
            vec![
                "[2606:4700:4700::1111]:9393".to_string(),
                "8.8.8.8:9393".to_string()
            ]
        );
        // 不正な値は Vault に書かず、読み込みでも落とす。
        let mut bad = AppData::new();
        bad.operator_nodes = vec!["127.0.0.1:9393".into(), "8.8.8.8:9393".into()];
        let back = app_data_from_cbor(&app_data_to_cbor(&bad));
        assert_eq!(back.operator_nodes, vec!["8.8.8.8:9393".to_string()]);
        // 旧キー opnode のみの Vault も 1 件として読む。
        let legacy = kamelio_cbor::Value::map(vec![
            ("nodes", kamelio_cbor::Value::Array(Vec::new())),
            ("opnode", kamelio_cbor::Value::text("8.8.8.8:9393".to_string())),
        ]);
        let legacy_bytes = kamelio_cbor::encode(&legacy).unwrap();
        let parsed = app_data_from_cbor(&legacy_bytes);
        assert_eq!(parsed.operator_nodes, vec!["8.8.8.8:9393".to_string()]);
    }

    #[test]
    fn operator_verification_requires_operator_and_advertise_match() {
        let acct = "ab".repeat(32);
        let other = "cd".repeat(32);
        let addr = "8.8.8.8:9393";
        let info = |operator: Option<&str>, advertise: Option<&str>| kamelio_net::http::NodeInfo {
            operator: operator.map(str::to_string),
            advertise: advertise.map(str::to_string),
            ..Default::default()
        };
        assert!(node_info_matches_operator(
            addr,
            &acct,
            &info(Some(&acct), Some(addr))
        ));
        // advertise が無い・違うアドレスを指す場合は確認済みにしない。
        assert!(!node_info_matches_operator(
            addr,
            &acct,
            &info(Some(&acct), None)
        ));
        assert!(!node_info_matches_operator(
            addr,
            &acct,
            &info(Some(&acct), Some("1.1.1.1:9393"))
        ));
        // 別アカウントの operator では確認済みにしない。
        assert!(!node_info_matches_operator(
            addr,
            &acct,
            &info(Some(&other), Some(addr))
        ));
        // IPv6 の標準形でも一致を判定する。
        assert!(node_info_matches_operator(
            "[2606:4700:4700:0:0:0:0:1111]:9393",
            &acct,
            &info(Some(&acct), Some("[2606:4700:4700::1111]:9393"))
        ));
        // 複数ノードは正規化・重複除去・上限 4 件。
        assert_eq!(
            normalize_operator_nodes(&[
                " 8.8.8.8:9393 ".to_string(),
                "8.8.8.8:9393".to_string(),
                "1.1.1.1:9393".to_string()
            ])
            .unwrap(),
            vec!["8.8.8.8:9393".to_string(), "1.1.1.1:9393".to_string()]
        );
        let too_many: Vec<String> = (0..5).map(|i| format!("8.8.8.{}:9393", i + 1)).collect();
        assert!(normalize_operator_nodes(&too_many).is_err());
    }

    #[test]
    fn os_notification_paths_are_safe() {
        let notif = |kind: &str, actor: &str, post_key: &str| Notif {
            id: format!("n-{kind}"),
            kind: kind.to_string(),
            actor_hex: actor.to_string(),
            post_key: post_key.to_string(),
            text: String::new(),
            at: 1,
            event_at: 1,
        };
        let actor = "ab".repeat(32);
        assert_eq!(
            notification_path(&notif("like", &actor, "aa.bb.1.cc")),
            "/post/aa.bb.1.cc"
        );
        assert_eq!(
            notification_path(&notif("like", &actor, "../../settings")),
            "/notifications"
        );
        assert_eq!(
            notification_path(&notif("dm", &actor, "")),
            format!("/messages/{actor}")
        );
        assert_eq!(
            notification_path(&notif("dm", "unknown:abc", "")),
            "/messages"
        );
        assert_eq!(notification_path(&notif("group_message", "", "")), "/groups");
        assert_eq!(
            notification_path(&notif("device_linked", "", "")),
            "/settings?tab=security"
        );
        assert_eq!(
            notification_path(&notif("follow", &actor, "")),
            format!("/u/{actor}")
        );
    }
}

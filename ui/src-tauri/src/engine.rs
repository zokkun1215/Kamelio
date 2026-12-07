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
use kamelio_crypto::x25519::X25519PublicKey;
use kamelio_core::keys::AccountId;
use kamelio_core::mailbox::{self, MailboxOp};
use kamelio_core::objects::Destination;
use kamelio_net::protocol::mailbox_id_for;
use kamelio_net::{BoxedNodeClient, NodeClient};
use kamelio_tor::addr::NodeAddr;
use kamelio_tor::mode::CommMode;
use kamelio_tor::policy::{CommPolicy, Decision};
use serde::Serialize;

use crate::{now, persist_vault, AppState};

// 子モジュールのパスは明示する(ブラウザ版は #[path] でこのファイルを取り込むため、
// 暗黙の探索位置がネイティブと変わる)。
#[path = "engine/groups.rs"]
pub(crate) mod groups;
#[path = "engine/media.rs"]
pub(crate) mod media;
#[path = "engine/devices.rs"]
pub(crate) mod devices;
#[path = "engine/social.rs"]
pub(crate) mod social;
#[path = "engine/extras.rs"]
pub(crate) mod extras;
#[path = "engine/nodes.rs"]
pub(crate) mod nodes;
// ネイティブのコマンドは engine::hosting::{get,set}_node_hosting(ブラウザ版は engine 直下の代替)。
#[cfg(not(kamelio_web))]
#[path = "engine/hosting.rs"]
pub(crate) mod hosting;
#[cfg(not(kamelio_web))]
use hosting::{gossip_own_node, start_node_hosting_in_background, vouch_hosted_peers};
#[cfg(all(test, not(kamelio_web)))]
#[path = "engine/e2e_tests.rs"]
mod e2e_tests;
pub use social::PostInfo;

// ---------------------------------------------------------------------------
// アプリデータ(Vault 内永続化)
// ---------------------------------------------------------------------------

/// 連絡先の端末情報。検証鍵は受信メッセージの帰属判定に使う。
#[derive(Clone)]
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
}

/// ブックマーク(手元だけ)。キャッシュから消えても表示できるよう内容も持つ。
#[derive(Clone)]
pub struct Bookmark {
    pub key: String,
    pub author_hex: String,
    pub body: String,
    pub at: u64,
    pub atts: Vec<String>,
}

/// 同じアカウントにリンクした自分の別端末(§18)。端末リストの組み立てに使う。
#[derive(Clone)]
pub struct OwnDevice {
    pub device_hex: String,
    pub vk_hex: String,
    pub ikx_hex: String,
    pub pq_hex: String,
    pub added: u64,
}

#[derive(Clone)]
pub struct StoredGroupMessage {
    pub id: String,
    pub group_hex: String,
    pub sender_hex: String,
    pub body: String,
    pub at: u64,
}

/// Vault にクライアント状態と一緒に保存するアプリ側データ。
/// 容量は利用者の操作でしか増えないが、上限を設けてスナップショットが
/// Vault 上限(16 MiB)を超えないようにする。
pub struct AppData {
    pub nodes: Vec<String>,
    pub contacts: Vec<Contact>,
    pub messages: Vec<StoredMessage>,
    /// 通信モード(§5)。既定は standard。
    pub comm_mode: CommMode,
    /// 端末リストの公開版(単調増加)。ノードは同版の再公開を拒否するため、
    /// 公開のたびに進める。ローカルで管理し、ノードの巻き戻しに騙されない。
    pub device_list_version: u64,
    /// プレキーバンドルの公開 epoch(同じく単調増加が必要)。
    pub bundle_epoch: u64,
    /// ピア交換で自動発見したノード(到達確認済みのものだけ)。
    /// 手動設定 nodes とは別に保持し、UI で区別できるようにする。
    pub discovered_nodes: Vec<String>,
    /// ノードごとの接続の記録(順番の決定・落ちたノードを避けるため。`nodes.rs`)。
    pub node_health: Vec<nodes::NodeHealth>,
    /// このアプリをノードとして公開するか(オニオンサービス)。
    pub node_hosting: bool,
    /// 最後に公開した表示名・自己紹介(自動再公開に使う)。空なら未公開。
    pub profile_name: String,
    pub profile_bio: String,
    /// 識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を最後に公開した時刻。
    pub last_identity_publish: u64,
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
    /// 公開プロフィールのアバター参照(空 = なし)。自動再公開でも同じものを出す。
    pub profile_avatar: String,
    /// 通知(新しい順ではなく追加順。上限つき)。
    pub notifications: Vec<Notif>,
    /// 通知を最後に見た時刻(これより新しいものが未読)。
    pub notif_seen_at: u64,
    /// 自分がいいね・リポストした投稿のキー(表示の正本。キャッシュが間引かれても残る)。
    pub my_likes: Vec<String>,
    pub my_reposts: Vec<String>,
    pub bookmarks: Vec<Bookmark>,
    /// 自分が公開した添付(投稿・アバター)。保管期限の延長に使う。
    pub own_attachments: Vec<String>,
    pub last_attachment_refresh: u64,
    /// リンク済みの自分の別端末。
    pub own_devices: Vec<OwnDevice>,
    /// 解除した自分の端末(端末リストを組み直すときに戻さない)。
    pub revoked_devices: Vec<String>,
    /// この端末が最後に公開に成功した端末リストの版(0 = 未公開)。
    pub own_dl_published: u64,
    /// この端末が別の端末から解除された(以後は公開・送信しない)。
    pub device_revoked: bool,
    /// 自分の投稿を「みんなの投稿」に載せる(既定でオン。投稿の visibility を "listed" にする)。
    pub list_publicly: bool,
    /// 削除した自分の投稿のキー(期限延長で置き直さない・表示しない)。
    pub deleted_posts: Vec<String>,
    /// 自分をフォローしているアカウント(フォローの通知を確かめたもの。手元だけ)。
    pub followers: Vec<extras::Follower>,
    /// 自分の投稿への反応・自分へのメンション(相手からの通知で確かめた投稿)。
    /// フォローしていない相手の反応も数と返信の表示に使う。
    pub inbound: Vec<CachedPost>,
    /// 固定した自分の投稿のキー(空 = 無し)とヘッダー画像の参照。プロフィールの拡張で公開する。
    pub pinned_post: String,
    pub profile_header: String,
    /// プロフィールの拡張の公開版(単調増加)。
    pub profile_ext_version: u64,
    /// ミュートした語句とアカウント(手元だけ)。
    pub muted_words: Vec<String>,
    pub muted_accounts: Vec<String>,
    /// リスト(手元だけ。メンバーの投稿も同期する)。
    pub lists: Vec<extras::UserList>,
    /// まだ確かめていない相手からの通知(フォロー・解除・反応)。受信の ack より前に
    /// 永続化するので、1 回の受信で確かめきれなかった分も失わない(上限つき)。
    pub pending_claims: Vec<social::Claim>,
    /// 配布・通知が済んでいない自分の投稿(extras::PendingPost)。
    pub pending_posts: Vec<extras::PendingPost>,
}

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
            device_list_version: 0,
            bundle_epoch: 0,
            discovered_nodes: Vec::new(),
            node_health: Vec::new(),
            node_hosting: false,
            profile_name: String::new(),
            profile_bio: String::new(),
            last_identity_publish: 0,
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
            profile_avatar: String::new(),
            notifications: Vec::new(),
            notif_seen_at: 0,
            my_likes: Vec::new(),
            my_reposts: Vec::new(),
            bookmarks: Vec::new(),
            own_attachments: Vec::new(),
            last_attachment_refresh: 0,
            own_devices: Vec::new(),
            revoked_devices: Vec::new(),
            own_dl_published: 0,
            device_revoked: false,
            list_publicly: true,
            deleted_posts: Vec::new(),
            followers: Vec::new(),
            inbound: Vec::new(),
            pinned_post: String::new(),
            profile_header: String::new(),
            profile_ext_version: 0,
            muted_words: Vec::new(),
            muted_accounts: Vec::new(),
            lists: Vec::new(),
            pending_claims: Vec::new(),
            pending_posts: Vec::new(),
        }
    }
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

#[derive(Clone)]
pub struct CachedPost {
    pub id: String,
    pub author_hex: String,
    /// 署名した端末(端末リストから外れたら表示しない)。
    pub device_hex: String,
    pub body: String,
    pub at: u64,
    /// ノード上の投稿キーの連番部分(他の投稿から参照するときに使う)。
    pub key_seq: u64,
    /// 投稿の参照(返信先・リポスト・いいね・添付。social.rs の形式)。
    pub refs: Vec<String>,
}

/// 使い捨てプレキー(X25519・ML-KEM それぞれ)の在庫。消費されたら補充して
/// バンドルを出し直す(`refresh_bundle_if_consumed`)。
pub(crate) const PREKEY_STOCK: usize = 20;

/// 自動発見ノードの保持上限。
const MAX_DISCOVERED: usize = 32;
/// タイムライン同期の位置の保持上限((連絡先 + 自分 + リストだけのメンバー) × 端末)。
const MAX_FEED_CURSORS: usize = (MAX_CONTACTS + 1 + extras::MAX_LIST_ONLY_SYNC) * MAX_DEVICES_PER_AUTHOR;
/// タイムラインで同期する 1 人あたりの端末数の上限。
const MAX_DEVICES_PER_AUTHOR: usize = 8;
/// 手元に保持する投稿の上限(Vault の容量を圧迫しないよう、新しいものから)。
const MAX_TIMELINE_CACHE: usize = 400;
/// 相手を探すときだけ使うノードの保持上限。
const MAX_LOOKUP_NODES: usize = 16;
/// 手元に保持する投稿本文の合計の上限(バイト)。
const MAX_TIMELINE_BYTES: usize = 1024 * 1024;
/// ブロックの保持上限。
const MAX_BLOCKED: usize = 1000;
/// 保存する表示名・自己紹介の上限(文字数)。
const MAX_PROFILE_CHARS: usize = 1024;

/// ノードアドレスの形式検査(kamelio-delivery::valid_node_addr と同じ規則)。
/// 到達性は別途プローブで確認する。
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

/// このアプリがホストしているノードのアドレスを記録するファイル(Vault と同じ
/// ディレクトリ。ホスティングはマシン単位の属性なので、アカウントをまたいで共有)。
/// onion アドレスは arti キーストアの鍵から決まり再起動後も変わらないので、
/// 記録しておけばサービスの起動前(Tor のブートストラップ中)でも除外できる。
/// 中身は公開アドレスで秘密ではない(鍵自体は既に同じマシンのキーストアにある)。
const OWN_NODE_FILE: &str = "own-node.txt";

/// 自分がホストしている(または過去にホストした)ノードのアドレス一覧。
fn own_node_addrs(state: &AppState) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(h) = state.hosting_onion.lock() {
        if let Some(a) = h.as_ref() {
            out.push(a.clone());
        }
    }
    if let Ok(body) = crate::platform::read_to_string(&state.vault_dir.join(OWN_NODE_FILE)) {
        for l in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if !is_own_node(l, &out) {
                out.push(l.to_owned());
            }
        }
    }
    out
}

fn is_own_node(addr: &str, own: &[String]) -> bool {
    own.iter().any(|o| o.eq_ignore_ascii_case(addr.trim()))
}

/// 自分のノードのアドレスを記録し、現在のアカウントの発見済み一覧から取り除く。
#[cfg(not(kamelio_web))]
fn remember_own_node(state: &AppState, addr: &str) {
    let path = state.vault_dir.join(OWN_NODE_FILE);
    let mut known: Vec<String> = crate::platform::read_to_string(&path)
        .map(|b| b.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default();
    if !is_own_node(addr, &known) {
        known.push(addr.to_owned());
        // 失敗しても動作には影響しない(実行中は hosting_onion で除外される)。
        let _ = crate::platform::write(&path, (known.join("\n") + "\n").as_bytes());
    }
    let own = vec![addr.to_owned()];
    let changed = with_app_data(state, |d| {
        let before = d.discovered_nodes.len();
        d.discovered_nodes.retain(|a| !is_own_node(a, &own));
        d.discovered_nodes.len() != before
    });
    if let Ok(true) = changed {
        let _ = crate::persist_vault(state);
    }
}

/// 相手を探すときに当たるノード: 実効ノードの後ろに探索専用のノードを足したもの。
/// 自分の接続先・登録先・配送先には `effective_nodes` を使うこと。
fn search_nodes(d: &AppData, own: &[String]) -> Vec<String> {
    let mut out = effective_nodes(d, own);
    for n in &d.lookup_nodes {
        if !out.contains(n) && !is_own_node(n, own) {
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
    let seeds = pick(&builtin_seeds());
    let discovered = pick(&d.discovered_nodes);
    nodes::order_effective(d, manual, seeds, discovered, MAX_EFFECTIVE)
}

/// メッセージ履歴の上限(全体)。古いものから落とす。
const MAX_MESSAGES: usize = 2000;

const MAX_CONTACTS: usize = 200;
const MAX_NODES: usize = 8;

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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
    kamelio_cbor::Value::Array(v.iter().map(|t| kamelio_cbor::Value::text(t.clone())).collect())
}

pub fn app_data_to_cbor(d: &AppData) -> Vec<u8> {
    use kamelio_cbor::Value;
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
        CommMode::Onion => "onion",
        CommMode::Strict => "strict",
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
        ("dlver", Value::Uint(d.device_list_version)),
        ("bepoch", Value::Uint(d.bundle_epoch)),
        ("nhost", Value::Uint(d.node_hosting as u64)),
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
        ("pname", Value::text(d.profile_name.clone())),
        ("pbio", Value::text(d.profile_bio.clone())),
        ("idpub", Value::Uint(d.last_identity_publish)),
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
                        Value::map(vec![
                            ("id", Value::text(p.id.clone())),
                            ("a", Value::text(p.author_hex.clone())),
                            ("d", Value::text(p.device_hex.clone())),
                            ("body", Value::text(p.body.clone())),
                            ("at", Value::Uint(p.at)),
                            ("k", Value::Uint(p.key_seq)),
                            ("r", texts(&p.refs)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "blk",
            Value::Array(d.blocked.iter().map(|b| Value::text(b.clone())).collect()),
        ),
        (
            "lkn",
            Value::Array(d.lookup_nodes.iter().map(|n| Value::text(n.clone())).collect()),
        ),
        ("nh", nodes::encode(d)),
        (
            "blkvk",
            Value::Array(
                d.blocked_vks
                    .iter()
                    .map(|(a, vk)| Value::map(vec![("a", Value::text(a.clone())), ("vk", Value::text(vk.clone()))]))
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
                        ])
                    })
                    .collect(),
            ),
        ),
        ("nsa", Value::Uint(d.notif_seen_at)),
        ("mlk", texts(&d.my_likes)),
        ("mrp", texts(&d.my_reposts)),
        (
            "bmk",
            Value::Array(
                d.bookmarks
                    .iter()
                    .map(|b| {
                        Value::map(vec![
                            ("k", Value::text(b.key.clone())),
                            ("a", Value::text(b.author_hex.clone())),
                            ("body", Value::text(b.body.clone())),
                            ("at", Value::Uint(b.at)),
                            ("att", texts(&b.atts)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("oat", texts(&d.own_attachments)),
        ("latr", Value::Uint(d.last_attachment_refresh)),
        (
            "odev",
            Value::Array(
                d.own_devices
                    .iter()
                    .map(|o| {
                        Value::map(vec![
                            ("d", Value::text(o.device_hex.clone())),
                            ("vk", Value::text(o.vk_hex.clone())),
                            ("ikx", Value::text(o.ikx_hex.clone())),
                            ("pq", Value::text(o.pq_hex.clone())),
                            ("at", Value::Uint(o.added)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("rdev", texts(&d.revoked_devices)),
        ("odp", Value::Uint(d.own_dl_published)),
        ("drv", Value::Uint(d.device_revoked as u64)),
        ("lpub", Value::Uint(d.list_publicly as u64)),
    ]);
    kamelio_cbor::encode(&Value::map(fields)).unwrap_or_default()
}

/// アプリデータの CBOR が Vault に収まるよう、収集物を古い方から間引く。
/// Vault のペイロード(16 MiB)にはクライアントスナップショットも入るので、
/// アプリデータはその半分までに抑える。再取得できるタイムラインキャッシュを
/// まず捨て、次に通知で確かめた投稿、足りなければグループ・DM の古いものを捨てる。
/// (これをしないと、履歴の増えた Vault がデコード上限とシール上限の間で
/// 読めない・書けない状態に陥る)
pub fn enforce_cbor_budget(d: &mut AppData) {
    const APP_DATA_BUDGET: usize = 8 * 1024 * 1024;
    if app_data_to_cbor(d).len() <= APP_DATA_BUDGET {
        return;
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
        } else {
            break;
        }
        if app_data_to_cbor(d).len() <= APP_DATA_BUDGET {
            break;
        }
    }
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
    let Ok(v) = kamelio_cbor::decode_with_limits(bytes, kamelio_core::vault::MAX_PAYLOAD_LEN, 64)
    else {
        return out;
    };
    out.nodes = ad_texts(&v, "nodes");
    out.nodes.truncate(MAX_NODES);
    out.discovered_nodes = ad_texts(&v, "dnodes");
    out.node_hosting = v.get_uint("nhost").unwrap_or(0) != 0;
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("psg") {
        for i in items {
            if let Some(g) = i.get("g").and_then(|x| x.as_text()) {
                out.pending_seed_groups.push(PendingSeedDist {
                    group_hex: g.to_string(),
                    rounds: i.get_uint("r").unwrap_or(0) as u8,
                    last_attempt: i.get_uint("la").unwrap_or(0),
                    started: i.get_uint("st").unwrap_or(0),
                });
            }
        }
    }
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("gmsgs") {
        for i in items {
            let (Some(id), Some(group), Some(sender), Some(body)) = (
                i.get("id").and_then(|x| x.as_text()),
                i.get("group").and_then(|x| x.as_text()),
                i.get("sender").and_then(|x| x.as_text()),
                i.get("body").and_then(|x| x.as_text()),
            ) else {
                continue;
            };
            out.group_messages.push(StoredGroupMessage {
                id: id.to_string(),
                group_hex: group.to_string(),
                sender_hex: sender.to_string(),
                body: body.to_string(),
                at: i.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.profile_name = v.get_text("pname").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect();
    out.profile_bio = v.get_text("pbio").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect();
    out.last_identity_publish = v.get_uint("idpub").unwrap_or(0);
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
            let (Some(id), Some(a), Some(body)) = (p.get_text("id"), p.get_text("a"), p.get_text("body"))
            else {
                continue;
            };
            out.timeline.push(CachedPost {
                id: id.to_string(),
                author_hex: a.to_string(),
                device_hex: p.get_text("d").unwrap_or("").to_string(),
                body: body.to_string(),
                at: p.get_uint("at").unwrap_or(0),
                key_seq: p.get_uint("k").unwrap_or(0),
                refs: ad_texts(p, "r"),
            });
        }
    }
    out.blocked = ad_texts(&v, "blk");
    out.blocked.retain(|b| hex_to_account(b).is_some());
    out.blocked.truncate(MAX_BLOCKED);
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
    out.bundle_epoch = v.get_uint("bepoch").unwrap_or(0);
    out.comm_mode = match v.get_text("mode") {
        Some("relay") => CommMode::Relay,
        Some("onion") => CommMode::Onion,
        Some("strict") => CommMode::Strict,
        _ => CommMode::Standard,
    };
    if let Some(Value::Array(items)) = v.get("contacts") {
        for c in items.iter().take(MAX_CONTACTS) {
            let account = c.get("account").and_then(|x| x.as_text()).unwrap_or("");
            let name = c.get("name").and_then(|x| x.as_text()).unwrap_or("");
            if hex_to_account(account).is_none() {
                continue;
            }
            let mut devices = Vec::new();
            if let Some(Value::Array(ds)) = c.get("devices") {
                for d in ds {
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
                bio: c.get_text("bio").unwrap_or("").chars().take(MAX_PROFILE_CHARS).collect(),
                avatar: c.get_text("av").unwrap_or("").to_string(),
                // 以前の版の連絡先はすべてタイムラインに表示していた。
                follow: c.get_uint("fo").unwrap_or(1) != 0,
                verified_fp: c.get_text("vfp").unwrap_or("").to_string(),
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
            });
        }
    }
    out.notif_seen_at = v.get_uint("nsa").unwrap_or(0);
    out.my_likes = ad_texts(&v, "mlk");
    out.my_likes.truncate(MAX_REACTIONS);
    out.my_reposts = ad_texts(&v, "mrp");
    out.my_reposts.truncate(MAX_REACTIONS);
    if let Some(Value::Array(items)) = v.get("bmk") {
        for b in items.iter().take(MAX_BOOKMARKS) {
            let (Some(k), Some(a)) = (b.get_text("k"), b.get_text("a")) else {
                continue;
            };
            out.bookmarks.push(Bookmark {
                key: k.to_string(),
                author_hex: a.to_string(),
                body: b.get_text("body").unwrap_or("").to_string(),
                at: b.get_uint("at").unwrap_or(0),
                atts: ad_texts(b, "att"),
            });
        }
    }
    out.own_attachments = ad_texts(&v, "oat");
    out.own_attachments.truncate(MAX_OWN_ATTACHMENTS);
    out.last_attachment_refresh = v.get_uint("latr").unwrap_or(0);
    if let Some(Value::Array(items)) = v.get("odev") {
        for o in items.iter().take(kamelio_client::social::MAX_LINKED_DEVICES) {
            let (Some(dv), Some(vk), Some(ikx), Some(pq)) =
                (o.get_text("d"), o.get_text("vk"), o.get_text("ikx"), o.get_text("pq"))
            else {
                continue;
            };
            out.own_devices.push(OwnDevice {
                device_hex: dv.to_string(),
                vk_hex: vk.to_string(),
                ikx_hex: ikx.to_string(),
                pq_hex: pq.to_string(),
                added: o.get_uint("at").unwrap_or(0),
            });
        }
    }
    out.revoked_devices = ad_texts(&v, "rdev");
    out.revoked_devices.truncate(64);
    out.own_dl_published = v.get_uint("odp").unwrap_or(0);
    out.device_revoked = v.get_uint("drv").unwrap_or(0) != 0;
    out.list_publicly = v.get_uint("lpub").unwrap_or(1) != 0;
    extras::decode(&v, &mut out);
    if let Some(Value::Array(items)) = v.get("messages") {
        for m in items {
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
                });
            }
        }
    }
    out
}

// --- Vault エンベロープ ---
//
// 形式: CBOR 配列 [1, client_snapshot_bytes, app_data_bytes]。
// 旧形式はクライアントスナップショットのマップが直接入っている。
// トップレベルが配列かマップかで確実に見分けられる。

pub fn wrap_envelope(client_snapshot: &[u8], app_data: &[u8]) -> Vec<u8> {
    use kamelio_cbor::Value;
    kamelio_cbor::encode(&Value::Array(vec![
        Value::Uint(1),
        Value::bytes(client_snapshot.to_vec()),
        Value::bytes(app_data.to_vec()),
    ]))
    .unwrap_or_default()
}

/// エンベロープを開く。戻り値は (client_snapshot, app_data)。
/// 旧形式(クライアントのみ)なら app_data は空。
pub fn unwrap_envelope(payload: &[u8]) -> Result<(Vec<u8>, AppData), String> {
    use kamelio_cbor::Value;
    let v = kamelio_cbor::decode_with_limits(
        payload,
        kamelio_client::snapshot::MAX_SNAPSHOT_LEN,
        kamelio_cbor::DEFAULT_MAX_DEPTH,
    )
    .map_err(|_| "bad vault payload")?;
    if let Value::Array(items) = &v {
        if items.len() == 3 && items[0].as_uint() == Some(1) {
            let client = items[1]
                .as_bytes()
                .ok_or("bad envelope client")?
                .to_vec();
            let app = items[2].as_bytes().ok_or("bad envelope app")?;
            return Ok((client, app_data_from_cbor(app)));
        }
    }
    // 旧形式: payload 全体がクライアントスナップショット。
    // 先頭バイトがマップ(0xa0-0xbf 系)であることを確認し、配列なら不正とする。
    if matches!(&v, Value::Map(_)) {
        return Ok((payload.to_vec(), AppData::new()));
    }
    Err("bad vault payload".into())
}

// ---------------------------------------------------------------------------
// ノード接続ヘルパー
// ---------------------------------------------------------------------------

/// このアドレスへの接続が Tor 経由になるか(今の通信モードで)。
fn routes_via_tor(state: &AppState, addr: &str) -> bool {
    let Ok(parsed) = NodeAddr::parse(addr) else {
        return false;
    };
    let mode = state
        .app_data
        .lock()
        .map(|d| d.comm_mode)
        .unwrap_or(CommMode::Standard);
    matches!(CommPolicy::new(mode).decide(&parsed), Decision::AllowTor)
}

/// Tor ランタイムを(必要なら起動して)共有で得る。ロックは起動の間だけ持ち、接続中は
/// 持たない(以前は接続の間ずっと持っていたため、受信処理の Tor 接続が投稿などを
/// 最大 60 秒ずつ待たせていた)。
pub(crate) fn tor_runtime(state: &AppState) -> Result<std::sync::Arc<crate::platform::TorRuntime>, String> {
    let mut guard = state.tor.lock().map_err(|_| "lock poisoned")?;
    if guard.is_none() {
        let rt = crate::platform::TorRuntime::bootstrap()
            .map_err(|_| "tor bootstrap failed".to_string())?;
        *guard = Some(std::sync::Arc::new(rt));
    }
    guard.clone().ok_or_else(|| "tor unavailable".to_string())
}

/// ポリシー判定(§5/§6.2)を経てノードに接続する。
///
/// - clearnet アドレス: モードが許せば直接接続
/// - .onion アドレス、または Onion/Strict モード: 内蔵 arti 経由。
///   Tor ランタイムのブートストラップは初回だけ数十秒かかるため、
///   AppState に保持して使い回す。Tor 接続に失敗しても clearnet に
///   フォールバックしない(§5.3 のフェイルクローズ)。
///
/// 続けてつながらなかったノードは、間隔が明けるまで接続せずにすぐ断る(`nodes.rs`。
/// 落ちたノードで受信・投稿を毎回待たせない)。結果はノードの記録に残す。
fn connect_node(state: &AppState, addr: &str) -> Result<BoxedNodeClient, String> {
    let parsed = NodeAddr::parse(addr).map_err(|_| "invalid node address".to_string())?;
    let (mode, backed_off) = state
        .app_data
        .lock()
        .map(|d| (d.comm_mode, nodes::backed_off(&d, addr, now())))
        .unwrap_or((CommMode::Standard, false));
    if backed_off {
        return Err("node unreachable".into());
    }
    let policy = CommPolicy::new(mode);
    let started = crate::platform::monotonic_ms();
    let elapsed = || crate::platform::monotonic_ms().saturating_sub(started).max(1);
    match policy.decide(&parsed) {
        Decision::AllowClearnet => {
            let r = crate::platform::connect_clearnet(addr);
            // ブラウザ版の接続は最初の要求まで通信しないので、成功は要求が通ったときに記録する
            // (ここで記録すると、つながらないノードの失敗の数が毎回 0 に戻る)。
            match &r {
                Ok(_) if !crate::platform::CONNECT_IS_LAZY => nodes::record(state, addr, nodes::Event::Connected(elapsed())),
                Ok(_) => {}
                Err(_) => nodes::record(state, addr, nodes::Event::ConnectFailed),
            }
            r
        }
        Decision::AllowTor => {
            // ランタイムを遅延ブートストラップする。二重起動は mutex で防ぐ。Tor の準備が
            // できないのはノードのせいではないので、ノードの記録には残さない。
            let rt = tor_runtime(state)?;
            let started = crate::platform::monotonic_ms();
            let r = rt.connect(&parsed).map_err(|_| "tor connect failed".to_string());
            let ms = crate::platform::monotonic_ms().saturating_sub(started).max(1);
            nodes::record(state, addr, if r.is_ok() { nodes::Event::Connected(ms) } else { nodes::Event::ConnectFailed });
            Ok(NodeClient::over_stream(r?).boxed())
        }
        Decision::Deny(_) => Err("この通信モードでは接続できません".into()),
    }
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
fn register_mailbox_at(state: &AppState, reg: &MailboxRegistration) -> Result<(), String> {
    let mut conn = connect_node(state, &reg.addr)?;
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

fn with_app_data<R>(
    state: &AppState,
    f: impl FnOnce(&mut AppData) -> R,
) -> Result<R, String> {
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
        CommMode::Onion => "onion",
        CommMode::Strict => "strict",
    }
    .to_string()
}

/// 通信モードを変更する(§5)。Onion/Strict では clearnet 接続をやめ、
/// Tor 以外へのフォールバックは行わない。
#[tauri::command(async)]
pub fn set_comm_mode(mode: String, state: tauri::State<AppState>) -> Result<(), String> {
    let parsed = match mode.as_str() {
        "standard" => CommMode::Standard,
        "relay" => CommMode::Relay,
        "onion" => CommMode::Onion,
        "strict" => CommMode::Strict,
        _ => return Err("unknown mode".into()),
    };
    // ブラウザ版は Tor を使えない。選べてしまうとどのノードにも接続できなくなる。
    #[cfg(kamelio_web)]
    if matches!(parsed, CommMode::Onion | CommMode::Strict) {
        return Err("ブラウザ版ではオニオン・ストリクトモードを使えません".into());
    }
    with_app_data(&state, |d| d.comm_mode = parsed)?;
    persist_vault(&state)
}

#[tauri::command]
pub fn get_nodes(state: tauri::State<AppState>) -> Vec<String> {
    state
        .app_data
        .lock()
        .map(|d| d.nodes.clone())
        .unwrap_or_default()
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
    // メールボックス登録はクライアントの読み取りだけでできる。登録値はロック下で
    // 導き、ネットワーク処理はロックを手放してから行う(受信・送信を止めない)。
    let mut first_err: Option<String> = None;
    // 利用者が明示的に設定したノードは、記録に関係なくすぐに試す。
    with_app_data(&state, |d| {
        for n in &nodes {
            nodes::forgive(d, n);
        }
    })?;
    let regs: Vec<MailboxRegistration> = with_client(&state, |c| {
        nodes.iter().map(|addr| mailbox_registration(c, addr)).collect()
    })?;
    for reg in &regs {
        if let Err(e) = register_mailbox_at(&state, reg) {
            if first_err.is_none() {
                first_err = Some(format!("{}: {e}", reg.addr));
            }
        }
    }
    with_app_data(&state, |d| d.nodes = nodes)?;
    persist_vault(&state)?;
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
/// 形式は host:port または xxxx.onion:port。
const BUILTIN_SEEDS: &[&str] = &[
    "168.138.222.165:9393",
    "htglwukw33liftvyseuypeaseutwacxpucgru27n2slxu3z27bu2hrad.onion:9393",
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
                .filter(|l| valid_node_addr(l))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    // ブラウザ版は配信元のノードもシードにする(そこから到達確認して採用する)。
    for s in crate::platform::extra_seeds() {
        if valid_node_addr(&s) && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// ノードホスティング(デスクトップ・Android のみ。ブラウザ版はノードになれない)
// ---------------------------------------------------------------------------

/// ノードホスティングの起動段階(UI 表示用)。
#[derive(Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kamelio_web, allow(dead_code))]
pub enum HostingPhase {
    /// 未起動(無効、または次の巡回で起動する)。
    #[default]
    Idle,
    /// Tor に接続中(progress に進捗 %)。
    Bootstrapping,
    /// オニオンサービスを公開中。
    Launching,
    /// 公開済み。
    Running,
    /// 失敗(error に分類。巡回ごとに自動で再試行する)。
    Failed,
}

#[derive(Clone, Default, serde::Serialize)]
pub struct HostingStatus {
    pub phase: HostingPhase,
    /// Tor ブートストラップの進捗(0〜100)。
    pub progress: u8,
    /// 失敗の分類("tor_bootstrap" / "launch")。詳細は外部に出さない。
    pub error: Option<String>,
    /// 預かった暗号文を端末に保存できているか(false ならメモリのみ)。
    pub persistent: bool,
}

#[derive(serde::Serialize)]
pub struct NodeHostingInfo {
    pub enabled: bool,
    /// 起動済みなら onion アドレス(ポートつき)。未起動なら None。
    pub onion_addr: Option<String>,
    /// 起動状況。
    pub status: HostingStatus,
    /// この版でノードになれるか(ブラウザ版は false)。
    pub supported: bool,
}

#[cfg(kamelio_web)]
fn start_node_hosting_in_background(_app: &tauri::AppHandle, _state: &AppState) {}

#[cfg(kamelio_web)]
fn gossip_own_node(_state: &AppState, _targets: &[String]) {}

#[cfg(kamelio_web)]
fn vouch_hosted_peers(_state: &AppState, _own: &[String]) {}

#[cfg(kamelio_web)]
#[tauri::command]
pub fn get_node_hosting(_state: tauri::State<AppState>) -> NodeHostingInfo {
    NodeHostingInfo {
        enabled: false,
        onion_addr: None,
        status: HostingStatus::default(),
        supported: false,
    }
}

#[cfg(kamelio_web)]
#[tauri::command]
pub fn set_node_hosting(enabled: bool, _app: tauri::AppHandle, _state: tauri::State<AppState>) -> Result<(), String> {
    if enabled {
        return Err("ブラウザ版はノードになれません(デスクトップ版・Android 版を使ってください)".into());
    }
    Ok(())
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
    publish_identity_core(&state, Some(ProfileInput { name: display_name, bio, avatar: None }))?;
    extras::publish_profile_ext_if_set(&state, Some(&app));
    Ok(())
}

/// 利用者が入力したプロフィール。`avatar` が None なら保存済みのアバターを使う
/// (空文字ならアバターを外す)。
pub(crate) struct ProfileInput {
    pub name: String,
    pub bio: String,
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

/// 識別情報(ルート鍵・端末リスト・プロフィール・バンドル)を全ノードに公開する。
///
/// `profile` が None なら保存済みの表示名・自己紹介・アバターで出し直す(自動再公開)。
/// 内容の確定と版の前進は publish_lock で直列化し、保存済みの内容はロックの
/// 内側で読む(手動の変更を自動再公開の古い内容が上書きしないように)。
/// 開始後に別アカウントへ切り替わったら中断する。
///
/// 複数端末(§18): ノード上の自分の端末リスト・プロフィールを読み、他の端末の項目と
/// 配送先を引き継ぐ(devices.rs)。自分が外された新しいリストがあれば公開をやめる。
pub(crate) fn publish_identity_core(state: &AppState, profile: Option<ProfileInput>) -> Result<(), String> {
    // 世代・保存済みの内容・接続先は、アカウント差し替えと同じ persist_lock の下で
    // 一緒に読む(新しい世代と古いアカウントのデータを組み合わせないように)。
    let own = own_node_addrs(state);
    let (gen, nodes, revoked) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (nodes, revoked) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| (effective_nodes(&d, &own), d.device_revoked))?;
        (gen, nodes, revoked)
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
        if p.name.chars().count() > MAX_PROFILE_CHARS || p.bio.chars().count() > MAX_PROFILE_CHARS {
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
    for addr in &nodes {
        if let Ok(mut conn) = connect_node(state, addr) {
            if let Ok(Some(p)) = Client::fetch_profile_full(&mut conn, &own_aid, &own_rvk) {
                observed = Some(observed.map_or(p.version, |cur| cur.max(p.version)));
                if seen_profile.as_ref().is_none_or(|s| p.version > s.version) {
                    seen_profile = Some(p);
                }
            }
            if let Ok(Some(l)) = Client::fetch_device_list(&mut conn, &own_aid, &own_rvk) {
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
    //    後から確定した方がより大きな版を持つので、ネットワーク送信の順序が前後
    //    しても、最後に確定した内容がノードに残る(手動の変更を自動が上書きしない)。
    //    差し替えと同じ persist_lock の下で、世代を確かめてから行う。
    let (profile_version, dl_version, bundle_epoch, display_name, bio, avatar, others) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let (display_name, bio, avatar) = {
            let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
            match &profile {
                Some(p) => (
                    p.name.trim().to_owned(),
                    p.bio.trim().to_owned(),
                    p.avatar.clone().unwrap_or_else(|| d.profile_avatar.clone()),
                ),
                None => (d.profile_name.clone(), d.profile_bio.clone(), d.profile_avatar.clone()),
            }
        };
        if display_name.is_empty() {
            return Err("display name required".into());
        }
        // 他の端末を引き継ぐ。自分が外されていたら公開しない(状態だけ保存する)。
        let merged = with_app_data(state, |d| devices::merge_devices(d, &own_dev, seen_list.as_ref()))?;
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
        let (dl_version, bundle_epoch) = with_app_data(state, |d| {
            d.device_list_version = d.device_list_version.max(seen_version).saturating_add(1);
            d.bundle_epoch = d.bundle_epoch.saturating_add(1);
            // 自動再公開で同じ内容を出し直せるよう、公開する内容も保存しておく。
            d.profile_name = display_name.clone();
            d.profile_bio = bio.clone();
            d.profile_avatar = avatar.clone();
            if !avatar.is_empty() {
                media::remember_own_attachments(d, std::slice::from_ref(&avatar));
            }
            d.needs_manual_publish = false;
            (d.device_list_version, d.bundle_epoch)
        })?;
        crate::persist_vault_locked(state)?;
        (profile_version, dl_version, bundle_epoch, display_name, bio, avatar, others)
    };

    let expires = now + 30 * 86400;
    let mut published = 0usize;
    let mut first_err: Option<String> = None;
    // 公開の前に、到達できる全ノードでメールボックス登録を保証する(冪等)。
    if let Ok(regs) = with_same_client(state, gen, |c| {
        nodes
            .iter()
            .map(|addr| mailbox_registration(c, addr))
            .collect::<Result<Vec<_>, String>>()
    }) {
        for reg in &regs {
            let _ = register_mailbox_at(state, reg);
        }
    }
    let avatar_ref = (!avatar.is_empty()).then(|| avatar.clone());
    for addr in &nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(state, addr)?;
            with_same_client(state, gen, |c| {
                c.publish_root_key(&mut conn, now, expires)
                    .map_err(|_| "root key publish failed".to_string())?;
                c.publish_device_list_with(&mut conn, &others, dl_version, now, DEVICE_LIST_TTL_SECS, expires)
                    .map_err(|_| "device list publish failed".to_string())?;
                let destinations =
                    devices::merge_destinations(seen_profile.as_ref(), &others, own_destinations(c, &nodes));
                c.publish_profile_full(
                    &mut conn,
                    &display_name,
                    &bio,
                    avatar_ref.clone(),
                    destinations,
                    profile_version,
                    now,
                    expires,
                )
                .map_err(|_| "profile publish failed".to_string())?;
                c.publish_bundle(&mut conn, bundle_epoch, now, expires)
                    .map_err(|_| "bundle publish failed".to_string())?;
                Ok(())
            })?;
            Ok(())
        })();
        match r {
            Ok(()) => published += 1,
            Err(e) if e == "account switched" => return Err(e),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("{addr}: {e}"));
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
    // 公開時刻・公開した端末リストの版の記録(自動再公開と解除の検出の基準)。
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
            && with_app_data(state, |d| {
                d.last_identity_publish = now;
                d.own_dl_published = d.own_dl_published.max(dl_version);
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

/// 端末リストの署名上の有効期限。ノードの保管期限(30 日)と同じにする。
/// プロフィール・バンドルもノード上で 30 日で消えるので、これより短くすると
/// 「しばらくアプリを開いていない相手に DM できない」期間が無意味に延びる。
/// 公開中は 3 日ごとに出し直すので、失効(削除済み端末)の反映もこの周期で進む。
const DEVICE_LIST_TTL_SECS: u64 = 30 * 86400;

/// 識別情報の再公開間隔。端末リストの署名有効期限・ノードの保管期限(30 日)より
/// 十分短くし、数日アプリを開かなくても切れないようにする。
const IDENTITY_REFRESH_SECS: u64 = 3 * 86400;
/// 自分の投稿の期限延長の間隔(ノードの保管期限 30 日に対して)。
const POST_REFRESH_SECS: u64 = 7 * 86400;
/// 自動再公開の失敗時に、次に試すまでの最短間隔(ポーリングごとの再試行を防ぐ)。
const REPUBLISH_RETRY_SECS: u64 = 600;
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
            && now.saturating_sub(d.last_identity_publish) >= IDENTITY_REFRESH_SECS;
        let posts_due = now.saturating_sub(d.last_post_refresh) >= POST_REFRESH_SECS;
        if id_due || posts_due {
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
    let Ok((gen, (name_empty, lookup_done, last_id, last_posts))) =
        state.persist_lock.lock().map_err(|_| ()).and_then(|_persist| {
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
                        ),
                    )
                })
                .map_err(|_| ())
        })
    else {
        return;
    };
    if now.saturating_sub(last_id) >= IDENTITY_REFRESH_SECS {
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
        }
    }
    if now.saturating_sub(last_posts) >= POST_REFRESH_SECS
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
    // 自分の添付(投稿の画像・アバター)の期限も同じ周期で延ばす。
    let last_media = state.app_data.lock().map(|d| d.last_attachment_refresh).unwrap_or(0);
    if now.saturating_sub(last_media) >= POST_REFRESH_SECS && media::refresh_own_media(state, gen).is_ok() {
        if let Ok(_persist) = state.persist_lock.lock() {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen
                && with_app_data(state, |d| d.last_attachment_refresh = now).is_ok()
            {
                let _ = crate::persist_vault_locked(state);
            }
        }
    }
}

/// ノード上の自分のプロフィール(ルート鍵で検証)の表示名・自己紹介。
/// どのノードからも応答が無ければ Err(公開の有無を判断できない)。
fn own_published_profile(state: &AppState, gen: u64) -> Result<Option<(String, String)>, ()> {
    let own = own_node_addrs(state);
    let nodes = {
        let _persist = state.persist_lock.lock().map_err(|_| ())?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(());
        }
        state
            .app_data
            .lock()
            .map(|d| effective_nodes(&d, &own))
            .map_err(|_| ())?
    };
    let (aid, rvk) = with_same_client(state, gen, |c| {
        Ok((c.account().account_id(), c.account().root().verifying_key()))
    })
    .map_err(|_| ())?;
    let mut answered = false;
    let mut best: Option<(u64, String, String)> = None;
    for addr in &nodes {
        let Ok(mut conn) = connect_node(state, addr) else {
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
    use kamelio_core::objects::{PublicPost, SignedObject};
    // 世代と接続先は、アカウント差し替えと同じ persist_lock の下で一緒に読む
    // (別アカウントのノードへ投稿を置かないように)。
    let own = own_node_addrs(state);
    let (gen, nodes, cursor, deleted) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (nodes, cursor, deleted) = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| (effective_nodes(&d, &own), d.post_refresh_cursor, extras::own_deleted_keys(&d)))?;
        (gen, nodes, cursor, deleted)
    };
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
        mut f: impl FnMut(&mut BoxedNodeClient) -> Result<R, kamelio_net::client::NetError>,
    ) -> Result<R, kamelio_net::client::NetError> {
        if slot.dead {
            return Err(kamelio_net::client::NetError::BadResponse);
        }
        if slot.conn.is_none() {
            slot.conn = connect_node(state, &slot.addr).ok();
            slot.dead = slot.conn.is_none();
        }
        let Some(c) = slot.conn.as_mut() else {
            return Err(kamelio_net::client::NetError::BadResponse);
        };
        match f(c) {
            Err(kamelio_net::client::NetError::Io(_)) | Err(kamelio_net::client::NetError::BadResponse) => {
                slot.conn = connect_node(state, &slot.addr).ok();
                slot.dead = slot.conn.is_none();
                let c = slot.conn.as_mut().ok_or(kamelio_net::client::NetError::BadResponse)?;
                f(c)
            }
            other => other,
        }
    }
    let mut slots: Vec<Slot> = nodes
        .iter()
        .map(|addr| {
            let conn = connect_node(state, addr).ok();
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
    let top = if cursor == 0 || cursor > next_seq { next_seq } else { cursor };
    let lowest = top.saturating_sub(MAX_REFRESH_POSTS.saturating_sub(1));
    let expires = now() + 30 * 86400;
    // 削除した投稿のキー連番(投稿は置き直さない。代わりに削除の印を置き直す — 削除の
    // 時点でつながらなかったノードにも、元の投稿の代わりに印が届くように)。
    let deleted_seqs: std::collections::HashSet<u64> = deleted
        .iter()
        .filter_map(|k| social::parse_post_key(k))
        .filter(|k| k.author == account && k.device == device_id)
        .map(|k| k.key_seq)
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
            for slot in slots.iter_mut() {
                let _ = call(state, slot, |c| {
                    c.put_object(
                        kamelio_net::protocol::objkind::POST,
                        &key,
                        extras::DELETED_MARKER_VERSION,
                        extras::DELETED_MARKER,
                        expires,
                    )
                });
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
            let b = match call(state, slot, |c| {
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
            let key_ok = key_seq == p.device_sequence.saturating_add(1)
                || key_seq == p.device_sequence;
            if signed.verify(&device_vk).is_ok()
                && p.author_id == account
                && p.device_id == device_id
                && key_ok
            {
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
            match call(state, slot, |c| {
                c.put_object(kamelio_net::protocol::objkind::POST, &key, 1, &bytes, expires)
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
    let mut nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| search_nodes(&d, &own))?;
    for n in &invite_nodes {
        if !is_own_node(n, &own) && !nodes.contains(n) {
            nodes.push(n.clone());
        }
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    type Found = (String, String, String, Vec<ContactDevice>);
    let mut found: Option<Found> = None;
    let mut found_at: Option<String> = None;
    let mut last_err = String::new();
    for addr in &nodes {
        let r = (|| -> Result<Option<Found>, String> {
            let mut conn = connect_node(state, addr)?;
            with_client(state, |c| {
                let Some((list, root_vk)) = c
                    .fetch_device_list_by_account(&mut conn, &account)
                    .map_err(|_| "fetch failed".to_string())?
                else {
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
                    .map(|d| ContactDevice {
                        device_id_hex: hex_encode(&d.device_id),
                        vk_hex: hex_encode(&d.verify_key),
                    })
                    .collect();
                // 表示名・自己紹介・アバターはプロフィールから(なくても追加はできる)。
                let prof = Client::fetch_profile_full(&mut conn, &account, &root_vk).ok().flatten();
                let name: String = prof
                    .as_ref()
                    .map(|p| p.display_name.chars().take(MAX_PROFILE_CHARS).collect())
                    .unwrap_or_default();
                let bio: String = prof
                    .as_ref()
                    .map(|p| p.bio.chars().take(MAX_PROFILE_CHARS).collect())
                    .unwrap_or_default();
                let avatar = prof
                    .and_then(|p| p.avatar_ref)
                    .filter(|r| media::is_image_ref(r))
                    .unwrap_or_default();
                Ok(Some((name, bio, avatar, devices)))
            })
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
    let (name, bio, avatar, devices) = found.ok_or(if last_err.is_empty() {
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
        let added = match d.contacts.iter_mut().find(|c| c.account_hex == account_hex.trim()) {
            Some(c) => {
                c.display_name = name;
                c.devices = devices;
                c.bio = bio;
                c.avatar = avatar;
                c.follow = true;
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
                });
                Ok(())
            }
            None => Err("連絡先の上限(200 件)に達しています".to_string()),
        };
        if added.is_ok() {
            for m in d.messages.iter_mut().filter(|m| unknown_tags.contains(&m.peer_hex)) {
                m.peer_hex = account_hex.trim().to_string();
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
pub fn set_contact_verified(account_hex: String, verified: bool, state: tauri::State<AppState>) -> Result<(), String> {
    let hex = account_hex.trim().to_ascii_lowercase();
    with_app_data(&state, |d| {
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
        Ok::<(), String>(())
    })??;
    persist_vault(&state)
}

/// DM を送信する。相手の全端末へ個別に暗号化し、相手の公開配送先すべてへ預け入れる。
///
/// 永続化規律: 全暗号文の生成 → Vault 永続化 → 預け入れ。
/// 途中でクラッシュしてもラチェット位置が巻き戻らず、メッセージ鍵は再利用されない。
/// 相手の端末・配送先を発見する。ノードは順に試し、最初に成功した
/// ところで打ち切る。返り値は端末ごとの (PeerDevice, 配送先) の一覧。
/// 発見した相手端末と配送先、端末検証鍵(グループ名簿用)。
pub struct PeerJob {
    pub peer: PeerDevice,
    pub dests: Vec<Destination>,
    pub vk_bytes: Vec<u8>,
}

fn discover_peer_devices(
    state: &AppState,
    nodes: &[String],
    account: &AccountId,
    now: u64,
) -> Result<Vec<PeerJob>, String> {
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
    let mut jobs: Vec<PeerJob> = Vec::new();
    let mut discovery_err = String::new();
    'outer: for addr in nodes {
        let r = (|| -> Result<(), String> {
            let mut conn = connect_node(state, addr)?;
            let discovered = with_client(state, |c| {
                let mut out: Vec<PeerJob> = Vec::new();
                let list = match c
                    .fetch_device_list_by_account(&mut conn, account)
                    .map_err(|_| "discovery failed".to_string())?
                {
                    Some((l, _root)) => l,
                    None => return Err("peer not found".to_string()),
                };
                // 期限切れの端末リストには送らない(悪意あるノードが古いリストを
                // 再提示して、削除済みの端末宛てに暗号化させるのを防ぐ)。
                if now >= list.expires_at {
                    return Err("peer device list expired".to_string());
                }
                let root_vk = match Client::fetch_root_key(&mut conn, account)
                    .map_err(|_| "discovery failed".to_string())?
                {
                    Some(vk) => vk,
                    None => return Err("peer not found".to_string()),
                };
                let profile = Client::fetch_profile_full(&mut conn, account, &root_vk)
                    .map_err(|_| "discovery failed".to_string())?
                    .ok_or("peer profile not found")?;
                for entry in &list.devices {
                    let vk = HybridVerifyingKey::from_bytes(&entry.verify_key)
                        .map_err(|_| "bad device key".to_string())?;
                    let Some(bundle) = Client::fetch_bundle(
                        &mut conn,
                        account,
                        &entry.device_id,
                        &vk,
                        now,
                    )
                    .map_err(|_| "discovery failed".to_string())?
                    else {
                        continue;
                    };
                    let peer = PeerDevice {
                        account: *account,
                        device_id: entry.device_id,
                        ikx_public: X25519PublicKey::from_bytes(entry.ikx_public),
                        bundle,
                    };
                    let dests: Vec<Destination> = profile
                        .destinations
                        .iter()
                        .filter(|d| d.device_id == entry.device_id)
                        .cloned()
                        .collect();
                    out.push(PeerJob {
                        peer,
                        dests,
                        vk_bytes: entry.verify_key.clone(),
                    });
                }
                Ok(out)
            })?;
            jobs.extend(discovered);
            Ok(())
        })();
        match r {
            Ok(()) => break 'outer,
            Err(e) => discovery_err = e,
        }
    }
    if jobs.is_empty() {
        return Err(if discovery_err.is_empty() {
            "相手を発見できません".into()
        } else {
            discovery_err
        });
    }
    Ok(jobs)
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
) -> usize {
    let mut delivered = 0usize;
    for dest in dests {
        let addr = String::from_utf8_lossy(&dest.node_id).to_string();
        if let Ok(mut conn) = connect_node(state, &addr) {
            if conn.deposit(&dest.mailbox_id, blob, expires).is_ok() {
                delivered += 1;
            }
        }
    }
    delivered
}

#[tauri::command(async)]
pub fn create_group(state: tauri::State<AppState>) -> Result<String, String> {
    let gid = with_client(&state, |c| Ok(c.create_group()))?;
    persist_vault(&state)?;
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
}

#[tauri::command]
pub fn list_groups(state: tauri::State<AppState>) -> Vec<GroupInfo> {
    let Ok((self_hex, groups)) = with_client(&state, |c| {
        Ok((
            hex_encode(&c.account().account_id()),
            c.group_ids()
                .iter()
                .map(|g| {
                    let mut accts: Vec<String> = c.group_members(g).iter().map(|m| hex_encode(&m.account)).collect();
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
        .map(|(g, accts, is_creator)| {
            let id = hex_encode(&g);
            let last = d.group_messages.iter().filter(|m| m.group_hex == id).max_by_key(|m| m.at);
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

pub(crate) fn invite_to_group_core(state: &AppState, group_hex: String, account_hex: String) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let own = own_node_addrs(state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let now = now();
    let jobs = discover_peer_devices(state, &nodes, &account, now)?;

    // 1. 名簿に相手の全端末を追加する(まだネットワークには出さない)。
    //    新しいメンバーにはシードつき配布、既存メンバーには名簿更新を送る
    //    (送らないと既存メンバーが新メンバーの署名を検証できない)。
    let invitee_account = account;
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let existing_accounts: Vec<AccountId> = with_client(state, |c| {
        // 作成者でなければ名簿を変えられない。
        if !c.is_group_creator(&gid) {
            return Err("グループの作成者だけが招待できます".to_string());
        }
        let mine = c.account().account_id();
        let prior: Vec<AccountId> = c
            .group_members(&gid)
            .iter()
            .map(|m| m.account)
            .filter(|a| *a != mine && *a != invitee_account)
            .collect();
        for job in &jobs {
            let entry = kamelio_client::MemberEntry {
                account: job.peer.account,
                device: job.peer.device_id,
                device_vk: job.vk_bytes.clone(),
            };
            // 既にメンバーなら追加はスキップ(配布は送る — 未達に備える)。
            let already = c
                .group_members(&gid)
                .iter()
                .any(|m| m.account == job.peer.account && m.device == job.peer.device_id);
            if !already {
                c.group_add_member(&gid, entry)
                    .map_err(|_| "add member failed".to_string())?;
            }
        }
        Ok(prior)
    })?;

    // 2. 新メンバーへのシードつき配布と、既存メンバーへの名簿更新を組み立てる。
    //    既存メンバーの発見に失敗しても招待自体は続ける(名簿更新は次の機会に)。
    let mut existing_jobs: Vec<PeerJob> = Vec::new();
    let mut uniq = existing_accounts.clone();
    uniq.sort();
    uniq.dedup();
    for acc in &uniq {
        if let Ok(found) = discover_peer_devices(state, &nodes, acc, now) {
            existing_jobs.extend(found);
        }
    }
    with_client(state, |c| {
        bind_job_session_vks(c, &jobs);
        bind_job_session_vks(c, &existing_jobs);
        // 作成者の配布(シードつき)には新しい名簿とエポックが載る。名簿を進めると作成者の
        // 送信チェーンも新しくなるので、既存メンバーにも名簿だけでなくシードを送る
        // (名簿だけを送ると、既存メンバーは以後の作成者の発言を復号できない)。
        let _ = invitee_account;
        for job in jobs.iter().chain(existing_jobs.iter()) {
            let blob = c
                .send_group_distribution(&job.peer, &gid, false, now)
                .map_err(|_| "distribution failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;

    // 3. 名簿変更とセッション状態を永続化してから配送する。
    persist_vault(state)?;

    // 4. 各端末の配送先へ預ける。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(state, dests, blob, expires);
    }
    if delivered == 0 {
        return Err("招待は保存しましたが、どの配送先にも届けられませんでした".into());
    }
    Ok(())
}

/// 招待されたグループに自分のシードを配布する(保留分の処理)。
/// メンバー各自がシードを配布しないと、他メンバーはその送信者を検証できない。
/// ポーリングで Invited を受けたときフラグが立ち、ここで処理する。
fn process_pending_seed_distributions(state: &AppState) {
    let pending: Vec<PendingSeedDist> = state
        .app_data
        .lock()
        .map(|d| d.pending_seed_groups.clone())
        .unwrap_or_default();
    if pending.is_empty() {
        return;
    }
    let own = own_node_addrs(state);
    let nodes = state
        .app_data
        .lock()
        .map(|d| effective_nodes(&d, &own))
        .unwrap_or_default();
    if nodes.is_empty() {
        return;
    }
    let now = now();
    for entry in &pending {
        let group_hex = &entry.group_hex;
        // 打ち切り: 長期間オンラインに戻らないメンバーがいる場合。
        // v1 では回復手段がないため、作り直し(再招待)に委ねる。
        if entry.started != 0 && now.saturating_sub(entry.started) > SEED_DIST_GIVEUP_SECS {
            let _ = with_app_data(state, |d| {
                d.pending_seed_groups.retain(|p| p.group_hex != *group_hex);
            });
            let _ = persist_vault(state);
            continue;
        }
        // 再試行の間隔を空ける(初回は即座に試す)。一度も成功していない
        // うちは短めに(招待直後の参加を早める)、成功後の再送は長めに。
        let interval = if entry.rounds == 0 {
            SEED_DIST_FIRST_RETRY_SECS
        } else {
            SEED_DIST_RETRY_SECS
        };
        if entry.last_attempt != 0 && now.saturating_sub(entry.last_attempt) < interval {
            continue;
        }
        let Some(gid) = hex_to_32(group_hex) else {
            continue;
        };
        // メンバー(自分以外)を発見してシードつき配布を送る。
        let members = with_client(state, |c| {
            let mine = c.account().account_id();
            Ok(c.group_members(&gid)
                .into_iter()
                .filter(|m| m.account != mine)
                .collect::<Vec<_>>())
        })
        .unwrap_or_default();
        let mut accounts: Vec<AccountId> = members.iter().map(|m| m.account).collect();
        accounts.sort();
        accounts.dedup();
        let mut jobs: Vec<PeerJob> = Vec::new();
        for acc in &accounts {
            if let Ok(found) = discover_peer_devices(state, &nodes, acc, now) {
                jobs.extend(found);
            }
        }
        if jobs.is_empty() {
            // 届くメンバーがいない。試行時刻だけ記録して次の間隔を待つ。
            let _ = with_app_data(state, |d| {
                if let Some(p) = d.pending_seed_groups.iter_mut().find(|p| p.group_hex == *group_hex)
                {
                    p.last_attempt = now;
                }
            });
            continue;
        }
        let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
        if with_client(state, |c| {
            bind_job_session_vks(c, &jobs);
            for job in &jobs {
                let blob = c
                    .send_group_distribution(&job.peer, &gid, false, now)
                    .map_err(|_| "distribution failed".to_string())?;
                prepared.push((job.dests.clone(), blob));
            }
            Ok(())
        })
        .is_err()
        {
            continue;
        }
        if persist_vault(state).is_err() {
            continue;
        }
        let expires = now + 30 * 86400;
        // ジョブごとに届いたかを調べる。重複配布は受信側で no-op
        // (チェーンを巻き戻さない)なので、再送しても安全。
        let mut all_delivered = true;
        for (dests, blob) in &prepared {
            if deposit_to_dests(state, dests, blob, expires) == 0 {
                all_delivered = false;
            }
        }
        // 「成功」は名簿の全アカウントを発見でき、かつ全ジョブに届いた
        // 場合だけ。成功を一定回数重ねてから完了にする(名簿更新との
        // 順序逆転で最初の配布が受信側に捨てられることがあるため)。
        let discovered: std::collections::HashSet<AccountId> =
            jobs.iter().map(|j| j.peer.account).collect();
        let all_found = accounts.iter().all(|a| discovered.contains(a));
        let succeeded = all_delivered && all_found;
        let updated = with_app_data(state, |d| {
            if let Some(p) = d.pending_seed_groups.iter_mut().find(|p| p.group_hex == *group_hex)
            {
                p.last_attempt = now;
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
            let _ = persist_vault(state);
        }
    }
}

/// グループにメッセージを送る。Sender Keys で 1 回だけ暗号化し、
/// メンバーごとの 1対1 チャネルに包んで配送する。
#[tauri::command(async)]
pub fn send_group_message(
    group_hex: String,
    body: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    send_group_message_core(&state, group_hex, body)
}

pub(crate) fn send_group_message_core(state: &AppState, group_hex: String, body: String) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    if body.trim().is_empty() {
        return Err("empty message".into());
    }
    if body.len() > 8192 {
        return Err("message too long".into());
    }
    let own = own_node_addrs(state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }
    let now = now();

    // 1. 自分以外のメンバーをアカウントごとに発見する(端末・配送先)。
    let members = with_client(state, |c| {
        let mine = c.account().account_id();
        Ok(c.group_members(&gid)
            .into_iter()
            .filter(|m| m.account != mine)
            .collect::<Vec<_>>())
    })?;
    // アカウントごとに 1 回だけ発見する。
    let mut accounts: Vec<AccountId> =
        members.iter().map(|m| m.account).collect();
    accounts.sort();
    accounts.dedup();
    let mut jobs: Vec<PeerJob> = Vec::new();
    for acc in &accounts {
        // 届かないメンバーがいても他には送る(スキップ)。
        if let Ok(found) = discover_peer_devices(state, &nodes, acc, now) {
            jobs.extend(found);
        }
    }

    // 2. Sender Keys で 1 回暗号化し、メンバー端末ごとのチャネルに包む
    //    (まだネットワークには出さない)。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(state, |c| {
        bind_job_session_vks(c, &jobs);
        let payload = c
            .group_encrypt(&gid, body.trim().as_bytes())
            .map_err(|_| "encrypt failed".to_string())?;
        for job in &jobs {
            let blob = c
                .send_group_payload(&job.peer, payload.clone(), now)
                .map_err(|_| "wrap failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;

    // 3. 自分の表示用の記録を入れて、チェーン進行を含めて永続化する。
    //    ここで失敗したら配送しない(チェーン巻き戻し=鍵再利用を防ぐ)。
    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
    let self_hex = with_client(state, |c| Ok(hex_encode(&c.account().account_id())))?;
    with_app_data(state, |d| {
        d.group_messages.push(StoredGroupMessage {
            id: hex_encode(&rb),
            group_hex: group_hex.trim().to_string(),
            sender_hex: self_hex,
            body: body.trim().to_string(),
            at: now,
        });
        if d.group_messages.len() > MAX_MESSAGES {
            let drop = d.group_messages.len() - MAX_MESSAGES;
            d.group_messages.drain(..drop);
        }
    })?;
    persist_vault(state)?;

    // 4. 永続化に成功したので配送する。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(state, dests, blob, expires);
    }
    if members.is_empty() {
        // 自分だけのグループでは配送先がなくて正常。
        return Ok(());
    }
    if delivered == 0 {
        return Err("メッセージは保存しましたが、どのメンバーにも届けられませんでした".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct GroupMessageInfo {
    pub id: String,
    pub sender: String,
    pub body: String,
    pub at: u64,
}

#[tauri::command]
pub fn get_group_messages(group_hex: String, state: tauri::State<AppState>) -> Vec<GroupMessageInfo> {
    state
        .app_data
        .lock()
        .map(|d| {
            d.group_messages
                .iter()
                .filter(|m| m.group_hex == group_hex)
                .map(|m| GroupMessageInfo {
                    id: m.id.clone(),
                    sender: m.sender_hex.clone(),
                    body: m.body.clone(),
                    at: m.at,
                })
                .collect()
        })
        .unwrap_or_default()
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

pub(crate) fn send_dm_core(state: &AppState, account_hex: String, body: String, attachments: Option<Vec<String>>) -> Result<(), String> {
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    let atts = attachments.unwrap_or_default();
    if body.trim().is_empty() && atts.is_empty() {
        return Err("empty message".into());
    }
    if body.len() > 8192 {
        return Err("message too long".into());
    }
    if atts.len() > MAX_ATTS_PER_ITEM || atts.iter().any(|a| media::parse_ref(a).is_none()) {
        return Err("bad attachment".into());
    }
    let own = own_node_addrs(state);
    let (nodes, revoked, has_other_devices) = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| (effective_nodes(&d, &own), d.device_revoked, !d.own_devices.is_empty()))?;
    if revoked {
        return Err("device revoked".into());
    }
    if nodes.is_empty() {
        return Err("no nodes configured".into());
    }

    // 1. ピアを再発見する(新しいバンドルで最新のプレキーを使い、
    //    配送先も最新のものを得る)。
    let now = now();
    let jobs = discover_peer_devices(state, &nodes, &account, now)?;
    // 自分の別端末(§18)にも写しを送る(会話の履歴を揃える)。見つからなくても送信は続ける。
    let (self_acc, own_dev) = with_client(state, |c| Ok((c.account().account_id(), c.account().device().device_id())))?;
    let own_jobs: Vec<PeerJob> = if has_other_devices {
        discover_peer_devices(state, &nodes, &self_acc, now)
            .map(|js| js.into_iter().filter(|j| j.peer.device_id != own_dev).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let meta = social::AppMeta { atts: atts.clone(), ..Default::default() }.encode();
    let sync_meta = social::AppMeta {
        atts: atts.clone(),
        sync_peer: Some(hex_encode(&account)),
        ..Default::default()
    }
    .encode();

    // 2. 全端末ぶん暗号化する(この時点ではまだネットワークへ送らない)。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let mut copies: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(state, |c| {
        bind_job_session_vks(c, &jobs);
        bind_job_session_vks(c, &own_jobs);
        for job in &jobs {
            let blob = c
                .send_text_with_app(&job.peer, body.trim(), meta.clone(), now)
                .map_err(|_| "encrypt failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        for job in &own_jobs {
            let blob = c
                .send_text_with_app(&job.peer, body.trim(), sync_meta.clone(), now)
                .map_err(|_| "encrypt failed".to_string())?;
            copies.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;

    // 3. 送信記録をアプリデータに入れてから、まとめて永続化する。
    //    ここで失敗したら預け入れはしない(鍵の再利用を防ぐ)。
    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
    let msg_id = hex_encode(&rb);
    with_app_data(state, |d| {
        d.messages.push(StoredMessage {
            id: msg_id.clone(),
            peer_hex: account_hex.trim().to_string(),
            from_me: true,
            body: body.trim().to_string(),
            at: now,
            atts: atts.clone(),
        });
        if d.messages.len() > MAX_MESSAGES {
            let drop = d.messages.len() - MAX_MESSAGES;
            d.messages.drain(..drop);
        }
    })?;
    persist_vault(state)?;

    // 4. 永続化に成功したので預け入れる。各暗号文は対応する端末の
    //    配送先すべてへ(冗長配送、§7.2)。失敗しても状態は安全。
    let expires = now + 30 * 86400;
    let mut delivered = 0usize;
    for (dests, blob) in &prepared {
        delivered += deposit_to_dests(state, dests, blob, expires);
    }
    for (dests, blob) in &copies {
        deposit_to_dests(state, dests, blob, expires);
    }
    if delivered == 0 {
        return Err("メッセージは保存しましたが、どの配送先にも届けられませんでした。相手のノードが落ちている可能性があります".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct PollResult {
    pub received: usize,
    pub errors: usize,
}

/// 全ノードの自分のメールボックスを巡回し、新着を復号して記録する。
///
/// 永続化規律(受信側): 取得 → 復号・記録 → Vault 永続化 → ack。
/// ack は永続化の成功後にだけ送る(先に消すとクラッシュでメッセージが失われる)。
#[tauri::command(async)]
pub fn poll_messages(
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<PollResult, String> {
    // ピア交換によるノード自動発見(間隔は内部で制限)。失敗しても
    // ポーリング本体には影響させない。
    nodes::discover_nodes_maybe(&app, &state);
    // 期限切れ前の自動再公開(間隔は内部で制限。失敗してもポーリングは続ける)。
    republish_maybe(&app, &state);
    let r = poll_messages_core(&state);
    // 配布できていない自分の投稿を配り直し、置けたものの反応の通知を送る。Tor 経由の
    // ノードの接続待ちで受信を止めないよう裏で行う(同時に 1 つだけ動く)。
    let app2 = app.clone();
    crate::platform::spawn("kamelio-flush-posts", move || {
        use tauri::Manager;
        let state = app2.state::<AppState>();
        social::flush_pending_posts(&state);
    });
    r
}

pub(crate) fn poll_messages_core(state: &AppState) -> Result<PollResult, String> {
    let own = own_node_addrs(state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    if nodes.is_empty() {
        return Ok(PollResult {
            received: 0,
            errors: 0,
        });
    }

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
    // 世代はクライアントのロックの下で読む(読み取りの鍵と同じアカウントのもの)。
    let mut gen = 0u64;
    let targets: Vec<ReadTarget> = with_client(state, |client| {
        gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let master = client.account().device().mailbox_master();
        nodes
            .iter()
            .map(|addr| {
                let node_id = addr.as_bytes();
                let mbox = mailbox_id_for(master, node_id).to_vec();
                let cap = mailbox::derive_capability(master, node_id, &mbox, MailboxOp::Read)
                    .map_err(|_| "capability".to_string())?;
                Ok(ReadTarget { addr: addr.clone(), mbox, cap })
            })
            .collect()
    })?;
    let same_session = || state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen;
    let fetched: Vec<Fetched> = nodes::par_map(&targets, |t| -> Option<Fetched> {
        let mut conn = connect_node(state, &t.addr).ok()?;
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
            Ok(_) | Err(kamelio_net::client::NetError::NodeError(_)) => nodes::Event::Answered,
            Err(_) => nodes::Event::NoAnswer,
        };
        // 途中でアカウントが切り替わったら、前のアカウントのノードの記録を次のアカウントの
        // データに書かない。
        if same_session() {
            nodes::record(state, &t.addr, ev);
        }
        r.ok()
    })
    .into_iter()
    .flatten()
    .collect();
    drop(targets);
    // 取得の間(Tor 経由では長くかかる)にアカウントが切り替わったら、前のアカウントの
    // エンベロープを次のアカウントで復号・処理・ack しない(ack していないので、前の
    // アカウントに戻ったときにまた取得できる)。
    if !same_session() {
        return Ok(PollResult {
            received: 0,
            errors: 0,
        });
    }

    // 2. 復号して記録する。重複・リプレイは冗長配送では正常なので読み飛ばす。
    let now = now();
    let mut new_count = 0usize;
    let mut err_count = 0usize;
    // 退出の通知(グループ, 退出したアカウント)。ack の後で名簿から外す。
    let mut leave_requests: Vec<([u8; 32], AccountId)> = Vec::new();
    // フォローの通知(名乗ったアカウント, 送信端末の検証鍵)。ack の後で確かめる。
    let mut claims: Vec<social::Claim> = Vec::new();
    for f in &fetched {
        for blob in &f.blobs {
            let outcome = with_client(state, |c| {
                c.receive(blob, now).map_err(|e| format!("{e:?}"))
            });
            match outcome {
                Ok(events) => {
                    for ev in events {
                        // ブロックした相手(端末鍵、またはセッションに関連付いたアカウント)
                        // からのものは、DM・グループの招待・発言のどれも処理しない。
                        let (sender_vk, sender_account) = with_client(state, |c| {
                            Ok((
                                c.session_peer_vk(&ev.peer_key).map(|v| hex_encode(&v)),
                                c.session_peer_account(&ev.peer_key).map(|a| hex_encode(&a)),
                            ))
                        })?;
                        let (sender_blocked, from_own_device, contact_hex) = state
                            .app_data
                            .lock()
                            .map(|d| {
                                let contact_hex = sender_vk.as_ref().and_then(|vk| {
                                    d.contacts
                                        .iter()
                                        .find(|c| c.devices.iter().any(|dev| dev.vk_hex == *vk))
                                        .map(|c| c.account_hex.clone())
                                });
                                let own_dev = sender_vk
                                    .as_ref()
                                    .is_some_and(|vk| d.own_devices.iter().any(|o| o.vk_hex == *vk));
                                // アカウントの関連付けは検証鍵の束縛がない開始側
                                // セッションでも効く(束縛は送信時にしか付かない)。
                                let blocked = sender_account.as_ref().is_some_and(|a| d.blocked.contains(a))
                                    || sender_vk.as_ref().is_some_and(|vk| {
                                        let fp = vk_fingerprint_hex(vk);
                                        d.blocked_vks.iter().any(|(_, b)| Some(b) == fp.as_ref())
                                    })
                                    || contact_hex.as_ref().is_some_and(|h| d.blocked.contains(h));
                                (blocked, own_dev, contact_hex)
                            })
                            .unwrap_or((false, false, None));
                        if sender_blocked {
                            continue;
                        }
                        let actor = sender_account.clone().or_else(|| contact_hex.clone()).unwrap_or_default();
                        // グループ制御(配布)とペイロードを先に処理する
                        // (どちらも本文は空。状態の進行は後でまとめて永続化される)。
                        if let Some(gc) = &ev.message.content.group_control {
                            let evt = with_client(state, |c| {
                                Ok(c.handle_group_control_for_session(&ev.peer_key, gc))
                            })?;
                            match evt {
                                // 招待されたら自分のシード配布が必要(後で処理する)。
                                kamelio_client::GroupEvent::Invited { group_id } => {
                                    let ghex = hex_encode(&group_id);
                                    with_app_data(state, |d| {
                                        groups::mark_seed_pending(d, &ghex, now);
                                        social::push_notif(
                                            d,
                                            Notif {
                                                id: format!("group_invite:{ghex}:{now}"),
                                                kind: "group_invite".into(),
                                                actor_hex: actor.clone(),
                                                post_key: String::new(),
                                                text: ghex.clone(),
                                                at: now,
                                            },
                                        );
                                    })?;
                                }
                                // 名簿(エポック)が進むと自分の送信チェーンも新しくなる。新しい
                                // シードを全員に配り直さないと、以後の自分の発言を誰も復号できない。
                                kamelio_client::GroupEvent::RosterUpdated { group_id, .. } => {
                                    let ghex = hex_encode(&group_id);
                                    with_app_data(state, |d| groups::mark_seed_pending(d, &ghex, now))?;
                                }
                                kamelio_client::GroupEvent::Removed { group_id } => {
                                    let ghex = hex_encode(&group_id);
                                    with_app_data(state, |d| {
                                        d.pending_seed_groups.retain(|p| p.group_hex != ghex);
                                        social::push_notif(
                                            d,
                                            Notif {
                                                id: format!("group_removed:{ghex}"),
                                                kind: "group_removed".into(),
                                                actor_hex: actor.clone(),
                                                post_key: String::new(),
                                                text: ghex.clone(),
                                                at: now,
                                            },
                                        );
                                    })?;
                                }
                                _ => {}
                            }
                        }
                        if let Some(gp) = &ev.message.content.group_payload {
                            let evt = with_client(state, |c| Ok(c.handle_group_payload(gp)))?;
                            if let kamelio_client::GroupEvent::Message {
                                group_id,
                                sender,
                                body,
                            } = evt
                            {
                                if let Ok(text) = String::from_utf8(body) {
                                    let rb: [u8; 8] = kamelio_crypto::rng::random_bytes();
                                    with_app_data(state, |d| {
                                        // ブロックした相手の発言は記録しない。
                                        if d.blocked.contains(&hex_encode(&sender)) {
                                            return;
                                        }
                                        d.group_messages.push(StoredGroupMessage {
                                            id: hex_encode(&rb),
                                            group_hex: hex_encode(&group_id),
                                            sender_hex: hex_encode(&sender),
                                            body: text,
                                            at: ev.message.content.created_at.min(now.saturating_add(MAX_CLOCK_SKEW_SECS)),
                                        });
                                        if d.group_messages.len() > MAX_MESSAGES {
                                            let drop = d.group_messages.len() - MAX_MESSAGES;
                                            d.group_messages.drain(..drop);
                                        }
                                    })?;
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
                        if let (Some(vk), false, false) = (sender_vk.clone(), ev.message.duplicate, from_own_device) {
                            let found = [
                                meta.follow.clone().map(|a| social::Claim::Follow(a, vk.clone())),
                                meta.unfollow.clone().map(|a| social::Claim::Unfollow(a, vk.clone())),
                                meta.notice.clone().map(|k| social::Claim::Notice(k, vk.clone())),
                            ];
                            claims.extend(found.into_iter().flatten());
                        }
                        if ev.message.duplicate || (ev.message.content.body.is_empty() && meta.atts.is_empty()) {
                            continue;
                        }
                        let id = hex_encode(&ev.message.content.msg_id[..8]);
                        let at = ev.message.content.created_at.min(now.saturating_add(MAX_CLOCK_SKEW_SECS));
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
                        // 未知の相手は検証鍵の短縮で仮帰属する。
                        let peer_hex = match (&contact_hex, &sender_vk) {
                            (Some(h), _) => h.clone(),
                            (None, Some(vk)) => format!("unknown:{}", &vk[..16.min(vk.len())]),
                            (None, None) => "unknown".to_string(),
                        };
                        with_app_data(state, |d| {
                            // 同じ msg_id の二重記録はしない(冗長配送・再ポーリング)。
                            if !d.messages.iter().any(|m| m.id == id) {
                                d.messages.push(StoredMessage {
                                    id: id.clone(),
                                    peer_hex,
                                    from_me: false,
                                    body,
                                    at,
                                    atts: meta.atts.clone(),
                                });
                                if d.messages.len() > MAX_MESSAGES {
                                    let drop = d.messages.len() - MAX_MESSAGES;
                                    d.messages.drain(..drop);
                                }
                                new_count += 1;
                            }
                        })?;
                    }
                }
                Err(e) => {
                    // リプレイ・重複は冗長配送では正常(黙って落とす)。
                    if !(e.contains("SessionReplay") || e.contains("DuplicateMessage")) {
                        err_count += 1;
                    }
                }
            }
        }
    }

    // 確かめる前の通知は待ち行列に入れて、受信内容と一緒に永続化する。
    if !claims.is_empty() {
        with_app_data(state, |d| extras::queue_claims(d, claims))?;
    }

    // 3. 復号後の状態を永続化する。ここで失敗したら ack しない
    //    (メッセージはノードに残り、次回また取得できる。重複は検出される)。
    persist_vault(state)?;

    // 4. 永続化できたので ack してノードから消す(鍵はロック下で導き、接続は並行して)。
    let pending_acks = fetched.iter().filter(|f| !f.ids.is_empty()).count();
    let acks: Vec<(&Fetched, zeroize::Zeroizing<[u8; 32]>)> = match with_client(state, |client| {
        let master = client.account().device().mailbox_master();
        fetched
            .iter()
            .filter(|f| !f.ids.is_empty())
            .map(|f| {
                mailbox::derive_capability(master, f.addr.as_bytes(), &f.mbox, MailboxOp::Ack)
                    .map(|cap| (f, cap))
                    .map_err(|_| "capability".to_string())
            })
            .collect()
    }) {
        Ok(a) => a,
        Err(_) => {
            // 鍵を導けなかった(ロック中など)。次の受信でまた取り、重複は読み飛ばされる。
            err_count += pending_acks;
            Vec::new()
        }
    };
    let acked = nodes::par_map(&acks, |(f, ack_cap)| -> bool {
        (|| -> Result<(), String> {
            let mut conn = connect_node(state, &f.addr)?;
            let (ch, exp) = conn.challenge().map_err(|_| "challenge failed".to_string())?;
            let proof = mailbox::prove(ack_cap, &f.mbox, &mailbox::ProofRequest::Ack(&f.ids), &ch, exp);
            conn.ack(&f.mbox, &f.ids, &proof, &ch, exp)
                .map_err(|_| "ack failed".to_string())?;
            Ok(())
        })()
        .is_ok()
    });
    err_count += acked.iter().filter(|ok| !**ok).count();
    drop(acks);

    // 5. グループからの退出の通知を処理する(自分が作成者のグループだけ)。
    for (g, a) in &leave_requests {
        let _ = groups::remove_member_core(state, g, a);
    }

    // フォロー・反応の通知を確かめて反映する(ノードへの問い合わせを伴う。待ち行列から
    // 1 回 MAX_FOLLOW_CHECKS 件ずつ)。
    social::process_claims(state);

    // 6. 招待されたグループへの自分のシード配布(重い発見を伴うので末尾で)。
    process_pending_seed_distributions(state);

    // 7. 使い捨てプレキーが消費されていたら、補充してバンドルを出し直す(次の相手が
    //    消費済みのプレキーを選ばないように)。
    let _ = refresh_bundle_if_consumed(state);

    Ok(PollResult {
        received: new_count,
        errors: err_count,
    })
}

/// 使い捨てプレキーが減っていたら補充し、バンドルだけを全ノードに出し直す。
/// 永続化規律: 補充した秘密鍵を永続化してから公開する(公開した鍵の秘密を失わない)。
fn refresh_bundle_if_consumed(state: &AppState) -> Result<(), String> {
    let own = own_node_addrs(state);
    let (gen, nodes, epoch) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let mut d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        // 公開前(相手がまだバンドルを取れない)・解除済みの端末では出さない。
        if d.last_identity_publish == 0 || d.device_revoked {
            return Ok(());
        }
        let nodes = effective_nodes(&d, &own);
        drop(d);
        let replenished = with_same_client(state, gen, |c| {
            c.ensure_prekey_stock(PREKEY_STOCK, PREKEY_STOCK)
                .map_err(|_| "prekey replenish failed".to_string())
        })?;
        if !replenished {
            return Ok(());
        }
        d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        d.bundle_epoch = d.bundle_epoch.saturating_add(1);
        let epoch = d.bundle_epoch;
        drop(d);
        crate::persist_vault_locked(state)?;
        (gen, nodes, epoch)
    };
    let now = now();
    let mut published = 0usize;
    for addr in &nodes {
        if let Ok(mut conn) = connect_node(state, addr) {
            if with_same_client(state, gen, |c| {
                c.publish_bundle(&mut conn, epoch, now, now + 30 * 86400)
                    .map_err(|_| "bundle publish failed".to_string())
            })
            .is_ok()
            {
                published += 1;
            }
        }
    }
    if published == 0 {
        return Err("bundle publish failed".into());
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
}

#[tauri::command]
pub fn get_conversation(account_hex: String, state: tauri::State<AppState>) -> Vec<MessageInfo> {
    state
        .app_data
        .lock()
        .map(|d| {
            d.messages
                .iter()
                .filter(|m| m.peer_hex == account_hex)
                .map(|m| MessageInfo {
                    id: m.id.clone(),
                    peer: m.peer_hex.clone(),
                    from_me: m.from_me,
                    body: m.body.clone(),
                    at: m.at,
                    atts: m.atts.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Serialize)]
pub struct ConversationSummary {
    pub peer: String,
    pub name: String,
    pub avatar: String,
    pub last_body: String,
    pub last_at: u64,
}

#[tauri::command]
pub fn list_conversations(state: tauri::State<AppState>) -> Vec<ConversationSummary> {
    state
        .app_data
        .lock()
        .map(|d| {
            let mut out: Vec<ConversationSummary> = Vec::new();
            // ブロックした相手の会話は一覧に出さない。
            for c in d.contacts.iter().filter(|c| !d.blocked.contains(&c.account_hex)) {
                let mut msgs: Vec<&StoredMessage> = d
                    .messages
                    .iter()
                    .filter(|m| m.peer_hex == c.account_hex)
                    .collect();
                msgs.sort_by_key(|m| m.at);
                let (last_body, last_at) = msgs
                    .last()
                    .map(|m| {
                        let b = if m.body.is_empty() && !m.atts.is_empty() { "画像".to_string() } else { m.body.clone() };
                        (b, m.at)
                    })
                    .unwrap_or_default();
                out.push(ConversationSummary {
                    peer: c.account_hex.clone(),
                    name: c.display_name.clone(),
                    avatar: c.avatar.clone(),
                    last_body,
                    last_at,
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
pub fn fetch_timeline(state: tauri::State<AppState>) -> Result<Vec<PostInfo>, String> {
    fetch_timeline_core(&state)
}

pub(crate) fn fetch_timeline_core(state: &AppState) -> Result<Vec<PostInfo>, String> {
    let own = own_node_addrs(state);
    // 開始時のアカウントを覚える(同期の途中で切り替わったら、結果を別アカウントの
    // Vault に混ぜない)。世代・自分の ID・アプリデータは差し替えと同じロックの下で読む。
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (self_hex, own_dev_hex) = with_client(state, |c| {
        Ok((hex_encode(&c.account().account_id()), hex_encode(&c.account().device().device_id())))
    })?;
    let (nodes, mut authors, cursors) = {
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
        (search_nodes(&d, &own), a, d.feed_cursors.clone())
    };
    drop(_persist);
    if !authors.contains(&self_hex) {
        authors.push(self_hex.clone());
    }
    let now = now();
    // 連絡先のプロフィール(表示名・アバター)は数分ごとにだけ取り直す。
    let want_profiles = now.saturating_sub(LAST_PROFILE_SYNC.load(std::sync::atomic::Ordering::SeqCst)) >= PROFILE_SYNC_SECS;
    if want_profiles {
        LAST_PROFILE_SYNC.store(now, std::sync::atomic::Ordering::SeqCst);
    }
    if !nodes.is_empty() {
        // 著者ごとの同期を scoped スレッドで並行する(Tor では接続が秒単位)。
        const TIMELINE_THREADS: usize = 6;
        let nthreads = TIMELINE_THREADS.min(authors.len().max(1));
        let mut chunks: Vec<Vec<String>> = (0..nthreads).map(|_| Vec::new()).collect();
        for (i, a) in authors.iter().enumerate() {
            chunks[i % nthreads].push(a.clone());
        }
        let state_ref: &AppState = state;
        let self_ref = &self_hex;
        // ブラウザ版(WebAssembly)はスレッドを作れないので順に行う。
        #[cfg(kamelio_web)]
        let results: Vec<Vec<AuthorSync>> = chunks
            .iter()
            .map(|chunk| {
                chunk
                    .iter()
                    .map(|author_hex| {
                        let profile = want_profiles && author_hex != self_ref;
                        sync_author(state_ref, &nodes, author_hex, &cursors, now, profile)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        #[cfg(not(kamelio_web))]
        let results: Vec<Vec<AuthorSync>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in chunks.into_iter().filter(|c| !c.is_empty()) {
                let nodes_ref = &nodes;
                let cursors_ref = &cursors;
                // scope.spawn はスレッドを作れないと panic する(リリースは panic=abort で
                // アプリごと落ちる)。作れなかった分は今回は同期せず、次の周期に回す。
                let spawned = std::thread::Builder::new()
                    .name("kamelio-timeline".into())
                    .spawn_scoped(scope, move || {
                        chunk
                            .iter()
                            .map(|author_hex| {
                                let profile = want_profiles && author_hex != self_ref;
                                sync_author(state_ref, nodes_ref, author_hex, cursors_ref, now, profile)
                            })
                            .collect::<Vec<_>>()
                    });
                if let Ok(h) = spawned {
                    handles.push(h);
                }
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        // 同期の結果を手元に反映する(変化があったときだけ永続化する)。開始後に
        // アカウントが切り替わっていたら、結果は捨てる。
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let mut changed = false;
        with_app_data(state, |d| {
            let mut new_posts: Vec<CachedPost> = Vec::new();
            for r in results.iter().flatten() {
                // 端末リストを取れた著者は、リストから外れた端末(・期限切れのリスト)の
                // 投稿を手元のキャッシュからも消す(削除された端末の投稿を見せ続けない)。
                if let Some(valid) = &r.valid_devices {
                    let before = d.timeline.len() + d.feed_cursors.len();
                    d.timeline
                        .retain(|p| p.author_hex != r.author_hex || valid.contains(&p.device_hex));
                    // 外れた端末の同期位置も捨てる(再び加わったら最初から同期し直す)。
                    d.feed_cursors
                        .retain(|c| c.author_hex != r.author_hex || valid.contains(&c.device_hex));
                    changed |= d.timeline.len() + d.feed_cursors.len() != before;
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
                    if !d.timeline.iter().any(|x| x.id == p.id) {
                        let mut p = p.clone();
                        // 投稿時刻は投稿者が決める値なので、未来の日付で枠を占有させない。
                        p.at = p.at.min(now.saturating_add(MAX_CLOCK_SKEW_SECS));
                        new_posts.push(p.clone());
                        d.timeline.push(p);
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
                if let Some((name, bio, avatar)) = &r.profile {
                    if let Some(c) = d.contacts.iter_mut().find(|c| c.account_hex == r.author_hex) {
                        if !name.is_empty() && c.display_name != *name {
                            c.display_name = name.clone();
                            changed = true;
                        }
                        if c.bio != *bio || c.avatar != *avatar {
                            c.bio = bio.clone();
                            c.avatar = avatar.clone();
                            changed = true;
                        }
                    }
                }
            }
            // 自分の投稿への反応(いいね・返信・リポスト)を通知にする。
            social::notify_from_posts(d, &self_hex, &new_posts);
            // 別の端末で削除した自分の投稿を、手元の削除の記録にも入れる。
            changed |= extras::record_own_deletions(d, &self_hex, &new_posts);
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
                d.timeline.sort_by_key(|p| std::cmp::Reverse(p.at));
                d.timeline.truncate(MAX_TIMELINE_CACHE);
                // Vault の容量(16 MiB)を圧迫しないよう、本文の合計でも上限を設ける。
                let mut total = 0usize;
                let mut cut = d.timeline.len();
                for (i, p) in d.timeline.iter().enumerate() {
                    total += p.body.len() + p.refs.iter().map(|r| r.len()).sum::<usize>();
                    if total > MAX_TIMELINE_BYTES {
                        cut = i;
                        break;
                    }
                }
                d.timeline.truncate(cut);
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
    social::timeline_view(state, &self_hex)
}

/// 連絡先のプロフィールを最後に取り直した時刻。
static LAST_PROFILE_SYNC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// 連絡先のプロフィールを取り直す間隔(秒)。
const PROFILE_SYNC_SECS: u64 = 600;

/// 新しい同期結果 `c` が、保存済みの `x` より進んでいるか。
fn cursor_supersedes(x: &FeedCursor, c: &FeedCursor) -> bool {
    if x.broken {
        return false; // 分岐の印は消さない
    }
    if c.broken {
        return true;
    }
    if c.next_key != x.next_key {
        return c.next_key > x.next_key;
    }
    // 同じ位置: 起点探しがより下まで進んだ(0 = 済み を最も進んだとみなす)、
    // または起点が決まった。
    let depth = |v: &FeedCursor| if v.search_below == 0 { 0 } else { v.search_below };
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
/// 初回の同期で最新を探すために一覧をたどるページ数の上限(1 ページ最大 512 件)。
const MAX_LIST_PAGES: usize = 20;
/// 一覧の 1 ページの最大件数(ノードと同じ上限。ずれるとページングが
/// 途中で止まるので、自前の値ではなくノード側の定数を使う)。
const LIST_PAGE: usize = kamelio_delivery::objects::MAX_LIST_RESULTS;

/// 1 人の著者の同期結果。
struct AuthorSync {
    author_hex: String,
    cursors: Vec<FeedCursor>,
    posts: Vec<CachedPost>,
    /// 端末リストを取得できたときの、有効な端末(16 進)。期限切れなら空。
    /// 取得できなかったら None(手元のキャッシュはそのまま)。
    valid_devices: Option<Vec<String>>,
    /// プロフィール(表示名・自己紹介・アバター参照)。取りに行かなかったら None。
    profile: Option<(String, String, String)>,
    /// 期限内の端末リストの項目(自分のアカウントなら、リンク済みの別端末を知るのに使う)。
    entries: Vec<kamelio_core::objects::DeviceListEntry>,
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
/// 受理する。`get(key)` は、そのキーの署名・著者・端末の検査に通った投稿を返す
/// (Ok(None) = どのノードにも本物が無い → 飛ばす、Err = 確かめられない → 止める)。
/// 戻り値は受理した投稿とそのキー連番。
fn advance_feed(
    cur: &mut FeedCursor,
    candidates: &[u64],
    max_accept: usize,
    mut get: impl FnMut(u64) -> Result<Option<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>>, ()>,
) -> Vec<(u64, kamelio_core::objects::PublicPost)> {
    let mut out = Vec::new();
    // 本物でないキー(ごみ・再掲)に費やす取得の上限。同期位置より先のごみは毎回
    // 一覧に載るので、上限が無いと更新のたびに大量の往復をさせられる。
    let mut failures = 0usize;
    for &key in candidates {
        if out.len() >= max_accept || failures >= MAX_FAILED_FETCHES {
            break;
        }
        if key < cur.next_key {
            continue;
        }
        let obj = match get(key) {
            Ok(Some(o)) => o,
            Ok(None) => {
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
        match chain_step(cur, &obj.payload) {
            ChainStep::Skip => {
                failures += 1;
                continue;
            }
            ChainStep::Fork => {
                cur.broken = true;
                break;
            }
            ChainStep::Accept | ChainStep::Rebase => {
                let Ok(envelope) = obj.encode_envelope() else {
                    break;
                };
                cur.last_hash = kamelio_client::feed::post_hash(&envelope);
                cur.next_seq = obj.payload.device_sequence.saturating_add(1);
                cur.next_key = key.saturating_add(1);
                cur.unanchored = false;
                out.push((key, obj.payload));
            }
        }
    }
    out
}

/// ノードごとの接続(必要になったときに張り、失敗したらその回は使わない)。
pub(crate) struct NodeConns<'a> {
    state: &'a AppState,
    addrs: &'a [String],
    conns: Vec<Option<BoxedNodeClient>>,
    /// この回は使わない(接続できなかった、または途中で切れた)。
    dead: Vec<bool>,
    /// 途中で切れた(一部の取得の結果が分からない)。接続すらできなかったノードとは
    /// 区別する — ずっと落ちているノードのせいで同期が止まり続けないように。
    dropped: Vec<bool>,
}

impl<'a> NodeConns<'a> {
    fn new(state: &'a AppState, addrs: &'a [String]) -> Self {
        NodeConns {
            state,
            addrs,
            conns: addrs.iter().map(|_| None).collect(),
            dead: addrs.iter().map(|_| false).collect(),
            dropped: addrs.iter().map(|_| false).collect(),
        }
    }

    fn get(&mut self, i: usize) -> Option<&mut BoxedNodeClient> {
        if self.dead[i] {
            return None;
        }
        if self.conns[i].is_none() {
            match connect_node(self.state, &self.addrs[i]) {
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

    fn mark_failed(&mut self, i: usize) {
        // 接続が切れた。この回の残りでは張り直さない(Tor の待ちを繰り返さない)。
        self.conns[i] = None;
        self.dead[i] = true;
        self.dropped[i] = true;
    }

    /// 投稿キーの内容を、検証できるものが見つかるまでノードを順に当たって得る。
    /// 戻り値: Ok(Some) = 見つかった、Ok(None) = 応答したノードのどれにも本物が無い、
    /// Err(()) = 確かめられなかった(応答したノードが無い、またはこの回の途中で切れた
    /// ノードがある — そこにだけ在ったかもしれないので欠落と決めつけない)。最初から
    /// 接続できないノードは数えない(ずっと落ちているノードで同期を止めない)。
    fn fetch_post(
        &mut self,
        key: &[u8],
        check: &dyn Fn(&[u8]) -> Option<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>>,
    ) -> Result<Option<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>>, ()> {
        let mut answered = false;
        let mut failed = false;
        for i in 0..self.addrs.len() {
            let Some(c) = self.get(i) else {
                failed |= self.dropped[i];
                continue;
            };
            match c.get_object(kamelio_net::protocol::objkind::POST, key) {
                Ok(Some((_v, bytes))) => {
                    answered = true;
                    if let Some(obj) = check(&bytes) {
                        return Ok(Some(obj));
                    }
                }
                Ok(None) | Err(kamelio_net::client::NetError::NodeError(_)) => answered = true,
                Err(_) => {
                    self.mark_failed(i);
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
                    Ok(k) => k,
                    Err(kamelio_net::client::NetError::NodeError(_)) => break,
                    Err(_) => {
                        self.mark_failed(i);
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

/// 1 人の著者の新着を同期する。
fn sync_author(
    state: &AppState,
    nodes: &[String],
    author_hex: &str,
    cursors: &[FeedCursor],
    now: u64,
    want_profile: bool,
) -> AuthorSync {
    use kamelio_core::objects::{PublicPost, SignedObject};
    let mut out = AuthorSync {
        author_hex: author_hex.to_string(),
        cursors: Vec::new(),
        posts: Vec::new(),
        valid_devices: None,
        profile: None,
        entries: Vec::new(),
    };
    let Some(account) = hex_to_account(author_hex) else {
        return out;
    };
    let mut conns = NodeConns::new(state, nodes);
    // 端末リスト(ルート鍵で検証・巻き戻しゲートつき)。
    let mut list = None;
    for i in 0..nodes.len() {
        let Some(conn) = conns.get(i) else { continue };
        if let Ok(Some((l, root))) = with_client(state, |c| {
            c.fetch_device_list_by_account(conn, &account)
                .map_err(|_| "discovery failed".to_string())
        }) {
            // 同じノードからプロフィールも取る(ルート鍵で検証)。
            if want_profile {
                if let Ok(Some(p)) = Client::fetch_profile_full(conn, &account, &root) {
                    out.profile = Some((
                        p.display_name.chars().take(MAX_PROFILE_CHARS).collect(),
                        p.bio.chars().take(MAX_PROFILE_CHARS).collect(),
                        p.avatar_ref.filter(|r| media::is_image_ref(r)).unwrap_or_default(),
                    ));
                }
            }
            list = Some(l);
            break;
        }
    }
    let Some(list) = list else {
        return out;
    };
    // 期限切れの端末リストの端末の新しい投稿は受け付けない(FeedVerifier と同じ方針)。
    // ただし手元の投稿は消さない(相手がしばらくアプリを開いていないだけのことが多い。
    // 端末の削除は、期限内の新しいリストから端末が外れることで表される)。
    if now >= list.expires_at {
        return out;
    }
    out.valid_devices = Some(list.devices.iter().map(|d| hex_encode(&d.device_id)).collect());
    out.entries = list.devices.clone();
    // 1 人の著者が大量の端末を載せても、他の連絡先の同期位置を押し出さないよう上限を設ける。
    for dev in list.devices.iter().take(MAX_DEVICES_PER_AUTHOR) {
        let Ok(vk) = HybridVerifyingKey::from_bytes(&dev.verify_key) else {
            continue;
        };
        let device_id = dev.device_id;
        let device_hex = hex_encode(&device_id);
        let prefix = [&account[..], &device_id[..]].concat();
        // 署名・著者・端末の検査に通るものだけを候補にする(第三者がキーに置いたごみは
        // 無視する。ごみで同期の起点や位置が動くことはない)。
        let check = |b: &[u8]| -> Option<SignedObject<PublicPost>> {
            let obj = SignedObject::<PublicPost>::decode_envelope(b).ok()?;
            obj.verify(&vk).ok()?;
            (obj.payload.author_id == account && obj.payload.device_id == device_id).then_some(obj)
        };
        // 取得済みの検証結果を覚えておく(起点探しと同期で二度取りしない)。
        type Fetched = Result<Option<SignedObject<PublicPost>>, ()>;
        let mut memo: std::collections::HashMap<u64, Fetched> = std::collections::HashMap::new();
        let mut fetch = |conns: &mut NodeConns, k: u64| -> Fetched {
            memo.entry(k)
                .or_insert_with(|| {
                    let key = kamelio_client::social::post_key(&account, &device_id, k);
                    conns.fetch_post(&key, &check)
                })
                .clone()
        };
        let existing = cursors
            .iter()
            .find(|c| c.author_hex == author_hex && c.device_hex == device_hex)
            .cloned()
            .unwrap_or_else(|| FeedCursor {
                author_hex: author_hex.to_string(),
                device_hex: device_hex.clone(),
                next_key: 0,
                last_hash: [0u8; 32],
                next_seq: 0,
                unanchored: true,
                broken: false,
                search_below: u64::MAX,
            });
        if existing.broken {
            continue;
        }
        let (mut cur, candidates) = if existing.search_below == 0 {
            // 前回の続き: 同期位置以上のキーだけを一覧で得る(新着が無ければ 1 往復)。
            let Some(seqs) = conns.list_seqs(&prefix, existing.next_key, 2) else {
                out.cursors.push(existing);
                continue;
            };
            (existing, seqs)
        } else {
            // 起点探し: 全キーをたどり、`search_below` 未満を新しい方から検証して、
            // 本物の投稿のうち新しい方から INITIAL_BACKFILL 件目を起点にする。ごみの
            // キーは検証に通らないので起点にならない。試行の上限に達したら、続きの
            // 位置を覚えて次回に回す(ごみで探索が永久に止まることはない)。
            let Some(seqs) = conns.list_seqs(&prefix, 0, MAX_LIST_PAGES) else {
                continue;
            };
            let mut cur = existing;
            let mut verified = 0usize;
            let mut start_key = None;
            let mut last_scanned = None;
            let mut exhausted = false;
            for (attempts, &k) in seqs.iter().rev().filter(|&&k| k < cur.search_below).enumerate() {
                if verified >= INITIAL_BACKFILL {
                    break;
                }
                if attempts >= MAX_VERIFY_ATTEMPTS {
                    exhausted = true;
                    break;
                }
                last_scanned = Some(k);
                if fetch(&mut conns, k)
                    .ok()
                    .flatten()
                    .is_some_and(|o| key_matches(k, &o.payload))
                {
                    verified += 1;
                    start_key = Some(k);
                }
            }
            match start_key {
                Some(k) => {
                    cur.next_key = k;
                    cur.search_below = 0;
                }
                None if exhausted => {
                    // ごみばかりだった。続きの位置を覚えて次回探す。
                    cur.search_below = last_scanned.unwrap_or(0).max(1);
                    out.cursors.push(cur);
                    continue;
                }
                None => continue, // 本物の投稿がまだ無い(次回は最初から探す)
            }
            let cands: Vec<u64> = seqs.into_iter().filter(|&k| k >= cur.next_key).collect();
            (cur, cands)
        };
        let accepted = advance_feed(&mut cur, &candidates, MAX_SYNC_PER_DEVICE, |k| fetch(&mut conns, k));
        for (key, p) in accepted {
            out.posts.push(CachedPost {
                id: hex_encode(&p.post_id),
                author_hex: author_hex.to_string(),
                device_hex: device_hex.clone(),
                body: p.content.chars().take(4096).collect(),
                at: p.created_at,
                key_seq: key,
                refs: social::sanitize_refs(&p.attachment_refs),
            });
        }
        out.cursors.push(cur);
    }
    out
}

/// 招待リンクの形式。`kamelio://add?a=<アカウント ID>&n=<ノード>&n=<ノード>`。
const INVITE_PREFIX: &str = "kamelio://add?";
/// 招待リンクに載せるノードの数。
const INVITE_NODES: usize = 2;

/// アカウント ID か招待リンクを解釈する。戻り値は (小文字の ID, 相手のノード)。
/// ノードは形式と「手元のネットワークを指さない」ことを検査したものだけ。
fn parse_invite(input: &str) -> Option<(String, Vec<String>)> {
    let input = input.trim();
    let Some(query) = input.strip_prefix(INVITE_PREFIX) else {
        let hex = input.to_ascii_lowercase();
        return hex_to_account(&hex).map(|_| (hex, Vec::new()));
    };
    let mut account: Option<String> = None;
    let mut nodes = Vec::new();
    for part in query.split('&') {
        // 空の部分や '=' の無い部分(メッセンジャーが足した末尾の '&' など)は飛ばす。
        let Some((k, v)) = part.split_once('=') else { continue };
        match k {
            "a" => account = Some(v.to_ascii_lowercase()),
            "n" if nodes.len() < INVITE_NODES
                && valid_node_addr(v)
                && kamelio_delivery::routable_discovered_addr(v) =>
            {
                nodes.push(v.to_string());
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
    for n in nodes.iter().filter(|n| kamelio_delivery::routable_discovered_addr(n)).take(INVITE_NODES) {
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
    let changed = with_app_data(&state, |d| {
        if d.blocked.contains(&hex) {
            return Ok(false);
        }
        if d.blocked.len() >= MAX_BLOCKED {
            return Err("block list full".to_string());
        }
        d.blocked.push(hex.clone());
        // 端末鍵も覚える(あとで連絡先から外しても、その端末からの DM を捨てられるように)。
        let vks: Vec<String> = d
            .contacts
            .iter()
            .filter(|c| c.account_hex == hex)
            .flat_map(|c| c.devices.iter().filter_map(|dev| vk_fingerprint_hex(&dev.vk_hex)))
            .collect();
        for vk in vks {
            let entry = (hex.clone(), vk);
            if !d.blocked_vks.contains(&entry) && d.blocked_vks.len() < MAX_BLOCKED * 4 {
                d.blocked_vks.push(entry);
            }
        }
        Ok(true)
    })??;
    if changed {
        persist_vault(&state)?;
    }
    Ok(())
}

#[tauri::command(async)]
pub fn unblock_account(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let hex = account_hex.trim().to_ascii_lowercase();
    let changed = with_app_data(&state, |d| {
        let before = d.blocked.len();
        d.blocked.retain(|b| *b != hex);
        d.blocked_vks.retain(|(a, _)| *a != hex);
        d.blocked.len() != before
    })?;
    if changed {
        persist_vault(&state)?;
    }
    Ok(())
}

#[tauri::command(async)]
pub fn list_blocked(state: tauri::State<AppState>) -> Vec<String> {
    state.app_data.lock().map(|d| d.blocked.clone()).unwrap_or_default()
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

    fn sample_app_data() -> AppData {
        let mut d = AppData::new();
        d.nodes = vec!["127.0.0.1:9393".to_string(), "example.onion:9393".to_string()];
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
        });
        d.messages.push(StoredMessage {
            id: "abcd".to_string(),
            peer_hex: hex_encode(&[7u8; 32]),
            from_me: true,
            body: "こんにちは".to_string(),
            at: 12345,
            atts: vec!["km1|image/png|1|1|aa|bb|cc".to_string()],
        });
        d
    }

    /// 実際に署名した投稿列(キー = device_sequence + 1、アプリの取り決め)。
    fn signed_posts(n: usize) -> Vec<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>> {
        use kamelio_core::objects::{PublicPost, SignedObject};
        let account = kamelio_core::account::Account::create(1_000).unwrap().account;
        let mut client = Client::new(account, 1, 1);
        (0..n)
            .map(|i| {
                let env = client.publish_post(&format!("post {i}"), "public", 1_000 + i as u64).unwrap();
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
        assert_eq!(advance_feed(&mut cur, &keys, 100, |k| Ok(get(k))).len(), 10);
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
            total += advance_feed(&mut cur, &keys, 100, |k| Ok(get(k))).len();
        }
        assert_eq!(total, 300);
        assert!(!cur.broken);
        assert_eq!(cur.next_seq, 300);
        // 追いついた後は何も取らない(新着だけを取る)。
        assert!(advance_feed(&mut cur, &keys, 100, |k| Ok(get(k))).is_empty());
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
        let keys: Vec<u64> = (1..=5).chain(41..=60).chain(std::iter::once(1000)).collect();
        let mut cur = cursor_at(1);
        let got = advance_feed(&mut cur, &keys, 100, |k| Ok(get(k)));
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
        let flaky = |k: u64| if k == 3 { Err(()) } else { Ok(posts.get(k as usize - 1).cloned()) };
        assert_eq!(advance_feed(&mut cur, &keys, 100, flaky).len(), 2);
        assert_eq!(cur.next_key, 3, "must stop at the unknown key and retry later");
        // 次の同期で取れれば、連鎖どおりに続きを受理する。
        let ok = |k: u64| Ok(posts.get(k as usize - 1).cloned());
        assert_eq!(advance_feed(&mut cur, &keys, 100, ok).len(), 3);
        assert!(!cur.broken);
    }

    #[test]
    fn feed_sync_detects_forks() {
        let posts = signed_posts(5);
        // 別の連鎖の連番 2(直前のハッシュが違う)。同じ連番で別内容 = 分岐。
        let other = signed_posts(3);
        let mut cur = cursor_at(1);
        let keys = [1u64, 2, 3];
        let first_two = |k: u64| if k <= 2 { posts.get(k as usize - 1).cloned() } else { None };
        assert_eq!(advance_feed(&mut cur, &keys, 100, |k| Ok(first_two(k))).len(), 2);
        let forked = |k: u64| if k == 3 { other.get(2).cloned() } else { None };
        assert!(advance_feed(&mut cur, &keys, 100, |k| Ok(forked(k))).is_empty());
        assert!(cur.broken, "same sequence with a different predecessor is a fork");
    }

    #[test]
    fn invite_links_parse_and_reject_local_nodes() {
        let id = "ab".repeat(32);
        assert_eq!(parse_invite(&id.to_uppercase()), Some((id.clone(), vec![])));
        let link = format!("kamelio://add?a={id}&n=8.8.4.4:9393&n=192.168.1.5:9393&n=x.onion:9393");
        let (a, nodes) = parse_invite(&link).unwrap();
        assert_eq!(a, id);
        // 手元のネットワークを指すものは捨てる(上限 2 件)。
        assert_eq!(nodes, vec!["8.8.4.4:9393".to_string(), "x.onion:9393".to_string()]);
        assert!(parse_invite("kamelio://add?n=8.8.4.4:9393").is_none());
        assert!(parse_invite("not an id").is_none());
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
            own_addr.to_uppercase(), // 大文字小文字の違いでもすり抜けない
            "peer.onion:9393".to_string(),
        ];
        let own = vec![own_addr.to_string()];
        let eff = effective_nodes(&d, &own);
        // 順序は 手動 → 公式シード → 自動発見。
        let mut expected = vec!["127.0.0.1:9393".to_string()];
        expected.extend(builtin_seeds());
        expected.push("peer.onion:9393".to_string());
        assert_eq!(eff, expected);
        // 手動設定に入れても除外される(配送先として公開させない)。
        d.nodes.push(own_addr.to_string());
        assert!(!effective_nodes(&d, &own).iter().any(|a| is_own_node(a, &own)));
        // 自分のノードがなければ従来どおり(手動 2 + 公式シード + 発見 2)。
        assert_eq!(effective_nodes(&d, &[]).len(), 4 + builtin_seeds().len());
    }

    #[test]
    fn unknown_sender_messages_survive_reload() {
        let mut d = AppData::new();
        for (i, peer) in ["unknown:0123456789abcdef", "unknown:zz", "unknown:", "x"].iter().enumerate() {
            d.messages.push(StoredMessage {
                id: format!("m{i}"),
                peer_hex: peer.to_string(),
                from_me: false,
                body: "hi".into(),
                at: 1,
                atts: Vec::new(),
            });
        }
        let back = app_data_from_cbor(&app_data_to_cbor(&d));
        let peers: Vec<&str> = back.messages.iter().map(|m| m.peer_hex.as_str()).collect();
        assert_eq!(peers, vec!["unknown:0123456789abcdef"]);
    }

    #[test]
    fn app_data_roundtrip() {
        let d = sample_app_data();
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.nodes, d.nodes);
        assert_eq!(back.contacts.len(), 1);
        assert_eq!(back.contacts[0].display_name, "テスト相手");
        assert_eq!(back.contacts[0].devices.len(), 1);
        assert_eq!(back.messages.len(), 1);
        assert_eq!(back.messages[0].body, "こんにちは");
        assert!(back.messages[0].from_me);
    }

    #[test]
    fn envelope_roundtrip() {
        let d = sample_app_data();
        let client = b"fake-client-snapshot";
        let app = app_data_to_cbor(&d);
        let env = wrap_envelope(client, &app);
        let (c, a) = unwrap_envelope(&env).unwrap();
        assert_eq!(c, client);
        assert_eq!(a.nodes, d.nodes);
        assert_eq!(a.messages.len(), 1);
    }

    #[test]
    fn legacy_envelope_is_bare_snapshot() {
        // 旧形式: クライアントスナップショット(CBOR マップ)が直接入っている。
        // 先頭がマップのペイロードはクライアントとして返し、アプリデータは空。
        use kamelio_cbor::Value;
        let legacy = kamelio_cbor::encode(&Value::map(vec![("entropy", Value::bytes(vec![1u8; 32]))])).unwrap();
        let (c, a) = unwrap_envelope(&legacy).unwrap();
        assert_eq!(c, legacy);
        assert!(a.nodes.is_empty());
        assert!(a.contacts.is_empty());
    }

    #[test]
    fn comm_mode_roundtrip() {
        let mut d = AppData::new();
        d.comm_mode = CommMode::Strict;
        let bytes = app_data_to_cbor(&d);
        let back = app_data_from_cbor(&bytes);
        assert_eq!(back.comm_mode, CommMode::Strict);
        // モード情報がない古いデータは standard に落ちる。
        let d2 = AppData::new();
        let bytes2 = app_data_to_cbor(&d2);
        let back2 = app_data_from_cbor(&bytes2);
        assert_eq!(back2.comm_mode, CommMode::Standard);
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
                key_seq: i as u64,
                refs: Vec::new(),
            });
        }
        d.messages.push(StoredMessage {
            id: "m".into(),
            peer_hex: "p".into(),
            from_me: false,
            body: "大事なメッセージ".into(),
            at: 1,
            atts: Vec::new(),
        });
        enforce_cbor_budget(&mut d);
        assert!(app_data_to_cbor(&d).len() <= 8 * 1024 * 1024);
        // 再取得できるキャッシュは捨てられても、DM の履歴は残る。
        assert!(d.timeline.len() < 300);
        assert_eq!(d.messages.len(), 1);
    }

    #[test]
    fn small_app_data_is_not_shed() {
        let mut d = sample_app_data();
        let before = app_data_to_cbor(&d).len();
        enforce_cbor_budget(&mut d);
        assert_eq!(app_data_to_cbor(&d).len(), before);
    }
}

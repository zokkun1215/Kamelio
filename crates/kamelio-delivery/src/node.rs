//! メールボックスノードの保管・認証ロジック(§18)。
//!
//! 時刻はテスト容易性のため引数で受け取る。ネットワーク実装時は
//! システム時刻を渡せばよい。

use kamelio_core::mailbox::{self, MailboxOp, ProofRequest};
use kamelio_crypto::hash::sha256;
use kamelio_crypto::mac::HMAC_LEN;
use std::collections::HashMap;

/// エンベロープ(blob)の最大サイズ。1 MiB。
/// 大きなメディアは添付として別途扱う(§21)。
pub const MAX_BLOB_LEN: usize = 1024 * 1024;
/// メールボックスあたりの保管上限。
pub const MAX_ENVELOPES_PER_MAILBOX: usize = 1024;
/// メールボックスあたりの保管バイト上限(blob 合計)。
pub const MAX_MAILBOX_BYTES: usize = 32 * 1024 * 1024;
/// ノード全体のエンベロープ保管バイト上限(blob 合計)。
/// 預け入れ・新規登録は無認証なので、全体上限がないと
/// メールボックスの大量作成と充填でノードのメモリを枯渇させられる。
pub const MAX_TOTAL_ENVELOPE_BYTES: usize = 1024 * 1024 * 1024;
/// 登録できるメールボックス数の上限(無認証の新規登録による枯渇対策)。
pub const MAX_MAILBOXES: usize = 100_000;
/// エンベロープ 1 件あたりの保管オーバーヘッド見積もり(構造体・id・確保)。
/// 容量計上は `blob.len() + ENVELOPE_OVERHEAD` で行う。blob 長だけを数えると、
/// 極小 blob を大量に預けて計上の数十倍のメモリを消費させられる。
pub const ENVELOPE_OVERHEAD: usize = 128;
/// 受領確認・削除要求 1 回で指定できる id の最大数。
/// (メールボックスの件数上限と同じ。超過は処理せず拒否する)
pub const MAX_IDS_PER_REQUEST: usize = MAX_ENVELOPES_PER_MAILBOX;
/// メールボックス ID の最大長。正規の ID は 32 バイト(HMAC 出力)。
/// 長さ無制限だと ID 自体でメモリを枯渇させられる。
pub const MAX_MAILBOX_ID_LEN: usize = 64;
/// エンベロープの保管期間の上限(秒)。30 日。
/// 送信者が遠未来の期限を指定しても、ここで丸める(ノードローカル方針)。
pub const MAX_ENVELOPE_TTL_SECS: u64 = 30 * 24 * 3600;
/// 1 回の取得で返す blob 合計バイトの上限。
///
/// 応答はワイヤのフレーム上限(kamelio-net の 2 MiB)に収まらなければ
/// クライアントに拒否され、メールボックスが恒久的に取得不能になる
/// (2 通の 1 MiB 預け入れで誰でも起こせる DoS)。古い順にこの予算まで
/// 返し、残りは受領確認後の次回取得で返す。1 件は必ず収まる。
pub const MAX_FETCH_BYTES: usize = MAX_BLOB_LEN + MAX_BLOB_LEN / 2;
/// 取得応答 1 件あたりのエンコード上のオーバーヘッド見積もり(id・ヘッダー)。
pub const FETCH_ENTRY_OVERHEAD: usize = 64;
/// チャレンジの有効期間(秒)。
pub const CHALLENGE_TTL_SECS: u64 = 60;
/// チャレンジの連番(ノード起動ごとの単調増加)。使い捨ての強制はメールボックスごとの
/// 有界な使用済みチャレンジ記録(連番 → 期限)で行い、期限切れは掃除する。未使用の
/// 古いチャレンジは順序に関係なく有効なままで、再生された使用済みチャレンジだけを拒否する。
/// 1 メールボックスで上限まで消費しても他メールボックスには影響しない。上限に達した
/// メールボックスは期限切れの掃除で枠が戻るまで新しい証明を拒否する。
/// 再起動で MAC 鍵と連番が新しくなり、古い証明は無効。
pub const MAX_USED_CHALLENGES_PER_MAILBOX: usize = 4096;
/// 配信拒否の解除 1 回で署名を検証し直す投稿数の上限。
/// 通常の put/backlog の取り込みと同じく、ロックの外で少しずつ確かめる。
pub const RESTORED_REINDEX_CAP: usize = 64;

#[derive(Debug, PartialEq)]
pub enum DeliveryError {
    /// 未知のメールボックス。
    UnknownMailbox,
    /// 証明の検証失敗(鍵不一致・改ざん・操作違い)。
    ProofInvalid,
    /// チャレンジが未知・消費済み・期限切れ。
    ChallengeInvalid,
    /// 証明の有効期限切れ。
    ProofExpired,
    /// サイズ・個数の上限超過。
    CapacityExceeded,
    /// 対象エンベロープが存在しない。
    UnknownEnvelope,
    /// オブジェクトの版が巻き戻っている(配布層の巻き戻し防止)。
    VersionRollback,
    /// 既に期限切れのオブジェクトを保管しようとした。
    ObjectExpired,
    /// 永続化に失敗した(変更は取り消した、または同期を確認できない)。
    PersistFailed,
    /// ノードの運用方針で配信を拒否している(§23.4)。
    Denied,
    /// 新規登録に計算証明(PoW)が必要。値は要求するビット数(§23.5)。
    PowRequired(u8),
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DeliveryError {}

pub type DeliveryResult<T> = Result<T, DeliveryError>;

/// メールボックスに登録されるケイパビリティ鍵(操作ごとに分離、§18.4)。
/// 破棄時にすべての秘密鍵をゼロ化する。
#[derive(Clone)]
pub struct Caps {
    pub read: [u8; 32],
    pub ack: [u8; 32],
    pub delete: [u8; 32],
}

impl Drop for Caps {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.read.zeroize();
        self.ack.zeroize();
        self.delete.zeroize();
    }
}

/// 保管されたエンベロープ。blob はノードにとって不透明な暗号文。
#[derive(Clone, Debug)]
pub struct Envelope {
    /// 内容ハッシュによる識別子。重複検出にも使う。
    pub id: [u8; 32],
    pub blob: Vec<u8>,
    pub deposited_at: u64,
    pub expires_at: u64,
    /// 最後に取得応答で返した順番(0 = 未返却)。取得は返却が古い順に行い、
    /// 受領確認されないまま残るエンベロープ(ごみ・一時的に処理できないもの)が
    /// 取得の先頭を塞がないようにする(ノードローカルの方針)。
    pub fetched: u64,
}

impl Envelope {
    /// 容量計上上のコスト(blob + 1 件あたりのオーバーヘッド)。
    pub fn cost(&self) -> usize {
        self.blob.len() + ENVELOPE_OVERHEAD
    }

    /// 新しいエンベロープを作る。id は内容ハッシュ。
    pub fn new(blob: Vec<u8>, deposited_at: u64, expires_at: u64) -> Self {
        Envelope {
            id: sha256(&blob),
            blob,
            deposited_at,
            expires_at,
            fetched: 0,
        }
    }
}

struct Mailbox {
    caps: Caps,
    envelopes: Vec<Envelope>,
    /// envelopes の容量計上の合計(`Envelope::cost` の和)。
    bytes: usize,
    /// このメールボックスで使用済みのチャレンジ(連番 → expiry)。期限切れは検証時と
    /// 全体掃除(`purge_all_expired`)で掃除し、上限 `MAX_USED_CHALLENGES_PER_MAILBOX` を
    /// 超えて記録できないときは、このメールボックスの新しい証明だけを拒否する
    /// (他メールボックスには影響しない)。証明の検証に成功したときだけ記録する
    /// (第三者は書き込めない)。
    used_challenges: HashMap<u64, u64>,
}

impl Mailbox {
    /// 空または過剰に余った envelopes の容量を返還する(メールボックス大量作成時の
    /// Vec 容量残留によるヒープ枯渇を防ぐ)。
    fn shrink_envelopes(&mut self) {
        if self.envelopes.is_empty() {
            self.envelopes = Vec::new();
        } else if self.envelopes.capacity() > 16
            && self.envelopes.len() * 4 < self.envelopes.capacity()
        {
            self.envelopes.shrink_to_fit();
        }
    }

    /// 期限切れを除去し、除去した計上バイト数を返す。
    fn purge_expired(&mut self, now: u64) -> usize {
        let before = self.bytes;
        self.envelopes.retain(|e| e.expires_at > now);
        self.shrink_envelopes();
        self.bytes = self.envelopes.iter().map(Envelope::cost).sum();
        before.saturating_sub(self.bytes)
    }

    /// 期限切れの使用済みチャレンジを掃除し、空または余った容量を返却する。
    fn purge_expired_challenges(&mut self, now: u64) {
        self.used_challenges.retain(|_, exp| *exp > now);
        if self.used_challenges.is_empty() {
            self.used_challenges = HashMap::new();
        } else if self.used_challenges.capacity() > 16
            && self.used_challenges.len() * 4 < self.used_challenges.capacity()
        {
            self.used_challenges.shrink_to_fit();
        }
    }

}

/// メールボックスノード。
pub struct MailboxNode {
    mailboxes: HashMap<Vec<u8>, Mailbox>,
    /// チャレンジの MAC 鍵(ノード起動ごとに生成)。
    /// チャレンジ = 連番(8, BE) || nonce(8) || HMAC(鍵, 連番 || nonce || expiry) の先頭 16 バイト。
    challenge_key: kamelio_crypto::aead::AeadKey,
    /// すべてのチャレンジに付ける単調増加の連番(ノード起動ごとに 1 から)。
    challenge_counter: u64,
    /// 取得応答の返却順を数えるカウンタ(Envelope::fetched)。
    fetch_counter: u64,
    /// 全メールボックスの容量計上の合計。
    total_bytes: usize,
    /// 直近の全体掃除の時刻(全体ミューテックスを握った全件走査を
    /// 上限付近の預け入れのたびに行わないよう、1 秒に 1 回へ制限する)。
    last_sweep: Option<u64>,

    /// 公開オブジェクトストア(§7.2/§19.1)。
    pub objects: crate::objects::ObjectStore,

    /// ピア交換で知ったノードアドレス。
    ///
    /// 告知は認証なしで誰でもできるため、告知されたアドレスはまず「未確認」として
    /// 保留し、このノード自身がつながることを確かめてから一覧(`list_peers`)に載せる
    /// (偽のアドレスを流し続けて、クライアントの探索を偽物で使い切らせない)。
    peers: std::collections::HashMap<String, PeerInfo>,

    /// 永続化ジャーナル(`journal::open_node` で開いた場合のみ)。
    journal: Option<crate::journal::Journal>,
    /// 直前の操作の同期待ちの札(登録のみ)。`take_sync_ticket` で受け取る。
    sync_ticket: Option<crate::journal::SyncTicket>,
    /// ピア表に入れないアドレス(小文字)。
    excluded_peers: std::collections::HashSet<String>,
    /// 確かめられずに外したアドレス(小文字)→ 受け付けない期限。
    rejected_peers: HashMap<String, u64>,
    /// 運用者が配信を拒否する公開オブジェクトのキー接頭辞(§23.4)。
    denied_prefixes: Vec<Vec<u8>>,
    /// 拒否する投稿 ID。キー接頭辞とは別名空間(post_id は投稿者が選べるので、
    /// アカウント ID と混ぜると投稿 1 件の拒否が他人のアカウント拒否に化ける)。
    denied_post_ids: std::collections::HashSet<[u8; 32]>,
    /// 新規登録に要求する計算証明のビット数(0 = 要求しない)。
    register_pow_bits: u8,
    /// 「みんなの投稿」の索引(メモリ上のみ。起動時に `rebuild_recent` で作り直す)。
    recent: crate::recent::RecentIndex,
    /// 反応の数の索引(メモリ上のみ。起動時に `rebuild_reactions` で作り直す)。
    reactions: crate::reactions::ReactionIndex,
    /// 保管中の投稿の同一性キャッシュ(削除の印の認可・反応数の対象解決用)。
    post_identity_cache: PostIdentityCache,
    /// 投稿キー(保存位置)→ 同一性(著者‖端末‖投稿ID)の有界な記憶。削除の印に
    /// 置き換わったキー(中身から同一性を復元できない)や、post_id 拒否を 80 バイトの
    /// 同一性キーへ引き当てるために使う。
    post_identities: PostKeyIdentities,
    /// 反応・削除の参照が指す保存位置キー→同一性の有界な記憶(旧クエリ互換の写像と
    /// 同じ対応)。保存物が無い旧キーへのキー接頭辞拒否を 80 バイト同一性にも効かせる。
    post_ref_identities: PostKeyIdentities,
    /// 検証許可証の枯渇などで取り込み直しを待っている著者(有界)。
    backlog_retry: std::collections::HashSet<[u8; 32]>,
    /// プロフィール拡張・投稿/反応検証の有界な正負キャッシュ。
    verification_cache: VerificationCache,
    /// 検証済み端末リストの有界キャッシュ。
    verified_devices_cache: HashMap<([u8; 32], [u8; 32]), (u64, crate::recent::VerifiedDevices)>,
    /// 検証回数のレート制限(ノード全体と所有者キー単位)。
    verification_budget: VerificationBudget,
    key_verification_budgets: HashMap<[u8; 32], VerificationBudget>,
    /// 著者ごとの直近の取り込み直し(端末リストの中身の指紋, 時刻)。同じ端末リストでの
    /// 繰り返し(版だけ変えた再 put)で検証をやり直させない。
    backlog_checked: HashMap<[u8; 32], BacklogCheck>,
    /// 著者ごとの、取り込み直しで確かめられなかった投稿のキー(端末リストの指紋つき)。同じ
    /// 端末リストでは確かめ直さない(第三者が著者の接頭辞に置いた偽の投稿で、取り込み直しの
    /// 枠を毎回使わせない)。
    backlog_rejected: HashMap<[u8; 32], (u64, std::collections::HashSet<Vec<u8>>)>,
    /// 検証許可証の枯渇で索引へ入れられなかった投稿(キー, 内容ハッシュ)。次の
    /// リクエスト処理時に再試行する。有界(古いものから捨てる)。
    deferred_post_reindex: std::collections::VecDeque<(Vec<u8>, [u8; 32])>,
}

/// 索引への再試行を待つ投稿の上限件数。
const MAX_DEFERRED_POST_REINDEX: usize = 256;

/// 著者ごとの、最後に取り込み直した時の記録。
#[derive(Clone, Copy)]
struct BacklogCheck {
    /// 端末リストの中身の指紋。
    fingerprint: u64,
    /// 間隔の起点(この時刻から `MIN_INTERVAL_SECS` の間に指紋が変わった回数を数える)。
    window_at: u64,
    /// 起点の後に指紋が変わって取り込み直した回数。
    changes: u8,
    /// 最後に取り込み直した時刻。
    at: u64,
    /// 反応の投稿が 1 回の上限を超えて残っている(間隔を待たずに続きを取り込む)。
    more: bool,
}

/// 保管中の投稿の同一性キャッシュの上限件数。
const MAX_POST_IDENTITY_CACHE: usize = 8192;
/// 投稿キー→同一性の記憶と、取り込み直し待ち著者の上限件数。
const MAX_POST_KEY_IDENTITIES: usize = 8192;
const MAX_BACKLOG_RETRIES: usize = 4096;

/// 検証結果の負/正キャッシュの上限件数と有効期間。
const MAX_VERIFICATION_CACHE: usize = 4096;
const VERIFICATION_CACHE_TTL_SECS: u64 = 600;
/// 検証済み端末リストのキャッシュ上限件数と有効期間。
const MAX_VERIFIED_DEVICE_CACHE: usize = 256;
const VERIFIED_DEVICE_CACHE_TTL_SECS: u64 = 600;
/// ハイブリッド署名検証のノード全体のレート制限(1 秒あたりの新規検証数)。
/// 使い捨ての正/負キャッシュで同じオブジェクトの再検証は止め、ここでは
/// 無認証で異なるごみを送り続けられたときの検証回数の上限を設ける。
const VERIFICATION_BURST: u32 = 256;
/// 1 つの所有者キー(投稿なら著者、プロフィール拡張ならアカウント)あたりの
/// 1 秒あたりの新規検証数。1 つのキーへの検証攻撃が他のキーの正規更新を
/// 締め出さないよう、ノード全体の上限とは別にキー単位でも制限する。
const VERIFICATION_KEY_BURST: u32 = 64;
const MAX_VERIFICATION_KEY_BUDGETS: usize = 2048;
const VERIFICATION_WINDOW_SECS: u64 = 1;
/// 検証結果キャッシュのドメイン。
pub const VERIFY_DOMAIN_PROFILE_EXT: u8 = 1;
pub const VERIFY_DOMAIN_POST: u8 = 2;

/// 保管中の投稿の同一性(著者 32 ‖ 端末 16 ‖ 投稿 ID 32)を覚えるキャッシュ。
/// 削除の印の認可・post_id 配信拒否・反応数の対象解決で、256 KiB の投稿本体を
/// リクエストごとに decode しないために使う。版 1 の投稿は不変だが、削除の印への
/// 置き換えや期限切れ後の再投稿・ジャーナル再生・直接の ObjectStore 変更で中身が
/// 変わりうる。そのため、キー+版+ObjectStore の**キー改訂番号**
/// (`StoredObject::revision`)を照合する。改訂番号は内容・版を変える操作
/// (put/restore/restore_meta)で進み、無関係なオブジェクトの書き込みや隔離・期限の
/// 変化では変わらない。オブジェクト本体を毎回ハッシュし直さずにヒット判定できる。
#[derive(Default)]
struct PostIdentityCache {
    map: HashMap<Vec<u8>, CachedPostIdentity>,
    order: std::collections::VecDeque<(u64, Vec<u8>)>,
    clock: u64,
    #[cfg(test)]
    decodes: usize,
}

struct CachedPostIdentity {
    stamp: u64,
    version: u64,
    revision: u64,
    identity: Option<[u8; 80]>,
}

impl PostIdentityCache {
    fn new() -> Self {
        Self::default()
    }

    /// 同じ版・同じ改訂番号ならキャッシュヒット(Some(identity))。
    /// キャッシュに無い・版や中身が変わった場合は None。
    fn get(
        &mut self,
        key: &[u8],
        version: u64,
        revision: u64,
    ) -> Option<Option<[u8; 80]>> {
        let e = self
            .map
            .get(key)
            .filter(|e| e.version == version && e.revision == revision)?;
        Some(e.identity)
    }

    fn insert_known_revision(
        &mut self,
        key: &[u8],
        version: u64,
        revision: u64,
        identity: Option<[u8; 80]>,
    ) {
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        // 順序キューが古いトークンで肥大しないよう、上限の 2 倍で捨てる。
        while self.order.len() >= MAX_POST_IDENTITY_CACHE * 2 {
            let Some((s, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.stamp == s) {
                self.map.remove(&old);
            }
        }
        while self.map.len() >= MAX_POST_IDENTITY_CACHE && !self.map.contains_key(key) {
            let Some((s, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.stamp == s) {
                self.map.remove(&old);
            }
        }
        self.map.insert(
            key.to_vec(),
            CachedPostIdentity {
                stamp,
                version,
                revision,
                identity,
            },
        );
        self.order.push_back((stamp, key.to_vec()));
    }

    fn insert(
        &mut self,
        key: &[u8],
        version: u64,
        revision: u64,
        identity: Option<[u8; 80]>,
    ) {
        self.insert_known_revision(key, version, revision, identity);
    }

    fn invalidate(&mut self, key: &[u8]) {
        self.map.remove(key);
    }

    fn get_or_decode(
        &mut self,
        key: &[u8],
        version: u64,
        revision: u64,
        object: &[u8],
    ) -> Option<[u8; 80]> {
        if let Some(hit) = self.get(key, version, revision) {
            return hit;
        }
        #[cfg(test)]
        {
            self.decodes += 1;
        }
        let identity = decode_post_identity(object);
        self.insert(key, version, revision, identity);
        identity
    }
}

/// 投稿キー(保存位置)→ 同一性の有界な記憶。削除の印は中身に同一性を持たないため、
/// 置き換え前の投稿の同一性を覚えておき、post_id 拒否や 80 バイト同一性の照会で
/// 元の投稿として扱う。同一性からは対応するキーを引ける。
#[derive(Default)]
struct PostKeyIdentities {
    map: HashMap<Vec<u8>, ([u8; 80], u64)>,
    by_identity: HashMap<[u8; 80], Vec<Vec<u8>>>,
    order: std::collections::VecDeque<(u64, Vec<u8>)>,
    clock: u64,
}

impl PostKeyIdentities {
    fn remove_from_identity(&mut self, key: &[u8], identity: &[u8; 80]) {
        if let Some(keys) = self.by_identity.get_mut(identity) {
            keys.retain(|k| k.as_slice() != key);
            if keys.is_empty() {
                self.by_identity.remove(identity);
            }
        }
    }

    fn remember(&mut self, key: &[u8], identity: [u8; 80]) {
        if let Some((old, _)) = self.map.get(key) {
            if *old == identity {
                return;
            }
            let old = *old;
            self.remove_from_identity(key, &old);
        }
        while self.map.len() >= MAX_POST_KEY_IDENTITIES && !self.map.contains_key(key) {
            let Some((stamp, old_key)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old_key).is_some_and(|(_, s)| *s == stamp) {
                if let Some((old_id, _)) = self.map.remove(&old_key) {
                    self.remove_from_identity(&old_key, &old_id);
                }
            }
        }
        // 古いトークンが溜まりすぎたら整理する(生きたエントリのトークンは残す)。
        if self.order.len() >= MAX_POST_KEY_IDENTITIES * 2 {
            let map = &self.map;
            self.order
                .retain(|(stamp, key)| map.get(key).is_some_and(|(_, s)| s == stamp));
        }
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        self.map.insert(key.to_vec(), (identity, stamp));
        self.order.push_back((stamp, key.to_vec()));
        let keys = self.by_identity.entry(identity).or_default();
        if !keys.iter().any(|k| k.as_slice() == key) {
            keys.push(key.to_vec());
        }
    }

    fn forget(&mut self, key: &[u8]) {
        if let Some((identity, _)) = self.map.remove(key) {
            self.remove_from_identity(key, &identity);
        }
    }

    fn identity_for_key(&self, key: &[u8]) -> Option<[u8; 80]> {
        self.map.get(key).map(|(id, _)| *id)
    }

    fn keys_for_identity(&self, identity: &[u8; 80]) -> Vec<Vec<u8>> {
        self.by_identity.get(identity).cloned().unwrap_or_default()
    }

    fn entries(&self) -> impl Iterator<Item = (&[u8], [u8; 80])> {
        self.map.iter().map(|(k, (id, _))| (k.as_slice(), *id))
    }
}

/// 保管中の投稿が post_id 拒否に一致するかを、同一性キャッシュで判定する(毎回の
/// デコードを避ける)。削除の印は中身に同一性が無いので、置き換え前の記憶を使う。
/// キャッシュに無い投稿だけデコードする。
#[allow(clippy::too_many_arguments)]
fn cached_post_object_denied(
    cache: &mut PostIdentityCache,
    identities: &PostKeyIdentities,
    denied_post_ids: &std::collections::HashSet<[u8; 32]>,
    kind: u64,
    key: &[u8],
    version: u64,
    revision: u64,
    object: &[u8],
) -> bool {
    if kind != crate::recent::kinds::POST || denied_post_ids.is_empty() {
        return false;
    }
    let identity = if object == DELETED_MARKER {
        identities.identity_for_key(key)
    } else {
        cache.get_or_decode(key, version, revision, object)
    };
    identity.is_some_and(|id| denied_post_ids.contains(&identity_post_id(&id)))
}

/// 80 バイトの同一性キー(著者‖端末‖投稿ID)の照会を 0 にすべきか。
/// post_id 拒否・キー接頭辞拒否に加え、保管中のミラー(または削除の印に置き換わった
/// キーの記憶)を確かめ、隔離中・版 1 以外・期限切れ・キー拒否なら 0 にする。
/// 保存位置キー(56 バイト)の照会と同じ扱いに揃える。
#[allow(clippy::too_many_arguments)]
fn identity_target_denied(
    objects: &crate::objects::ObjectStore,
    cache: &mut PostIdentityCache,
    identities: &PostKeyIdentities,
    ref_identities: &PostKeyIdentities,
    denied_prefixes: &[Vec<u8>],
    denied_post_ids: &std::collections::HashSet<[u8; 32]>,
    target: &[u8; 80],
    now: u64,
) -> bool {
    use crate::recent::kinds::POST;
    // 直接の post_id 拒否と、アカウント接頭辞など同一性キー自体に掛かる拒否。
    if denied_post_ids.contains(&identity_post_id(target)) {
        return true;
    }
    if denied_prefixes.iter().any(|p| target.starts_with(p)) {
        return true;
    }
    // 反応・削除の参照(旧クエリ互換の写像)が対応づける保存位置キーへの拒否も効かせる。
    if ref_identities
        .keys_for_identity(target)
        .iter()
        .any(|k| denied_prefixes.iter().any(|p| k.starts_with(p)))
    {
        return true;
    }
    let mut live_target = false;
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mapped = identities.keys_for_identity(target);
    for key in &mapped {
        seen.insert(key.clone());
    }
    let mut examine = |key: &[u8]| -> bool {
        if denied_prefixes.iter().any(|p| key.starts_with(p)) {
            return true;
        }
        if let Some(s) = objects.stored_raw(POST, key) {
            if s.object != DELETED_MARKER {
                if let Some(id) = cache.get_or_decode(key, s.version, s.revision, &s.object) {
                    if &id == target
                        && s.version == 1
                        && s.expires_at > now
                        && !s.quarantined
                    {
                        live_target = true;
                    }
                }
            }
        }
        false
    };
    for key in &mapped {
        if examine(key) {
            return true;
        }
    }
    // 記憶に無い直接投入のミラーを拾う(同じ端末の投稿だけを有界に走査)。
    const MAX_IDENTITY_MIRROR_SCAN: usize = 256;
    let mut scanned = 0usize;
    let mut denied_by_scan = false;
    objects.for_each_prefix(POST, &target[..48], |key, _| {
        if scanned >= MAX_IDENTITY_MIRROR_SCAN {
            return false;
        }
        scanned += 1;
        if !seen.insert(key.to_vec()) {
            return true;
        }
        if examine(key) {
            denied_by_scan = true;
            return false;
        }
        true
    });
    if denied_by_scan {
        return true;
    }
    // 生きた版 1 の対象が無い(未保管・期限切れで掃除済み・隔離中・版が上がった)なら
    // 反応の数は 0 にする。未知の同一性キーにも古い集計を返さない。
    !live_target
}

/// 検証結果(正/負)の有界キャッシュ。キーは (ドメイン, 所有者キー, オブジェクトの
/// SHA-256)、文脈(ルート鍵・端末リストのハッシュ)が一致する間だけヒットする。
type VerificationCacheKey = (u8, Vec<u8>, [u8; 32]);

#[derive(Default)]
struct VerificationCache {
    map: HashMap<VerificationCacheKey, CachedVerification>,
    order: std::collections::VecDeque<(u64, VerificationCacheKey)>,
    clock: u64,
}

struct CachedVerification {
    stamp: u64,
    context: [u8; 32],
    ok: bool,
    at: u64,
    /// 検証に使った端末リストの署名ペイロード期限。None は期限なし(プロフィール拡張)。
    /// now がこの時刻以上になったらヒットさせない(キャッシュ TTL より前に失効させる)。
    payload_expires_at: u64,
}

impl VerificationCache {
    #[allow(clippy::too_many_arguments)]
    fn get(
        &self,
        domain: u8,
        key: &[u8],
        object_hash: &[u8; 32],
        context: &[u8; 32],
        now: u64,
        payload_expires_at: u64,
    ) -> Option<bool> {
        let e = self
            .map
            .get(&(domain, key.to_vec(), *object_hash))?;
        if e.context != *context {
            return None;
        }
        if now >= payload_expires_at || now >= e.payload_expires_at {
            return None;
        }
        if now < e.at || now.saturating_sub(e.at) > VERIFICATION_CACHE_TTL_SECS {
            return None;
        }
        Some(e.ok)
    }

    #[allow(clippy::too_many_arguments)]
    fn put(
        &mut self,
        domain: u8,
        key: &[u8],
        object_hash: &[u8; 32],
        context: &[u8; 32],
        ok: bool,
        now: u64,
        payload_expires_at: u64,
    ) {
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        let k = (domain, key.to_vec(), *object_hash);
        while self.order.len() >= MAX_VERIFICATION_CACHE * 2 {
            let Some((s, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.stamp == s) {
                self.map.remove(&old);
            }
        }
        while self.map.len() >= MAX_VERIFICATION_CACHE && !self.map.contains_key(&k) {
            let Some((s, old)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.stamp == s) {
                self.map.remove(&old);
            }
        }
        self.map.insert(
            k.clone(),
            CachedVerification {
                stamp,
                context: *context,
                ok,
                at: now,
                payload_expires_at,
            },
        );
        self.order.push_back((stamp, k));
    }
}

/// ハイブリッド署名検証の許可証(1 秒固定窓のトークン)。
#[derive(Default)]
struct VerificationBudget {
    window_at: Option<u64>,
    used: u32,
}

/// 署名済み投稿のエンベロープから同一性キー(著者‖端末‖投稿 ID)を取り出す。
/// 署名検証は行わない(呼び出し側が検証済みの文脈で使う)。
fn decode_post_identity(object: &[u8]) -> Option<[u8; 80]> {
    kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(object)
        .ok()
        .map(|o| {
            let mut id = [0u8; 80];
            id[..32].copy_from_slice(&o.payload.author_id);
            id[32..48].copy_from_slice(&o.payload.device_id);
            id[48..].copy_from_slice(&o.payload.post_id);
            id
        })
}

fn listed_verification_inputs_from(
    objects: &crate::objects::ObjectStore,
    key: &[u8],
    now: u64,
) -> Option<(Vec<u8>, Vec<u8>)> {
    use crate::recent::kinds;
    let author = key.get(..32)?;
    let live = |kind: u64| {
        objects
            .stored(kind, author)
            .filter(|s| s.expires_at > now)
            .map(|s| s.object.clone())
    };
    Some((live(kinds::ROOT_KEY)?, live(kinds::DEVICE_LIST)?))
}

fn identity_post_id(identity: &[u8; 80]) -> [u8; 32] {
    let mut id = [0u8; 32];
    id.copy_from_slice(&identity[48..80]);
    id
}

/// `MailboxNode::listed_backlog` の結果。
pub struct ListedBacklog {
    pub root: Vec<u8>,
    pub devices: Vec<u8>,
    /// 端末リストの中身の指紋(確かめられなかった投稿を `backlog_rejected` で知らせるとき用)。
    pub fingerprint: u64,
    /// 「みんなの投稿」にまだ載っていない掲載希望の投稿(新しい順)[(キー, 投稿)]。
    pub listed: Vec<(Vec<u8>, Vec<u8>)>,
    /// 反応の数にまだ入っていない、反応を含む投稿(古い順 — 取り消しが後の操作として効く)。
    pub reactions: Vec<(Vec<u8>, Vec<u8>)>,
    /// 反応の投稿がまだ残っている(続けて `listed_backlog` を呼べば次の分を返す)。
    pub more: bool,
    /// 検証が終わったら `backlog_commit` で確定する取り込み記録(サーバ用の
    /// `listed_backlog_for_server` が返す。直接 `listed_backlog` を呼んだ場合は None)。
    pending_check: Option<BacklogCheck>,
}

/// 隔離から配信へ戻った投稿の、ロック外での署名検証に必要な材料。
pub struct RestoredPost {
    pub key: Vec<u8>,
    pub object: Vec<u8>,
    /// 「みんなの投稿」へ入れる必要がある場合だけ Some(既に索引済みなら None)。
    pub listed: Option<([u8; 32], u64)>,
    /// 反応の索引へ入れる必要があるか(既に取り込み済みなら false)。
    pub reacts: bool,
}

/// 同じ著者の復帰候補。ルート鍵・端末リストは著者ごとに 1 回だけ検証する。
pub struct RestoredAuthorBacklog {
    pub root: Vec<u8>,
    pub devices: Vec<u8>,
    pub posts: Vec<RestoredPost>,
}

impl Default for MailboxNode {
    fn default() -> Self {
        Self::new()
    }
}

/// 削除の印(投稿を置き換える中身)。投稿のキーに版 2 以上で置けるのはこれだけ。
pub const DELETED_MARKER: &[u8] = b"kamelio-deleted";
/// 削除の印の版(保管中の版が上がっていた投稿は、ノードがその次の版で置き換える)。
pub const DELETED_MARKER_VERSION: u64 = 2;

/// ピアテーブルの上限件数。
pub const MAX_PEERS: usize = 2048;
/// 1 回の告知で受け付けるアドレスの上限。
pub const MAX_ANNOUNCE_BATCH: usize = 64;
/// 1 回の告知で新しく保留に入れるアドレスの上限(既知のアドレスの告知は数えない)。
pub const MAX_NEW_PER_ANNOUNCE: usize = 16;
/// 未確認(保留中)のアドレスの上限。溢れたら無作為に追い出す(古い順だと、偽のアドレスを
/// 流し続けるだけで確かめる前の本物を必ず押し出せる)。
pub const MAX_UNVERIFIED_PEERS: usize = 256;
/// 未確認のアドレスを諦めるまでの失敗回数。
const PEER_FAILS_UNVERIFIED: u8 = 2;
/// 確認済みのアドレスを外すまでの連続失敗回数(一時的な障害では外さない)。
const PEER_FAILS_VERIFIED: u8 = 6;
/// 未確認のアドレスを保留しておく期間(最初に告知されてから)。確かめられないまま
/// 居座らせないため、期間で入れ替える(本物は告知し直されて戻る)。
const UNVERIFIED_TTL_SECS: u64 = 24 * 3600;
/// 確かめられずに外したアドレスを、告知されても受け付けない期間(告知し直すだけで任意の
/// ホストへ接続を繰り返させない)。
const REJECTED_PEER_TTL_SECS: u64 = 6 * 3600;
/// 外したアドレスの記録の上限。
const MAX_REJECTED_PEERS: usize = 4096;

/// ピア表の 1 件。
#[derive(Clone, Copy, Debug, Default)]
struct PeerInfo {
    /// 最後につながることを確かめた時刻(0 = まだ確かめていない)。
    verified_at: u64,
    /// 最後に告知された時刻(未確認のものの目安)。
    seen_at: u64,
    /// 最初に告知された時刻(未確認のものを保留しておく期間の起点。告知し直しでは延びない)。
    added_at: u64,
    /// 続けて確かめられなかった回数。
    fails: u8,
    /// 運用者の指定(シード・自分の公開アドレス)。確かめずに載せ、失敗でも外さない。
    trusted: bool,
}

impl PeerInfo {
    fn listed(&self) -> bool {
        self.trusted || self.verified_at > 0
    }
}

/// 廃止した onion アドレスか。ホスト名の末尾ドット(`x.onion.:9393`)でも
/// すり抜けないよう、ホスト部分を正規化してから判定する。
pub fn is_onion_addr(addr: &str) -> bool {
    let Some((host, _)) = addr.rsplit_once(':') else {
        return false;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    host.to_ascii_lowercase().ends_with(".onion")
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // 0.0.0.0/8(このネットワーク。Linux では 0/8 がループバックへ向かう)
        || o[0] == 0
        // 240.0.0.0/4(予約)
        || o[0] >= 240
        // 100.64.0.0/10(CGNAT)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 192.0.0.0/24(IETF プロトコル割り当て)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15(ベンチマーク用)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 192.88.99.0/24(廃止された 6to4 リレー)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99))
}

fn is_public_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // ::/16(未指定・ループバック・IPv4 射影/互換 ::ffff:a.b.c.d を含む。
        // IPv4 射影は IPv4 の非公開判定を迂回しうるので丸ごと拒否する)
        || s[0] == 0
        // fc00::/7(ULA)
        || (s[0] & 0xfe00) == 0xfc00
        // fe80::/10(リンクローカル)
        || (s[0] & 0xffc0) == 0xfe80
        // fec0::/10(旧サイトローカル)
        || (s[0] & 0xffc0) == 0xfec0
        // 100::/64(破棄専用)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        // 2001::/23(IETF プロトコル割り当て: Teredo・ORCHID・ベンチマーク等)
        || (s[0] == 0x2001 && (s[1] & 0xfe00) == 0)
        // 2001:db8::/32(ドキュメント)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        // 2002::/16(6to4。埋め込んだ IPv4 への中継に使われうる)
        || s[0] == 0x2002
        // 3fff::/20(ドキュメント、RFC 9637)
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        // 64:ff9b::/96 と 64:ff9b:1::/48(NAT64。翻訳先が手元の IPv4 に届きうる)
        || (s[0] == 0x0064 && s[1] == 0xff9b))
}

/// 自動発見(ピア交換)で受け取ったアドレスに接続してよいか。
///
/// 第三者が教えたアドレスで、利用者やノードの手元のネットワーク(ループバック・
/// プライベート・リンクローカル)に接続させられないよう、IP リテラルと
/// `localhost` を拒否する。手動設定・シードには使わない(利用者の明示的な選択)。
/// 名前解決の結果がプライベートになる名前までは防げない(DNS 側の問題)。
pub fn routable_discovered_addr(addr: &str) -> bool {
    if !valid_node_addr(addr) {
        return false;
    }
    // onion(Tor)は廃止した(サーバー志向への転換)。PEX は clearnet だけを広める。
    if is_onion_addr(addr) {
        return false;
    }
    let host = match addr.rsplit_once(':') {
        Some((h, _)) => h.trim_start_matches('[').trim_end_matches(']'),
        None => return false,
    };
    // 末尾のドット(完全修飾名)は名前としては同じ。外してから判定する。
    let host = host.strip_suffix('.').unwrap_or(host);
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return false;
    }
    // 手元のネットワークで解決されがちな名前: ドットの無い単一ラベル(検索ドメイン・
    // LLMNR で LAN の機器に解決される)と、内部用の慣習的な接尾辞。
    let is_ip_literal = host.parse::<std::net::IpAddr>().is_ok();
    if !is_ip_literal && !lower.contains('.') {
        return false;
    }
    const LOCAL_SUFFIXES: [&str; 6] = [
        ".internal",
        ".lan",
        ".home.arpa",
        ".localdomain",
        ".intranet",
        ".home",
    ];
    if LOCAL_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return false;
    }
    // OS の名前解決は "127.1"・"2130706433"・"0x7f.1" のような省略形の IPv4 も
    // 受け付ける。数字・16 進・ドットだけでできた名前は、標準形の IP として
    // 検査できない限り拒否する。
    // 各部分が 10 進(8 進を含む)の数字列か "0x" で始まる 16 進なら、数値の
    // アドレスとして解釈されうる("cafe.be" のような普通の名前は対象外)。
    let numeric_like = !lower.is_empty()
        && lower.split('.').all(|p| {
            !p.is_empty()
                && (p.chars().all(|c| c.is_ascii_digit())
                    || p.strip_prefix("0x")
                        .is_some_and(|h| h.chars().all(|c| c.is_ascii_hexdigit())))
        });
    if numeric_like && lower.parse::<std::net::Ipv4Addr>().is_err() {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => is_public_ipv4(ip),
        Ok(std::net::IpAddr::V6(ip)) => is_public_ipv6(ip),
        Err(_) => true, // ホスト名(.onion は先頭で拒否済み)
    }
}

/// 名前解決の結果がすべて外部から到達可能な IP か確かめ、接続に使う解決済みの
/// アドレス(`ip:port`)を返す。手元の DNS で解決して直接接続する経路(CLI ノードの
/// clearnet ゴシップ)用。解決済みの IP にそのまま接続すれば、検査の後で名前の
/// 指す先を変える(DNS リバインディング)攻撃も効かない。
pub fn resolve_routable(addr: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    if !routable_discovered_addr(addr) {
        return None;
    }
    let resolved: Vec<std::net::SocketAddr> = addr.to_socket_addrs().ok()?.collect();
    if resolved.is_empty() {
        return None;
    }
    let all_ok = resolved.iter().all(|sa| {
        let lit = match sa.ip() {
            std::net::IpAddr::V4(ip) => format!("{ip}:{}", sa.port()),
            std::net::IpAddr::V6(ip) => format!("[{ip}]:{}", sa.port()),
        };
        routable_discovered_addr(&lit)
    });
    if all_ok {
        resolved.into_iter().next()
    } else {
        None
    }
}

/// ノードアドレスの形式検査。host:port(IPv6 は [::1]:port)または
/// name.onion:port を想定し、空白・制御文字を含まず、最後の ':' の後が
/// ポート番号として解釈できることを確認する。到達性はここでは見ない。
pub fn valid_node_addr(addr: &str) -> bool {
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

impl MailboxNode {
    pub fn new() -> Self {
        MailboxNode {
            mailboxes: HashMap::new(),
            challenge_key: kamelio_crypto::aead::generate_key(),
            challenge_counter: 0,
            fetch_counter: 0,
            total_bytes: 0,
            last_sweep: None,
            objects: crate::objects::ObjectStore::new(),
            peers: HashMap::new(),
            journal: None,
            sync_ticket: None,
            excluded_peers: std::collections::HashSet::new(),
            rejected_peers: HashMap::new(),
            denied_prefixes: Vec::new(),
            denied_post_ids: std::collections::HashSet::new(),
            register_pow_bits: 0,
            recent: crate::recent::RecentIndex::new(),
            reactions: crate::reactions::ReactionIndex::new(),
            post_identity_cache: PostIdentityCache::new(),
            post_identities: PostKeyIdentities::default(),
            post_ref_identities: PostKeyIdentities::default(),
            backlog_retry: std::collections::HashSet::new(),
            verification_cache: VerificationCache::default(),
            verified_devices_cache: HashMap::new(),
            verification_budget: VerificationBudget::default(),
            key_verification_budgets: HashMap::new(),
            backlog_checked: HashMap::new(),
            backlog_rejected: HashMap::new(),
            deferred_post_reindex: std::collections::VecDeque::new(),
        }
    }

    /// メールボックスを登録する。
    ///
    /// 新規登録は認証なしで受け付ける(メールボックス ID はマスター秘密から
    /// 一方向に導出され、推測不能であることが前提)。既存メールボックスの
    /// 上書きは乗っ取りにあたるため、旧 delete ケイパビリティでの証明
    /// (チャレンジ応答、MailboxOp::Delete として計算)を要求する。
    /// 証明のチャレンジは成否にかかわらず消費する。
    fn register_mem(
        &mut self,
        mailbox_id: &[u8],
        caps: Caps,
        overwrite_proof: Option<(&[u8; 32], u64, &[u8; HMAC_LEN])>,
        now: u64,
    ) -> DeliveryResult<()> {
        if mailbox_id.is_empty() || mailbox_id.len() > MAX_MAILBOX_ID_LEN {
            return Err(DeliveryError::CapacityExceeded);
        }
        // 同じケイパビリティでの再登録は冪等に成功とする(鍵を知る本人にしかできない。
        // 応答が届かなかった・同期の確認が取れなかった登録をクライアントがやり直せるように)。
        if let Some(m) = self.mailboxes.get(mailbox_id) {
            if ct_eq(&m.caps.read, &caps.read)
                & ct_eq(&m.caps.ack, &caps.ack)
                & ct_eq(&m.caps.delete, &caps.delete)
            {
                return Ok(());
            }
        }
        if self.mailboxes.contains_key(mailbox_id) {
            // 上書き: 旧 delete 鍵の証明が必須。
            let (challenge, expiry, proof) = overwrite_proof.ok_or(DeliveryError::ProofInvalid)?;
            // 証明は新しいケイパビリティに束縛される(経路上での差し替え・
            // 削除要求の証明の流用による乗っ取りを防ぐ)。
            let req = ProofRequest::RegisterOverwrite {
                read: &caps.read,
                ack: &caps.ack,
                delete: &caps.delete,
            };
            self.verify(mailbox_id, challenge, expiry, proof, &req, now)?;
            // 鍵だけを差し替え、保管中のエンベロープと使用済み記録は保持する
            // (再登録で未配達のメッセージが消えないように)。
            let mbox = self
                .mailboxes
                .get_mut(mailbox_id)
                .ok_or(DeliveryError::UnknownMailbox)?;
            mbox.caps = caps;
            return Ok(());
        } else if self.mailboxes.len() >= MAX_MAILBOXES {
            // 登録済み ID は回収しない。回収すると公開されている ID が無認証の
            // 新規登録に開放され、第三者に乗っ取られる(上書きには旧 delete
            // ケイパビリティの証明が要るが、回収後はそれが失われる)。
            // 上限到達時の新規登録拒否は受容済みの設計判断(AGENTS.md)。
            return Err(DeliveryError::CapacityExceeded);
        }
        self.mailboxes.insert(
            mailbox_id.to_vec(),
            Mailbox {
                caps,
                envelopes: Vec::new(),
                bytes: 0,
                used_challenges: HashMap::new(),
            },
        );
        Ok(())
    }

    /// ピア表に入れない・一覧で返さないアドレスを登録する(運用者が除外したい
    /// アドレスなど)。
    pub fn exclude_peer(&mut self, addr: &str) {
        self.peers.remove(addr);
        self.excluded_peers.insert(addr.to_ascii_lowercase());
    }

    /// ピアアドレスの告知を取り込む。形式を検査し、時刻を更新する。
    /// 上限を超える場合は最終確認の古いものから追い出す。
    /// 告知されたアドレスを未確認として保留する(一覧にはまだ載せない)。外から到達できない
    /// アドレス(ループバック・プライベート・`localhost` など)は、このノードが確かめに行けない
    /// (行ってはいけない)ので受け付けない。
    pub fn announce_peers<I: IntoIterator<Item = String>>(&mut self, addrs: I, now: u64) {
        // 保留の期間を過ぎた未確認のものを外す(確かめられないまま居座らせない)。
        self.peers
            .retain(|_, p| p.listed() || now < p.added_at.saturating_add(UNVERIFIED_TTL_SECS));
        self.rejected_peers.retain(|_, until| now < *until);
        let mut added = 0usize;
        for a in addrs.into_iter().take(MAX_ANNOUNCE_BATCH) {
            let lower = a.to_ascii_lowercase();
            if !routable_discovered_addr(&a)
                || is_onion_addr(&a)
                || self.excluded_peers.contains(&lower)
                || self.rejected_peers.contains_key(&lower)
            {
                continue;
            }
            if let Some(p) = self.peers.get_mut(&a) {
                p.seen_at = now;
                continue;
            }
            if added >= MAX_NEW_PER_ANNOUNCE {
                continue;
            }
            added += 1;
            self.peers.insert(
                a,
                PeerInfo {
                    seen_at: now,
                    added_at: now,
                    ..PeerInfo::default()
                },
            );
        }
        self.bound_peers();
    }

    /// 運用者が指定したアドレス(シード・自分の公開アドレス)を確認済みとして載せる。
    pub fn add_trusted_peers<I: IntoIterator<Item = String>>(&mut self, addrs: I, now: u64) {
        for a in addrs {
            if !valid_node_addr(&a)
                || is_onion_addr(&a)
                || self.excluded_peers.contains(&a.to_ascii_lowercase())
            {
                continue;
            }
            self.rejected_peers.remove(&a.to_ascii_lowercase());
            let p = self.peers.entry(a).or_default();
            p.trusted = true;
            p.verified_at = p.verified_at.max(now);
            p.seen_at = p.seen_at.max(now);
        }
        self.bound_peers();
    }

    /// このノードがつながることを確かめた(一覧に載せる)。
    pub fn peer_reachable(&mut self, addr: &str, now: u64) {
        if !valid_node_addr(addr)
            || is_onion_addr(addr)
            || self.excluded_peers.contains(&addr.to_ascii_lowercase())
        {
            return;
        }
        self.rejected_peers.remove(&addr.to_ascii_lowercase());
        let p = self.peers.entry(addr.to_string()).or_default();
        p.verified_at = now;
        p.seen_at = p.seen_at.max(now);
        p.fails = 0;
        self.bound_peers();
    }

    /// つながらなかった。未確認のものは 2 回、確認済みのものは続けて 6 回で外す
    /// (運用者の指定は外さない)。外したものはしばらく告知されても受け付けない。
    pub fn peer_unreachable(&mut self, addr: &str, now: u64) {
        let Some(p) = self.peers.get_mut(addr) else {
            return;
        };
        p.fails = p.fails.saturating_add(1);
        let limit = if p.verified_at > 0 {
            PEER_FAILS_VERIFIED
        } else {
            PEER_FAILS_UNVERIFIED
        };
        if !p.trusted && p.fails >= limit {
            self.peers.remove(addr);
            if self.rejected_peers.len() >= MAX_REJECTED_PEERS {
                self.rejected_peers.retain(|_, until| now < *until);
                if self.rejected_peers.len() >= MAX_REJECTED_PEERS {
                    self.rejected_peers.clear();
                }
            }
            self.rejected_peers.insert(
                addr.to_ascii_lowercase(),
                now.saturating_add(REJECTED_PEER_TTL_SECS),
            );
        }
    }

    /// 件数の上限を保つ。未確認のものは無作為に、全体は確かめた時刻の古いものから外す
    /// (運用者の指定は外さない)。
    fn bound_peers(&mut self) {
        let unverified: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| !p.listed())
            .map(|(a, _)| a.clone())
            .collect();
        if unverified.len() > MAX_UNVERIFIED_PEERS {
            let mut keyed: Vec<(u64, String)> = unverified
                .into_iter()
                .map(|a| {
                    (
                        u64::from_le_bytes(kamelio_crypto::rng::random_bytes::<8>()),
                        a,
                    )
                })
                .collect();
            keyed.sort_unstable();
            for (_, a) in keyed.into_iter().skip(MAX_UNVERIFIED_PEERS) {
                self.peers.remove(&a);
            }
        }
        if self.peers.len() > MAX_PEERS {
            let mut order: Vec<(u64, String)> = self
                .peers
                .iter()
                .filter(|(_, p)| !p.trusted)
                .map(|(a, p)| (p.verified_at.max(p.seen_at), a.clone()))
                .collect();
            order.sort_unstable();
            let excess = self.peers.len() - MAX_PEERS;
            for (_, a) in order.into_iter().take(excess) {
                self.peers.remove(&a);
            }
        }
    }

    /// クライアントに返すピアアドレスの一覧: 確かめたもの(確かめた時刻の新しい順)。
    /// onion(Tor)は配らない(廃止済み。旧バージョンで入った分も除外する)。
    pub fn list_peers(&self) -> Vec<String> {
        let mut v: Vec<(u64, &String)> = self
            .peers
            .iter()
            .filter(|(a, p)| p.listed() && !is_onion_addr(a))
            .map(|(a, p)| (p.verified_at, a))
            .collect();
        v.sort_by(|a, b| b.cmp(a));
        v.into_iter().map(|(_, a)| a.clone()).collect()
    }

    /// ゴシップの相手: 確かめたものを確かめた時刻の古い順に `verified` 件(順に巡回する)と、
    /// 未確認のものを無作為に `unverified` 件。`usable` で接続しないもの(自分自身など)を
    /// 件数に数える前に除く(除かないと、確かめ直されずに古いままのそれらが毎回の枠を
    /// 占め続ける)。onion は対象にしない。
    pub fn gossip_targets(
        &self,
        verified: usize,
        unverified: usize,
        usable: impl Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<String>) {
        let mut v: Vec<(u64, &String)> = self
            .peers
            .iter()
            .filter(|(a, p)| p.listed() && !is_onion_addr(a) && usable(a))
            .map(|(a, p)| (p.verified_at, a))
            .collect();
        v.sort();
        let mut u: Vec<(u64, &String)> = self
            .peers
            .iter()
            .filter(|(a, p)| !p.listed() && !is_onion_addr(a) && usable(a))
            .map(|(a, _)| {
                (
                    u64::from_le_bytes(kamelio_crypto::rng::random_bytes::<8>()),
                    a,
                )
            })
            .collect();
        u.sort();
        (
            v.into_iter()
                .take(verified)
                .map(|(_, a)| a.clone())
                .collect(),
            u.into_iter()
                .take(unverified)
                .map(|(_, a)| a.clone())
                .collect(),
        )
    }

    /// ピアを 1 件除去する。
    pub fn remove_peer(&mut self, addr: &str) {
        self.peers.remove(addr);
    }

    /// チャレンジを発行する(§18.4: ノード発行の使い捨て乱数)。返り値は `(challenge, expiry)`。
    ///
    /// チャレンジは `serial(8, BE) || nonce(8) || tag(16)` で、tag は
    /// `HMAC(ノード鍵, "kamelio-node-challenge-v2" || 0x00 || serial || nonce || expiry)` の
    /// 先頭 16 バイト。発行時に何も保存せず自己検証できるので、無認証の大量発行でも
    /// メモリは増えず、未使用の古いチャレンジも順序に関係なく有効なまま。使い捨ては
    /// 検証時にメールボックスごとの有界な使用済み記録で強制する。
    pub fn issue_challenge(&mut self, now: u64) -> ([u8; 32], u64) {
        self.challenge_counter = self.challenge_counter.saturating_add(1);
        let serial = self.challenge_counter;
        let nonce: [u8; 8] = kamelio_crypto::rng::random_bytes();
        let expiry = now.saturating_add(CHALLENGE_TTL_SECS);
        let tag = challenge_tag(&self.challenge_key, serial, &nonce, expiry);
        let mut challenge = [0u8; 32];
        challenge[..8].copy_from_slice(&serial.to_be_bytes());
        challenge[8..16].copy_from_slice(&nonce);
        challenge[16..].copy_from_slice(&tag);
        (challenge, expiry)
    }

    /// チャレンジの真正性(ノードの MAC)と期限を検査する。
    fn check_challenge(&self, challenge: &[u8; 32], expiry: u64, now: u64) -> DeliveryResult<()> {
        let serial = challenge_serial(challenge);
        if serial == 0 {
            return Err(DeliveryError::ChallengeInvalid);
        }
        let tag = challenge_tag(&self.challenge_key, serial, &challenge[8..16], expiry);
        if !ct_eq(&tag, &challenge[16..]) {
            return Err(DeliveryError::ChallengeInvalid);
        }
        if expiry > now.saturating_add(CHALLENGE_TTL_SECS) {
            return Err(DeliveryError::ChallengeInvalid);
        }
        if now >= expiry {
            // 真正だが期限切れ(クライアントは新しいチャレンジで再試行すればよい)。
            return Err(DeliveryError::ProofExpired);
        }
        Ok(())
    }

    /// 全メールボックスの期限切れエンベロープ・使用済みチャレンジを掃除する。
    /// アクセスされないメールボックスの使用済みチャレンジもここで落とし、容量を縮める。
    /// 1 秒に 1 回に制限する。
    pub(crate) fn purge_all_expired(&mut self, now: u64) {
        if self.last_sweep == Some(now) {
            return;
        }
        self.last_sweep = Some(now);
        let mut freed = 0usize;
        for mbox in self.mailboxes.values_mut() {
            freed += mbox.purge_expired(now);
            mbox.purge_expired_challenges(now);
        }
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    /// 暗号文を預ける。送信側は認証なしで預けられる
    /// (スパム対策のレート制限はネットワーク層の責務)。
    fn deposit_mem(
        &mut self,
        mailbox_id: &[u8],
        blob: Vec<u8>,
        now: u64,
        expires_at: u64,
    ) -> DeliveryResult<[u8; 32]> {
        if blob.len() > MAX_BLOB_LEN {
            return Err(DeliveryError::CapacityExceeded);
        }
        if expires_at <= now {
            return Err(DeliveryError::ObjectExpired);
        }
        if !self.mailboxes.contains_key(mailbox_id) {
            return Err(DeliveryError::UnknownMailbox);
        }
        // 保管期間はノードの上限で丸める(遠未来の期限による恒久占有を防ぐ)。
        let expires_at = expires_at.min(now.saturating_add(MAX_ENVELOPE_TTL_SECS));
        // 同一内容の再送(保管済み)は容量に関わらず成功扱い(冪等)。
        // ただし先回りして短い期限で預け入れられた場合でも正規送信者の期限を
        // 反映できるよう、期限切れなら更新し、期限内なら長い方へ延長する。
        let dup_id = sha256(&blob);
        if let Some(mbox) = self.mailboxes.get_mut(mailbox_id) {
            if let Some(existing) = mbox.envelopes.iter_mut().find(|e| e.id == dup_id) {
                if existing.expires_at <= now {
                    existing.deposited_at = now;
                    existing.expires_at = expires_at;
                } else {
                    existing.expires_at = existing.expires_at.max(expires_at);
                }
                return Ok(dup_id);
            }
        }
        // 全体上限に達していれば期限切れを掃除してから再判定する。
        let cost = blob.len() + ENVELOPE_OVERHEAD;
        if self.total_bytes.saturating_add(cost) > MAX_TOTAL_ENVELOPE_BYTES {
            self.purge_all_expired(now);
            if self.total_bytes.saturating_add(cost) > MAX_TOTAL_ENVELOPE_BYTES {
                return Err(DeliveryError::CapacityExceeded);
            }
        }
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        let env = Envelope::new(blob, now, expires_at);
        let id = env.id;
        if mbox.envelopes.len() >= MAX_ENVELOPES_PER_MAILBOX
            || mbox.bytes.saturating_add(cost) > MAX_MAILBOX_BYTES
        {
            let freed = mbox.purge_expired(now);
            self.total_bytes = self.total_bytes.saturating_sub(freed);
            if mbox.envelopes.len() >= MAX_ENVELOPES_PER_MAILBOX
                || mbox.bytes.saturating_add(cost) > MAX_MAILBOX_BYTES
            {
                return Err(DeliveryError::CapacityExceeded);
            }
        }
        mbox.bytes += cost;
        self.total_bytes += cost;
        mbox.envelopes.push(env);
        Ok(id)
    }

    /// 暗号文を取得する(Read)。取得しても削除はしない(§7.3)。
    ///
    /// 応答は古い順に `MAX_FETCH_BYTES` の予算内で返す(フレーム上限超過で
    /// メールボックスが取得不能になるのを防ぐ)。残りは受領確認後の
    /// 次回取得で返る。
    pub fn fetch(
        &mut self,
        mailbox_id: &[u8],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<Vec<Envelope>> {
        self.verify(
            mailbox_id,
            challenge,
            expiry,
            proof,
            &ProofRequest::Read,
            now,
        )?;
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        // 期限切れは purge してから返す。
        let freed = mbox.purge_expired(now);
        // 返却が古い順(未返却を最優先、同順位は預け入れ順)に予算まで返す。
        // 受領確認されずに残るものは次回以降は後回しになり、先頭を塞がない。
        let mut order: Vec<usize> = (0..mbox.envelopes.len()).collect();
        order.sort_by_key(|&i| (mbox.envelopes[i].fetched, i));
        let mut page = Vec::new();
        let mut chosen = Vec::new();
        let mut budget = 0usize;
        for i in order {
            let e = &mbox.envelopes[i];
            let cost = e.blob.len() + FETCH_ENTRY_OVERHEAD;
            if !page.is_empty() && budget + cost > MAX_FETCH_BYTES {
                break;
            }
            budget += cost;
            page.push(e.clone());
            chosen.push(i);
        }
        for i in chosen {
            self.fetch_counter = self.fetch_counter.saturating_add(1);
            mbox.envelopes[i].fetched = self.fetch_counter;
        }
        self.total_bytes = self.total_bytes.saturating_sub(freed);
        Ok(page)
    }

    /// 受領確認(Ack)。確認済みのエンベロープを削除する。
    /// 「受信端末で復号と認証が成功した」(§7.3)あとに送る想定だが、
    /// ノードはその真偽を検証できない。E2EE 受領確認は別途セッション層で。
    fn ack_mem(
        &mut self,
        mailbox_id: &[u8],
        envelope_ids: &[[u8; 32]],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<usize> {
        if envelope_ids.len() > MAX_IDS_PER_REQUEST {
            return Err(DeliveryError::CapacityExceeded);
        }
        self.verify(
            mailbox_id,
            challenge,
            expiry,
            proof,
            &ProofRequest::Ack(envelope_ids),
            now,
        )?;
        self.remove_envelopes(mailbox_id, envelope_ids)
    }

    /// 削除要求(Delete)。撤回(§22.1)や自動削除(§22.2)に使う。
    fn delete_mem(
        &mut self,
        mailbox_id: &[u8],
        envelope_ids: &[[u8; 32]],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<usize> {
        if envelope_ids.len() > MAX_IDS_PER_REQUEST {
            return Err(DeliveryError::CapacityExceeded);
        }
        self.verify(
            mailbox_id,
            challenge,
            expiry,
            proof,
            &ProofRequest::Delete(envelope_ids),
            now,
        )?;
        self.remove_envelopes(mailbox_id, envelope_ids)
    }

    fn remove_envelopes(&mut self, mailbox_id: &[u8], ids: &[[u8; 32]]) -> DeliveryResult<usize> {
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        let before = mbox.envelopes.len();
        let before_bytes = mbox.bytes;
        // 件数 × id 数の線形探索を避ける(全体ミューテックスの占有対策)。
        let targets: std::collections::HashSet<&[u8; 32]> = ids.iter().collect();
        mbox.envelopes.retain(|e| !targets.contains(&e.id));
        mbox.shrink_envelopes();
        mbox.bytes = mbox.envelopes.iter().map(Envelope::cost).sum();
        self.total_bytes = self
            .total_bytes
            .saturating_sub(before_bytes.saturating_sub(mbox.bytes));
        Ok(before - mbox.envelopes.len())
    }

    /// 証明を検証する。チャレンジは成否にかかわらず消費する。
    fn verify(
        &mut self,
        mailbox_id: &[u8],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        req: &ProofRequest<'_>,
        now: u64,
    ) -> DeliveryResult<()> {
        self.check_challenge(challenge, expiry, now)?;
        let serial = challenge_serial(challenge);
        if !self.mailboxes.contains_key(mailbox_id) {
            return Err(DeliveryError::UnknownMailbox);
        }
        let mbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or(DeliveryError::UnknownMailbox)?;
        // 使い捨て: このメールボックスで使用済みの連番だけを拒否する(未使用の古い
        // チャレンジは順序に関係なく有効)。期限切れの記録はここで掃除する。
        mbox.used_challenges.retain(|_, exp| *exp > now);
        if mbox.used_challenges.contains_key(&serial) {
            return Err(DeliveryError::ChallengeInvalid);
        }
        // 記録の上限に達したメールボックスだけ、新しい証明を拒否する(期限切れの
        // 掃除で枠が戻れば再び受理する)。他のメールボックスには影響しない。
        if mbox.used_challenges.len() >= MAX_USED_CHALLENGES_PER_MAILBOX {
            return Err(DeliveryError::ChallengeInvalid);
        }
        let cap = match req.capability() {
            MailboxOp::Read => &mbox.caps.read,
            MailboxOp::Ack => &mbox.caps.ack,
            MailboxOp::Delete => &mbox.caps.delete,
        };
        // 証明(HMAC-SHA-256)は推測不能なので、失敗した試行は記録しない
        // (第三者が他人のメールボックスの記録枠を消費して締め出せない)。成功時だけ記録する。
        if !mailbox::verify_proof(cap, mailbox_id, req, challenge, expiry, proof) {
            return Err(DeliveryError::ProofInvalid);
        }
        mbox.used_challenges.insert(serial, expiry);
        Ok(())
    }
}

/// 永続化(ジャーナル)つきの公開操作。状態の変更はまずメモリに適用し、
/// 成功したものだけをジャーナルに追記する。ジャーナルの書き込み失敗は
/// 操作自体を失敗させない(永続化はノードの可用性のための付加機能)。
impl MailboxNode {
    /// メールボックスを登録する(上書きの条件は `register_mem` を参照)。
    pub fn register(
        &mut self,
        mailbox_id: &[u8],
        caps: Caps,
        overwrite_proof: Option<(&[u8; 32], u64, &[u8; HMAC_LEN])>,
        now: u64,
    ) -> DeliveryResult<()> {
        let journaled = self.journal.is_some().then(|| caps.clone());
        // 永続化に失敗したら取り消せるよう、上書き前のケイパビリティを控える。
        let previous = self
            .journal
            .is_some()
            .then(|| self.mailboxes.get(mailbox_id).map(|m| m.caps.clone()));
        self.register_mem(mailbox_id, caps, overwrite_proof, now)?;
        if let (Some(j), Some(caps)) = (self.journal.as_mut(), journaled.as_ref()) {
            // 登録は同期を確かめてから応答する(失うと公開 ID が再起動後に未登録に戻り、
            // 第三者が先に登録して乗っ取れる)。ただし同期はノードのロック下で行わず、
            // 札を渡して、呼び出し側(サーバ)がロックを手放してから待つ。
            match j.append(&crate::journal::Record::Mailbox {
                id: mailbox_id,
                caps,
            }) {
                Ok(()) => self.sync_ticket = Some(j.ticket()),
                Err(_) => {
                    // 記録できない登録は受け付けない(メモリ上の変更も取り消す)。
                    match previous.flatten() {
                        Some(old) => {
                            if let Some(m) = self.mailboxes.get_mut(mailbox_id) {
                                m.caps = old;
                            }
                        }
                        None => {
                            if let Some(m) = self.mailboxes.remove(mailbox_id) {
                                self.total_bytes = self.total_bytes.saturating_sub(m.bytes);
                            }
                        }
                    }
                    self.maybe_compact(now);
                    return Err(DeliveryError::PersistFailed);
                }
            }
        }
        self.maybe_compact(now);
        Ok(())
    }

    /// 暗号文を預ける(`deposit_mem` を参照)。保管後の状態(期限の延長を含む)を記録する。
    pub fn deposit(
        &mut self,
        mailbox_id: &[u8],
        blob: Vec<u8>,
        now: u64,
        expires_at: u64,
    ) -> DeliveryResult<[u8; 32]> {
        // 同一内容の再預け入れ(期限の延長だけ)なら、本体ではなく期限だけを記録する。
        let before = self.journal.is_some().then(|| {
            let id = sha256(&blob);
            self.mailboxes
                .get(mailbox_id)
                .and_then(|m| m.envelopes.iter().find(|e| e.id == id))
                .map(|e| (e.deposited_at, e.expires_at))
        });
        let id = self.deposit_mem(mailbox_id, blob, now, expires_at)?;
        if let (Some(j), Some(m)) = (self.journal.as_mut(), self.mailboxes.get(mailbox_id)) {
            if let Some(e) = m.envelopes.iter().find(|e| e.id == id) {
                // 期限切れだったものの再預け入れ(復活)は本体ごと記録する(再生で
                // 先に期限切れとして捨てられていても復元できるように)。
                let before = before.flatten().filter(|(_, exp)| *exp > now);
                let _ = match before {
                    Some(prev) if prev == (e.deposited_at, e.expires_at) => Ok(()),
                    Some(_) => j.append(&crate::journal::Record::EnvelopeMeta {
                        mailbox: mailbox_id,
                        id: &e.id,
                        deposited_at: e.deposited_at,
                        expires_at: e.expires_at,
                        at: now,
                    }),
                    None => j.append(&crate::journal::Record::Envelope {
                        mailbox: mailbox_id,
                        blob: &e.blob,
                        deposited_at: e.deposited_at,
                        expires_at: e.expires_at,
                    }),
                };
            }
        }
        self.maybe_compact(now);
        Ok(id)
    }

    /// 受領確認(Ack)。
    pub fn ack(
        &mut self,
        mailbox_id: &[u8],
        envelope_ids: &[[u8; 32]],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<usize> {
        let n = self.ack_mem(mailbox_id, envelope_ids, challenge, expiry, proof, now)?;
        self.journal_remove(mailbox_id, envelope_ids, n, now);
        Ok(n)
    }

    /// 削除要求(Delete)。
    pub fn delete(
        &mut self,
        mailbox_id: &[u8],
        envelope_ids: &[[u8; 32]],
        challenge: &[u8; 32],
        expiry: u64,
        proof: &[u8; HMAC_LEN],
        now: u64,
    ) -> DeliveryResult<usize> {
        let n = self.delete_mem(mailbox_id, envelope_ids, challenge, expiry, proof, now)?;
        self.journal_remove(mailbox_id, envelope_ids, n, now);
        Ok(n)
    }

    /// 公開オブジェクトを保管する。`immutable` なら同一内容の再公開を期限の延長として
    /// 受理する(`ObjectStore::put_immutable`)。保管後の状態を記録する。
    #[allow(clippy::too_many_arguments)]
    pub fn put_object(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        object: Vec<u8>,
        expires_at: u64,
        now: u64,
        immutable: bool,
    ) -> DeliveryResult<()> {
        // 未知の種別・種別に合わないキー長・空の中身は保管しない(一覧と容量を
        // ごみで占有させない)。プロトコル境界でも同じ検査をする。
        if !crate::objects::valid_key_shape(kind, key) || object.is_empty() {
            return Err(DeliveryError::CapacityExceeded);
        }
        if self.is_denied(key) {
            return Err(DeliveryError::Denied);
        }
        // 投稿は不変(版 1)。版 2 以上(削除の印)は、著者が署名した削除の投稿をこのノードが
        // 確かめた投稿にだけ受け付ける。put は無認証なので、これが無いと第三者が他人の投稿を
        // 印で置き換えて「みんなの投稿」・検索・反応の数から消し、版 1 の置き直しも拒否させられる。
        let is_post = kind == crate::recent::kinds::POST;
        let is_marker = is_post && object.as_slice() == DELETED_MARKER;
        // 削除の印は中身に同一性が無い。置き換え前の投稿が post_id で拒否されている場合、
        // 印の put 自体は著者の削除として受理するが、隔離状態を引き継ぐ/隔離して配信しない。
        if !is_marker && is_post && !self.denied_post_ids.is_empty() {
            let post_denied = decode_post_identity(&object)
                .is_some_and(|id| self.denied_post_ids.contains(&identity_post_id(&id)));
            if post_denied {
                return Err(DeliveryError::Denied);
            }
        }
        let mut version = version;
        // put が失敗したときに戻す保管中の版・期限(下の版の付け替えはジャーナルに残らないので、
        // 失敗したままメモリだけ変えておくと再起動の前後で食い違う)。
        let mut revert: Option<(u64, u64)> = None;
        // 更新前のノードが置いた版 1 の印を、著者の削除を確かめて版 2 に正規化するときは
        // `put_immutable` の「同じ内容なら版を変えない」近道を通さず版を上げる。
        let mut force_version_put = false;
        let mut force_expires = expires_at;
        let mut marker_identity = if is_marker {
            self.post_identities.identity_for_key(key)
        } else {
            None
        };
        // 版 0 の投稿は受け付けない(版 1 だけを扱う「みんなの投稿」・検索・反応の数から外れる。
        // 他人の投稿を同じ中身の版 0 で先に置かれると、著者の版 1 の put は同じ内容の再 put として
        // 期限の延長になり、版 0 のまま載らなくなる)。
        if is_post && version == 0 {
            return Err(DeliveryError::ProofInvalid);
        }
        // 削除の印は版 2 以上でだけ置ける(クライアントは版 2 以上で送る)。版 1 で
        // 印を先に置かれると、そのキーの正当な版 1 投稿が版の巻き戻しとして拒否され、
        // 第三者が将来の投稿キーを塞げる(印の中身は投稿としてデコードできない)。
        if is_post && object.as_slice() == DELETED_MARKER && version < DELETED_MARKER_VERSION {
            return Err(DeliveryError::ProofInvalid);
        }
        if is_post && version > 1 {
            // 版 2 以上に置けるのは削除の印だけ(任意の中身を大きな版で置かれると、著者の印が
            // 版の巻き戻しとして拒否され、そのキーを乗っ取られる)。版はノードが決める。
            if object.as_slice() != DELETED_MARKER {
                return Err(DeliveryError::ProofInvalid);
            }
            // 保管中のメタだけを取り出す。本体(最大 256 KiB)は clone しない。
            let stored_meta = self.objects.stored_raw(kind, key).map(|o| {
                (
                    o.version,
                    o.object.as_slice() == DELETED_MARKER,
                    o.expires_at,
                )
            });
            match stored_meta {
                // 既に保管中の正規の印(版 2 以上)の再 put(期限の延長だけ)は確かめ直さない
                // (再起動で削除の索引から外れても、著者が印を延長できるように)。更新前の
                // ノードが受け付けていた版 1 の印は正規のものとは限らない(誰でも置けた)ので、
                // 著者の削除を確かめ直すまで延長させない。
                Some((v, true, e)) if v >= DELETED_MARKER_VERSION && e > now => version = v,
                _ => {
                    // 保管中の投稿がデコードできる場合は、削除参照の同一性
                    // (著者・端末・投稿 ID)が一致するときだけ印を許可する
                    // (連番だけが同じ別投稿の印への置き換えを防ぐ)。投稿が無い・
                    // デコードできない場合は従来の保存位置キー判定にフォールバックする。
                    // 同一性は有界キャッシュから引き、初回だけデコードする。
                    let stored_post_identity = match self.objects.stored_raw(kind, key) {
                        Some(o) if o.object.as_slice() != DELETED_MARKER => self
                            .post_identity_cache
                            .get_or_decode(key, o.version, o.revision, &o.object),
                        _ => self.post_identities.identity_for_key(key),
                    };
                    marker_identity = stored_post_identity;
                    let identity_deleted = stored_post_identity
                        .map(|id| self.reactions.author_deleted_identity(&id));
                    let allowed = identity_deleted.unwrap_or_else(|| self.reactions.author_deleted(key));
                    if !allowed {
                        return Err(DeliveryError::ProofInvalid);
                    }
                    let legacy_marker = stored_meta
                        .is_some_and(|(v, marker, _)| marker && v < DELETED_MARKER_VERSION);
                    // 著者の削除を確かめた投稿は、保管中の版に関係なく印で置き換える(以前の
                    // `put_immutable` は同じ内容の無認証の再 put で版を上げていたので、版 2 では
                    // 置き換えられない投稿が残っている)。
                    version = match stored_meta {
                        Some((v, _, e)) if v == u64::MAX => {
                            self.objects.restore_meta(kind, key, 1, e);
                            revert = Some((v, e));
                            DELETED_MARKER_VERSION
                        }
                        Some((v, _, _)) => (v + 1).max(DELETED_MARKER_VERSION),
                        None => DELETED_MARKER_VERSION,
                    };
                    if legacy_marker {
                        force_version_put = true;
                        if let Some((_, _, e)) = stored_meta {
                            force_expires = expires_at.max(e);
                        }
                    }
                }
            }
        }
        // 保管中の版 1 投稿が生きている間の同じ版 1 の put は同一内容の延長なので、
        // 同一性キャッシュを維持できる。それ以外の成功(削除の印への置き換え・
        // 期限切れ後の再投稿)では中身が変わりうるので、成功後に無効化する。
        let keep_post_identity = is_post
            && version == 1
            && self
                .objects
                .stored_raw(kind, key)
                .is_some_and(|o| o.version == 1 && o.expires_at > now);
        // 同一内容の再公開(版・期限だけの更新)なら、本体ではなくそれだけを記録する。
        // 隔離中のオブジェクトもジャーナル上に存在するので stored_raw で比べる
        // (stored は隔離を隠すため、隔離中の更新がまるごと記録されなくなる)。
        let before = self.journal.is_some().then(|| {
            self.objects
                .stored_raw(kind, key)
                .filter(|o| o.object == object && o.expires_at > now)
                .map(|o| (o.version, o.expires_at))
        });
        // 版 1 投稿の同一性はキー記憶へ残す(削除の印に置き換わった後や 80 バイト同一性の
        // 照会で、元の投稿の post_id 拒否・隔離を引き当てるため)。
        let incoming_post_identity = if is_post && !is_marker {
            decode_post_identity(&object)
        } else {
            None
        };
        if immutable {
            // 以前の `put_immutable` が版を上げてしまった投稿・以前は受け付けていた版 0 の投稿は、
            // 同じ内容の版 1 の再 put で版 1 に戻す(版 1 だけを扱う「みんなの投稿」・検索・反応の数から
            // 外れたままにしない)。削除の印や著者が削除した投稿は戻さない。
            let normalize = is_post
                && version == 1
                && !self.post_deleted_identity(key, &object)
                && self.objects.stored(kind, key).is_some_and(|o| o.version != 1 && o.object == object)
                && kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(&object).is_ok();
            let put_result = if force_version_put {
                self.objects
                    .put(kind, key, version, object.clone(), force_expires, now)
            } else {
                self.objects
                    .put_immutable(kind, key, version, object, expires_at, now)
            };
            if let Err(e) = put_result {
                if let Some((v, exp)) = revert {
                    self.objects.restore_meta(kind, key, v, exp);
                }
                return Err(e);
            }
            if normalize {
                if let Some(e) = self.objects.stored(kind, key).map(|o| o.expires_at) {
                    self.objects.restore_meta(kind, key, 1, e);
                }
            }
        } else if let Err(e) = self
            .objects
            .put(kind, key, version, object, expires_at, now)
        {
            if let Some((v, exp)) = revert {
                self.objects.restore_meta(kind, key, v, exp);
            }
            return Err(e);
        }
        if is_post && !keep_post_identity {
            self.post_identity_cache.invalidate(key);
        }
        if is_post {
            if is_marker {
                if let Some(id) = marker_identity {
                    if self.denied_post_ids.contains(&identity_post_id(&id)) {
                        self.objects.restore_quarantine(kind, key, true);
                    }
                    self.post_identities.remember(key, id);
                }
            } else if version == 1 {
                match incoming_post_identity {
                    Some(id) => self.post_identities.remember(key, id),
                    None => self.post_identities.forget(key),
                }
            }
        }
        if let (Some(j), Some(o)) = (self.journal.as_mut(), self.objects.stored_raw(kind, key)) {
            let before_meta = before.flatten();
            let wrote_object = before_meta.is_none();
            let _ = match before_meta {
                Some(prev) if prev == (o.version, o.expires_at) => Ok(()),
                Some(_) => j.append(&crate::journal::Record::ObjectMeta {
                    kind,
                    key,
                    version: o.version,
                    expires_at: o.expires_at,
                    at: now,
                }),
                None => j.append(&crate::journal::Record::Object {
                    kind,
                    key,
                    version: o.version,
                    object: &o.object,
                    expires_at: o.expires_at,
                    at: now,
                }),
            };
            // 新しい Object レコードの再生は隔離を false で復元するため、隔離中なら
            // 直後に隔離レコードを残す(削除の印に置き換わっても隔離を失わない)。
            if wrote_object && o.quarantined {
                let _ = j.append(&crate::journal::Record::ObjectQuarantine {
                    kind,
                    key,
                    quarantined: true,
                });
            }
            // 削除の印は中身から同一性を復元できない。置き換え前の投稿の同一性を
            // 残しておかないと、再起動後の post_id 拒否で印の対応が分からなくなる。
            if is_post && is_marker {
                if let Some(id) = marker_identity {
                    let _ = j.append(&crate::journal::Record::PostIdentity {
                        key,
                        identity: &id,
                    });
                }
            }
        }
        self.maybe_compact(now);
        Ok(())
    }

    fn journal_remove(&mut self, mailbox_id: &[u8], ids: &[[u8; 32]], removed: usize, now: u64) {
        if removed == 0 {
            return;
        }
        if let Some(j) = self.journal.as_mut() {
            let _ = j.append(&crate::journal::Record::Remove {
                mailbox: mailbox_id,
                ids,
            });
        }
        self.maybe_compact(now);
    }

    /// ジャーナルが生きているデータに比べて大きくなりすぎたら書き直す。
    fn maybe_compact(&mut self, now: u64) {
        let live = self.total_bytes.saturating_add(self.objects.total_bytes());
        if !self
            .journal
            .as_ref()
            .is_some_and(|j| j.needs_compaction(live))
        {
            return;
        }
        if let Some(mut j) = self.journal.take() {
            let _ = j.compact(self, now);
            self.journal = Some(j);
        }
    }

    #[cfg(test)]
    pub(crate) fn force_compact_for_test(&mut self) -> std::io::Result<()> {
        let mut j = self
            .journal
            .take()
            .ok_or_else(|| std::io::Error::other("no journal"))?;
        let r = j.compact(self, 0);
        self.journal = Some(j);
        r
    }

    /// 運用者の配信拒否リストを設定する(§23.4)。キーがいずれかの接頭辞で始まる
    /// 公開オブジェクトは、保管中のものを TTL の間隔離し、以後の公開を拒否し、
    /// 取得・一覧にも出さない。拒否が解除されれば期限内のものは配信へ戻す。
    /// アカウント ID(32 バイト)を指定すればそのアカウントの公開物
    /// (プロフィール・端末リスト・投稿など)すべて、投稿キー(56 バイト)なら 1 件。
    /// 暗号文のメールボックスはアカウントと結びつかないので対象外。
    #[must_use]
    pub fn set_denied_prefixes(&mut self, prefixes: Vec<Vec<u8>>, now: u64) -> Vec<Vec<u8>> {
        self.set_denied_objects(prefixes, Vec::new(), now)
    }

    /// キー接頭辞と投稿 ID の拒否リストをまとめて設定する。アカウント ID などの
    /// キー接頭辞と post_id は別名空間で、post_id は保管・公開時に投稿本文を
    /// デコードして照合する。
    ///
    /// 戻り値は隔離から配信へ戻った投稿のキー。署名検証は重いのでこのメソッドでは
    /// 行わず、呼び出し側がノードのロックを手放してから検証し、`recent_insert` /
    /// `reaction_apply` で索引へ戻すこと(kamelio-net の `reindex_restored_posts`)。
    #[must_use]
    pub fn set_denied_objects(
        &mut self,
        prefixes: Vec<Vec<u8>>,
        post_ids: Vec<[u8; 32]>,
        now: u64,
    ) -> Vec<Vec<u8>> {
        let prefixes: Vec<Vec<u8>> = prefixes
            .into_iter()
            .filter(|p| !p.is_empty() && p.len() <= crate::objects::MAX_OBJECT_KEY_LEN)
            .collect();
        let denied_post_ids: std::collections::HashSet<[u8; 32]> = post_ids.into_iter().collect();
        let any_denied = !prefixes.is_empty() || !denied_post_ids.is_empty();
        // ライブな投稿の同一性を先にデコードして記憶する。同じパスで削除の印
        // (中身に同一性が無い)を判定するとき、ここで見つけた対応も参照できるようにする。
        if !denied_post_ids.is_empty() {
            let mut discovered: Vec<(Vec<u8>, [u8; 80])> = Vec::new();
            {
                let objects = &self.objects;
                let cache = &mut self.post_identity_cache;
                for ((kind, key), o) in objects.iter() {
                    if *kind != crate::recent::kinds::POST || o.object == DELETED_MARKER {
                        continue;
                    }
                    if let Some(id) = cache.get_or_decode(key, o.version, o.revision, &o.object) {
                        discovered.push((key.clone(), id));
                    }
                }
            }
            for (key, id) in discovered {
                self.post_identities.remember(&key, id);
            }
        }
        let changed = {
            let cache = &mut self.post_identity_cache;
            let identities = &self.post_identities;
            let objects = &mut self.objects;
            objects.set_quarantined_matching(
                |kind, key, version, revision, object, quarantined| {
                    if prefixes.iter().any(|p| key.starts_with(p)) {
                        return true;
                    }
                    if kind == crate::recent::kinds::POST && object == DELETED_MARKER {
                        return match identities.identity_for_key(key) {
                            Some(id) => denied_post_ids.contains(&identity_post_id(&id)),
                            // 同一性が分からない印は、拒否が有効な間は既存の隔離を
                            // 解除しない(拒否された印を配信へ戻さない)。
                            None => any_denied && quarantined,
                        };
                    }
                    if kind != crate::recent::kinds::POST || denied_post_ids.is_empty() {
                        return false;
                    }
                    match cache.get_or_decode(key, version, revision, object) {
                        Some(id) => denied_post_ids.contains(&identity_post_id(&id)),
                        None => false,
                    }
                },
            )
        };
        // 隔離から配信へ戻る投稿だけを索引へ再投入する対象にする。全件再構築は
        // 拒否リスト更新のたびに高価な署名検証をやり直すので行わない。
        let mut restored_posts: Vec<Vec<u8>> = changed
            .iter()
            .filter(|(kind, _key, version, quarantined)| {
                *kind == crate::recent::kinds::POST && *version == 1 && !*quarantined
            })
            .map(|(_, key, _, _)| key.clone())
            .collect();
        restored_posts.retain(|key| {
            self.objects
                .stored(crate::recent::kinds::POST, key)
                .is_some_and(|s| s.expires_at > now)
        });
        // 隔離状態の変化をジャーナルにも残す。消す方式と違い、拒否解除では
        // 期限内のオブジェクトを配信へ戻すため、再起動の前後でも同じ隔離状態を
        // 再現する必要がある。期限切れは再生後の通常の掃除で落ちる。
        let mut append_failed = false;
        if let Some(j) = self.journal.as_mut() {
            for (kind, key, _version, quarantined) in &changed {
                if j.append(&crate::journal::Record::ObjectQuarantine {
                    kind: *kind,
                    key,
                    quarantined: *quarantined,
                })
                .is_err()
                {
                    append_failed = true;
                }
            }
        }
        self.denied_post_ids = denied_post_ids;
        self.denied_prefixes = prefixes;
        if append_failed {
            // 隔離状態を書けなかった。このままクラッシュ・再起動すると配信/非配信が
            // 食い違うので、肥大の条件を待たずに生きている状態だけで書き直す。
            if let Some(mut j) = self.journal.take() {
                let _ = j.compact(self, now);
                self.journal = Some(j);
            }
        } else {
            self.maybe_compact(now);
        }
        restored_posts
    }

    /// 新規登録に要求する計算証明の強さ(ビット数、0 で無効)を設定する(§23.5)。
    pub fn set_register_pow_bits(&mut self, bits: u8) {
        self.register_pow_bits = bits.min(crate::pow::MAX_NODE_POW_BITS);
    }

    /// 計算証明つきの登録。新規登録で証明が必要なときに `pow`(challenge, expiry,
    /// nonce)を確かめる。既存メールボックスの再登録・上書きには求めない。
    pub fn register_with_pow(
        &mut self,
        mailbox_id: &[u8],
        caps: Caps,
        overwrite_proof: Option<(&[u8; 32], u64, &[u8; HMAC_LEN])>,
        pow: Option<(&[u8; 32], u64, u64)>,
        now: u64,
    ) -> DeliveryResult<()> {
        let bits = self.register_pow_bits;
        if bits > 0 && !self.mailboxes.contains_key(mailbox_id) {
            let Some((challenge, expiry, nonce)) = pow else {
                return Err(DeliveryError::PowRequired(bits));
            };
            // チャレンジはノードが発行した期限内のもの(事前計算を防ぐ)。期限切れ等は
            // そのまま返す(クライアントは新しいチャレンジで解き直す)。
            self.check_challenge(challenge, expiry, now)?;
            if !crate::pow::verify(mailbox_id, challenge, expiry, nonce, bits) {
                return Err(DeliveryError::PowRequired(bits));
            }
        }
        self.register(mailbox_id, caps, overwrite_proof, now)
    }

    /// 掲載を希望する投稿の検証に使う、著者のルート鍵と端末リスト(保管中・期限内のもの)。
    pub fn listed_verification_inputs(&self, key: &[u8], now: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        listed_verification_inputs_from(&self.objects, key, now)
    }

    /// 既に「みんなの投稿」に載っているか(同じ投稿の再 put で署名検証をやり直さない)。
    pub fn recent_contains(&self, key: &[u8], created_at: u64) -> bool {
        self.recent.contains(key, created_at)
    }

    /// 検証に使ったルート鍵・端末リストが、期限のある現行保管物と一致するか。
    /// 端末リストは保管期限(storage TTL)だけでなく、署名されたペイロード自体の
    /// 期限(expires_at)も現在時刻より先であること。ロックの外で署名を確かめている
    /// 間に、無認証 put で身元が差し替えられた投稿を索引へ入れないための再検査。
    fn verification_inputs_current(
        &self,
        author: &[u8; 32],
        root: &[u8],
        devices: &[u8],
        now: u64,
    ) -> bool {
        use crate::recent::kinds;
        let live_matches = |kind: u64, expected: &[u8]| {
            self.objects
                .stored(kind, author)
                .is_some_and(|s| s.expires_at > now && s.object == expected)
        };
        live_matches(kinds::ROOT_KEY, root)
            && live_matches(kinds::DEVICE_LIST, devices)
            && crate::recent::device_list_payload_expiry(devices).is_some_and(|exp| now < exp)
    }

    /// 署名を確かめた投稿を「みんなの投稿」に載せる。保管中の中身が確かめたもの
    /// (`object`)と同じで、拒否されておらず、検証に使ったルート鍵・端末リストが
    /// 現行保管物と同じときだけ(検証中に差し替えられたものは載せない)。
    #[allow(clippy::too_many_arguments)]
    pub fn recent_insert(
        &mut self,
        key: &[u8],
        object: &[u8],
        author: [u8; 32],
        created_at: u64,
        now: u64,
        expected_root: &[u8],
        expected_devices: &[u8],
    ) {
        let stored_meta = self
            .objects
            .stored(crate::recent::kinds::POST, key)
            .filter(|s| s.expires_at > now && s.object == object)
            .map(|s| (s.version, s.revision));
        if let Some((version, revision)) = stored_meta {
            if self
                .verification_inputs_current(&author, expected_root, expected_devices, now)
                && !self.is_denied(key)
                && !self.post_object_denied_cached(
                    crate::recent::kinds::POST,
                    key,
                    version,
                    revision,
                    object,
                )
            {
                self.recent.insert_with_text(
                    key,
                    author,
                    created_at,
                    crate::recent::search_text(object),
                );
            }
        }
    }

    /// 「みんなの投稿」を新しい順に 1 ページ返す((キー, 投稿時刻))。消えた・拒否された
    /// 投稿は飛ばす。
    pub fn list_recent(
        &mut self,
        before: Option<&(u64, Vec<u8>)>,
        now: u64,
    ) -> Vec<(Vec<u8>, u64)> {
        self.search_recent(before, "", now)
    }

    /// 「みんなの投稿」のうち、本文に `query` を含むもの(新しい順に 1 ページ)。
    pub fn search_recent(
        &mut self,
        before: Option<&(u64, Vec<u8>)>,
        query: &str,
        now: u64,
    ) -> Vec<(Vec<u8>, u64)> {
        let objects = &self.objects;
        let denied = &self.denied_prefixes;
        let denied_post_ids = &self.denied_post_ids;
        let identities = &self.post_identities;
        let cache = &mut self.post_identity_cache;
        self.recent.search(before, query, |k| {
            !denied.iter().any(|p| k.starts_with(p))
                && objects
                    .stored(crate::recent::kinds::POST, k)
                    // 投稿は常に版 1。それより上は削除の印などで置き換えられたもの。
                    .is_some_and(|s| {
                        s.expires_at > now
                            && s.version == 1
                            && !cached_post_object_denied(
                                cache,
                                identities,
                                denied_post_ids,
                                crate::recent::kinds::POST,
                                k,
                                s.version,
                                s.revision,
                                &s.object,
                            )
                    })
        })
    }

    /// キー接頭辞と post_id の拒否を反映してオブジェクトキーを列挙する。
    /// 上限で走査を止める(複数プレフィックスの一括列挙で clone を増やさない)。
    pub fn list_objects(
        &mut self,
        kind: u64,
        prefix: &[u8],
        from: Option<&[u8]>,
        now: u64,
        limit: usize,
    ) -> Vec<(Vec<u8>, u64)> {
        let denied_prefixes = &self.denied_prefixes;
        let denied_post_ids = &self.denied_post_ids;
        let identities = &self.post_identities;
        let cache = &mut self.post_identity_cache;
        self.objects.list_from_filtered_limit_with_object(
            kind,
            prefix,
            from,
            now,
            limit,
            |k, o| {
                !denied_prefixes.iter().any(|p| k.starts_with(p))
                    && !cached_post_object_denied(
                        cache,
                        identities,
                        denied_post_ids,
                        kind,
                        k,
                        o.version,
                        o.revision,
                        &o.object,
                    )
            },
        )
    }

    /// ルート鍵・端末リストが届いたときに、その著者のまだ載っていない掲載希望の投稿を
    /// 取り込み直すための材料(ルート鍵, 端末リスト, [(キー, 投稿)])。
    ///
    /// 投稿が先に届き、身元(ルート鍵・端末リスト)が後から届いた場合、投稿の put の時点
    /// では確かめられずに載らない(2026-12-07 に公式ノードで実際に起きた)。新しい順に
    /// 著者あたりの上限ぶんだけを返し、同じ端末リストでは 10 分に 1 回まで。
    pub fn listed_backlog(&mut self, author: &[u8], now: u64) -> Option<ListedBacklog> {
        self.listed_backlog_impl(author, now, true)
    }

    /// サーバ用: タイムスタンプを確定せずに候補を返す。検証が済んだら
    /// `backlog_commit` を呼ぶ。検証許可証が枯渇して処理できなかった場合は
    /// 確定せず、`backlog_mark_more` だけを呼んで次のリクエストでやり直す。
    pub fn listed_backlog_for_server(&mut self, author: &[u8], now: u64) -> Option<ListedBacklog> {
        self.listed_backlog_impl(author, now, false)
    }

    fn listed_backlog_impl(
        &mut self,
        author: &[u8],
        now: u64,
        commit_now: bool,
    ) -> Option<ListedBacklog> {
        use crate::recent::{listed_candidate, MAX_FUTURE_SECS, PER_AUTHOR_CAP};
        use std::hash::{Hash, Hasher};
        const RECHECK_SECS: u64 = 600;
        // 端末リストの中身を変えた put(無認証。前に出た本物のリストを交互に置くこともできる)で
        // 署名検証を繰り返させない。著者ごとに、この間隔の中で指紋が変わって取り込み直すのは
        // `MAX_CHANGES_PER_INTERVAL` 回まで(ルート鍵と端末リストを続けて出す正規の公開は通す)。
        const MIN_INTERVAL_SECS: u64 = 60;
        const MAX_CHANGES_PER_INTERVAL: u8 = 2;
        const SCAN_LIMIT: usize = 256;
        // 1 回に確かめる反応の投稿の数(新しいものから。残りは次の機会に)。
        const REACTION_BACKLOG_CAP: usize = 16;
        let author: [u8; 32] = author.try_into().ok()?;
        // 検証の許可証が取れない時間帯に取り込み時刻だけ進めて、次の窓で
        // 10 分待たされることを防ぐ(タイムスタンプは許可証があるときだけ進める)。
        // 処理できなかった著者は再試行待ちに残す(新しい身元の put を待たない)。
        if !self.verification_permit_available_for(&author, now) {
            self.mark_backlog_retry(author);
            return None;
        }
        let Some((root, devices)) = self.listed_verification_inputs(&author, now) else {
            self.backlog_retry.remove(&author);
            return None;
        };
        let mut h = std::collections::hash_map::DefaultHasher::new();
        devices.hash(&mut h);
        let fp = h.finish();
        let retry = self.backlog_retry.contains(&author);
        let mut check = match self.backlog_checked.get(&author) {
            Some(c) if c.fingerprint == fp => {
                // 反応が残っていれば間隔を待たずに続きを取り込む(取り込んだもの・確かめられなかった
                // ものは次の候補に入らないので、続きは保管中の投稿の数で終わる)。
                if !retry && !c.more && now < c.at.saturating_add(RECHECK_SECS) {
                    return None;
                }
                BacklogCheck {
                    at: now,
                    more: false,
                    ..*c
                }
            }
            // 許可証の枯渇などで残した再試行は、指紋が変わっていても間隔・変更回数で
            // 断らずに試す(完了時刻や変更回数は進めない)。
            Some(c) if retry => BacklogCheck {
                fingerprint: fp,
                at: now,
                more: false,
                ..*c
            },
            Some(c) if now < c.window_at.saturating_add(MIN_INTERVAL_SECS) => {
                if c.changes >= MAX_CHANGES_PER_INTERVAL {
                    return None;
                }
                BacklogCheck {
                    fingerprint: fp,
                    changes: c.changes + 1,
                    at: now,
                    more: false,
                    ..*c
                }
            }
            _ => BacklogCheck {
                fingerprint: fp,
                window_at: now,
                changes: 0,
                at: now,
                more: false,
            },
        };
        // 別の端末リストで確かめられなかったものは、今の端末リストで確かめ直す。
        if self
            .backlog_rejected
            .get(&author)
            .is_some_and(|(f, _)| *f != fp)
        {
            self.backlog_rejected.remove(&author);
        }
        let rejected = self.backlog_rejected.get(&author).map(|(_, s)| s.clone());
        let denied_prefixes = self.denied_prefixes.clone();
        let denied_post_ids = self.denied_post_ids.clone();
        // 版 1・拒否なし・拒否済みなしを走査の上限適用前に絞り込む。そうしないと
        // 偽装オブジェクトが上位キーを埋めただけで正当な投稿が走査から漏れる。
        let scanned: Vec<(Vec<u8>, Vec<u8>)> = {
            let objects = &self.objects;
            let identities = &self.post_identities;
            let cache = &mut self.post_identity_cache;
            objects.last_with_prefix_where(
                crate::recent::kinds::POST,
                &author,
                SCAN_LIMIT,
                now,
                |k, o| {
                    o.version == 1
                        && !denied_prefixes.iter().any(|p| k.starts_with(p))
                        && !cached_post_object_denied(
                            cache,
                            identities,
                            &denied_post_ids,
                            crate::recent::kinds::POST,
                            k,
                            o.version,
                            o.revision,
                            &o.object,
                        )
                        && !rejected.as_ref().is_some_and(|s| s.contains(k))
                },
            )
        };
        let mut cands: Vec<(u64, Vec<u8>, Vec<u8>)> = scanned
            .iter()
            .filter_map(|(k, p)| listed_candidate(k, p).map(|(_, at)| (at, k.clone(), p.clone())))
            .filter(|(at, k, _)| {
                *at <= now.saturating_add(MAX_FUTURE_SECS) && !self.recent.contains(k, *at)
            })
            .collect();
        cands.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        cands.truncate(PER_AUTHOR_CAP);
        let mut reactions: Vec<(u64, Vec<u8>, Vec<u8>)> = scanned
            .into_iter()
            .filter(|(k, _)| !self.reactions.seen(k))
            .filter_map(|(k, p)| {
                let o = kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(&p)
                    .ok()?;
                crate::reactions::has_reactions(&o.payload).then_some((o.payload.created_at, k, p))
            })
            // 未来の時刻のものは確かめても通らない(確かめられなかった記録に入って、時刻が来ても
            // 同じ端末リストでは確かめ直されなくなる)。時刻が来るまで候補にしない。
            .filter(|(at, _, _)| *at <= now.saturating_add(MAX_FUTURE_SECS))
            .collect();
        // 新しいものから上限まで選び、古い順(同じ秒はキー = 端末と連番の順)に取り込む。
        // 順序を決まったものにする。
        reactions.sort_unstable_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
        let more = reactions.len() > REACTION_BACKLOG_CAP;
        reactions.truncate(REACTION_BACKLOG_CAP);
        reactions.reverse();
        check.more = more;
        if cands.is_empty() && reactions.is_empty() {
            // 検証するものが無いので、この走査結果自体は確定してよい(署名検証は無い)。
            self.backlog_checked_insert(author, check);
            self.backlog_retry.remove(&author);
            return None;
        }
        let pending_check = if commit_now {
            self.backlog_checked_insert(author, check);
            self.backlog_retry.remove(&author);
            None
        } else {
            self.backlog_retry.remove(&author);
            Some(check)
        };
        Some(ListedBacklog {
            root,
            devices,
            fingerprint: fp,
            listed: cands.into_iter().map(|(_, k, p)| (k, p)).collect(),
            reactions: reactions.into_iter().map(|(_, k, p)| (k, p)).collect(),
            more,
            pending_check,
        })
    }

    fn backlog_checked_insert(&mut self, author: [u8; 32], check: BacklogCheck) {
        if self.backlog_checked.len() >= 4096 && !self.backlog_checked.contains_key(&author) {
            self.backlog_checked.clear();
        }
        self.backlog_checked.insert(author, check);
    }

    /// サーバ用: 検証が完了した取り込みの記録を確定する(次回の間隔の起点)。
    pub fn backlog_commit(&mut self, author: &[u8], backlog: &ListedBacklog, more: bool) {
        let Ok(author): Result<[u8; 32], _> = author.try_into() else {
            return;
        };
        let Some(mut check) = backlog.pending_check else {
            return;
        };
        check.more = more;
        self.backlog_checked_insert(author, check);
        if more {
            self.mark_backlog_retry(author);
        } else {
            self.backlog_retry.remove(&author);
        }
    }

    fn mark_backlog_retry(&mut self, author: [u8; 32]) {
        if self.backlog_retry.len() >= MAX_BACKLOG_RETRIES
            && !self.backlog_retry.contains(&author)
        {
            if let Some(old) = self.backlog_retry.iter().next().copied() {
                self.backlog_retry.remove(&old);
            }
        }
        self.backlog_retry.insert(author);
    }

    /// サーバ用: 取り込み直しの再試行待ちの著者を最大 `limit` 件取り出す。
    /// 取り出した著者は処理するまで再試行待ちから外れる。処理できなかった場合は
    /// 呼び出し側が `backlog_mark_more` で再び待ち行列へ戻す。
    pub fn take_backlog_retries(&mut self, limit: usize) -> Vec<[u8; 32]> {
        let authors: Vec<[u8; 32]> = self.backlog_retry.iter().take(limit).copied().collect();
        for a in &authors {
            self.backlog_retry.remove(a);
        }
        authors
    }

    /// 検証許可証の枯渇などで処理しきれなかった取り込みを、次の機会に続ける。
    /// タイムスタンプは進めない(既存の記録があれば more を立て、記録が無い著者にも
    /// 再試行の印を付ける。待ち行列は `take_backlog_retries` で後続リクエストが拾う)。
    pub fn backlog_mark_more(&mut self, author: &[u8]) {
        let Ok(author): Result<[u8; 32], _> = author.try_into() else {
            return;
        };
        if let Some(c) = self.backlog_checked.get_mut(&author) {
            c.more = true;
        }
        self.mark_backlog_retry(author);
    }

    /// その著者の反応の投稿の取り込みが途中か(次の put または後続リクエストで続きを取り込む)。
    pub fn backlog_more(&self, author: &[u8]) -> bool {
        let Ok(author): Result<[u8; 32], _> = author.try_into() else {
            return false;
        };
        self.backlog_retry.contains(&author)
            || self.backlog_checked.get(&author).is_some_and(|c| c.more)
    }

    /// 取り込み直しで確かめられなかった投稿を記録する(同じ端末リストでは確かめ直さない)。
    pub fn backlog_rejected(&mut self, author: &[u8], fingerprint: u64, keys: Vec<Vec<u8>>) {
        let Ok(author): Result<[u8; 32], _> = author.try_into() else {
            return;
        };
        if keys.is_empty() {
            return;
        }
        if self.backlog_rejected.len() >= 4096 && !self.backlog_rejected.contains_key(&author) {
            self.backlog_rejected.clear();
        }
        let e = self
            .backlog_rejected
            .entry(author)
            .or_insert_with(|| (fingerprint, std::collections::HashSet::new()));
        if e.0 != fingerprint {
            *e = (fingerprint, std::collections::HashSet::new());
        }
        for k in keys {
            // 走査の上限ぶんあれば足りる(それより古いものは走査に入らない)。
            if e.1.len() >= 256 {
                break;
            }
            e.1.insert(k);
        }
    }

    /// 隔離から配信へ戻った投稿のうち、索引へ入れる必要があるものを集める。
    /// 署名検証は行わず、オブジェクトと検証用のルート鍵・端末リストの写しを返す。
    /// 呼び出し側はロックの外で署名を確かめ、再びロックを取って投入する。
    /// 既に索引へ入っている投稿は除き、全体で `RESTORED_REINDEX_CAP` 件までに区切る。
    pub fn restored_backlog(&mut self, keys: &[Vec<u8>], now: u64) -> Vec<RestoredAuthorBacklog> {
        use crate::recent::{decode_post_candidate, kinds, LISTED_VISIBILITY, MAX_FUTURE_SECS};
        use std::collections::VecDeque;
        let objects = &self.objects;
        let identities = &self.post_identities;
        let cache = &mut self.post_identity_cache;
        let denied_post_ids = &self.denied_post_ids;
        let denied_prefixes = &self.denied_prefixes;
        let recent = &self.recent;
        let reactions = &self.reactions;

        type VerificationInputs = HashMap<[u8; 32], Option<(Vec<u8>, Vec<u8>)>>;

        struct Candidate {
            key: Vec<u8>,
            created_at: u64,
            listed: Option<([u8; 32], u64)>,
            reacts: bool,
        }

        // 著者ごとに検証材料を 1 回だけ取り、live な ROOT_KEY/DEVICE_LIST が無い著者は
        // 64 件の検証枠を消費する前に外す。重複キーもここで除く。
        let mut inputs: VerificationInputs = HashMap::new();
        let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
        let mut by_author: std::collections::BTreeMap<[u8; 32], Vec<Candidate>> =
            std::collections::BTreeMap::new();
        for key in keys {
            if !seen.insert(key.as_slice()) || key.len() != 56 {
                continue;
            }
            let Some(author) = key.get(..32).and_then(|a| <[u8; 32]>::try_from(a).ok()) else {
                continue;
            };
            let input = inputs
                .entry(author)
                .or_insert_with(|| listed_verification_inputs_from(objects, &author, now));
            if input.is_none() {
                continue;
            }
            let Some(stored) = objects.stored(kinds::POST, key) else {
                continue;
            };
            if stored.version != 1
                || stored.expires_at <= now
                || stored.quarantined
                || denied_prefixes.iter().any(|p| key.starts_with(p))
                || cached_post_object_denied(
                    cache,
                    identities,
                    denied_post_ids,
                    kinds::POST,
                    key,
                    stored.version,
                    stored.revision,
                    &stored.object,
                )
            {
                continue;
            }
            let Some(obj) = decode_post_candidate(key, &stored.object) else {
                continue;
            };
            // 未来すぎる時刻の投稿は verify_post_with でも載らない。検証枠を使わせない。
            if obj.payload.created_at > now.saturating_add(MAX_FUTURE_SECS) {
                continue;
            }
            let listed = (obj.payload.visibility == LISTED_VISIBILITY)
                .then_some((obj.payload.author_id, obj.payload.created_at))
                .filter(|(_, at)| !recent.contains(key, *at));
            let reacts = crate::reactions::has_reactions(&obj.payload) && !reactions.seen(key);
            if listed.is_none() && !reacts {
                continue;
            }
            // 選択に使うメタデータだけを持ち回り、本文の複製は選ばれた後に限る。
            by_author.entry(author).or_default().push(Candidate {
                key: key.clone(),
                created_at: obj.payload.created_at,
                listed,
                reacts,
            });
        }

        // 著者ごとに新しい順へ並べ、著者間は round robin で 64 件まで選ぶ。
        // 入力順(オブジェクトキー順では古い連番が先になりやすい)や 1 人の連投に
        // 上限を食わせないため。
        let mut queues: Vec<([u8; 32], VecDeque<Candidate>)> = by_author
            .into_iter()
            .map(|(author, mut posts)| {
                posts.sort_by(|a, b| {
                    b.created_at
                        .cmp(&a.created_at)
                        .then_with(|| b.key.cmp(&a.key))
                });
                // 1 人が出せるのは全体上限まで。並べた後で絞り、新しいものを落とさない。
                posts.truncate(RESTORED_REINDEX_CAP);
                (author, posts.into_iter().collect())
            })
            .collect();
        let mut selected: std::collections::BTreeMap<[u8; 32], Vec<Candidate>> =
            std::collections::BTreeMap::new();
        let mut count = 0usize;
        while count < RESTORED_REINDEX_CAP {
            let mut progressed = false;
            for (author, queue) in &mut queues {
                if count >= RESTORED_REINDEX_CAP {
                    break;
                }
                let Some(c) = queue.pop_front() else {
                    continue;
                };
                progressed = true;
                count += 1;
                selected.entry(*author).or_default().push(c);
            }
            if !progressed {
                break;
            }
        }
        selected
            .into_iter()
            .filter_map(|(author, posts)| {
                inputs
                    .get(&author)
                    .and_then(|v| v.clone())
                    .map(|(root, devices)| {
                        let posts = posts
                            .into_iter()
                            .filter_map(|c| {
                                objects.stored(kinds::POST, &c.key).map(|stored| {
                                    RestoredPost {
                                        key: c.key,
                                        object: stored.object.clone(),
                                        listed: c.listed,
                                        reacts: c.reacts,
                                    }
                                })
                            })
                            .collect();
                        RestoredAuthorBacklog {
                            root,
                            devices,
                            posts,
                        }
                    })
            })
            .collect()
    }

    /// 保管中の投稿から「みんなの投稿」を作り直す(起動時)。新しいものから確かめ、
    /// 上限まで載ったら(または確かめる件数の上限で)止める。
    pub fn rebuild_recent(&mut self, now: u64) {
        use crate::recent::{
            kinds, listed_candidate, verify_devices, verify_listed_with, VerifiedDevices,
            MAX_FUTURE_SECS, PER_AUTHOR_CAP, RECENT_CAP,
        };
        let mut cands: Vec<(u64, Vec<u8>, [u8; 32])> = {
            let objects = &self.objects;
            let identities = &self.post_identities;
            let cache = &mut self.post_identity_cache;
            let denied_prefixes = &self.denied_prefixes;
            let denied_post_ids = &self.denied_post_ids;
            objects
                .iter()
                // 版 1 の投稿だけ(一覧に出せるのは版 1 だけ。版の上がった投稿で著者の枠を使わない)。
                .filter(|((kind, key), s)| {
                    *kind == kinds::POST
                        && s.version == 1
                        && s.expires_at > now
                        && !s.quarantined
                        && !denied_prefixes.iter().any(|p| key.starts_with(p))
                        && !cached_post_object_denied(
                            cache,
                            identities,
                            denied_post_ids,
                            kinds::POST,
                            key,
                            s.version,
                            s.revision,
                            &s.object,
                        )
                })
                .filter_map(|((_, key), s)| {
                    listed_candidate(key, &s.object).map(|(author, at)| (at, key.clone(), author))
                })
                // 未来の時刻のものは put でも載らない。先に除いて、検証の枠を使わせない。
                .filter(|(at, _, _)| *at <= now.saturating_add(MAX_FUTURE_SECS))
                .collect()
        };
        cands.sort_unstable_by(|a, b| b.cmp(a));
        // 著者あたりの上限を候補の段階で適用する(1 人の大量の投稿で検証の枠を使い切らせない)。
        let mut per_author: HashMap<[u8; 32], usize> = HashMap::new();
        cands.retain(|(_, _, author)| {
            let n = per_author.entry(*author).or_insert(0);
            *n += 1;
            *n <= PER_AUTHOR_CAP
        });
        self.recent = crate::recent::RecentIndex::new();
        // 検証は重い(ハイブリッド署名 2 回)ので、確かめる件数にも上限を置く。端末リストは
        // 著者ごとに 1 回だけ確かめる。
        let mut verified: HashMap<[u8; 32], Option<VerifiedDevices>> = HashMap::new();
        for (_, key, author) in cands.into_iter().take(RECENT_CAP * 4) {
            if self.recent.len() >= RECENT_CAP {
                break;
            }
            let Some(post) = self
                .objects
                .stored(kinds::POST, &key)
                .map(|s| s.object.clone())
            else {
                continue;
            };
            let devices = verified.entry(author).or_insert_with(|| {
                self.listed_verification_inputs(&key, now)
                    .and_then(|(root, devices)| verify_devices(&root, &devices, now))
            });
            let Some(devices) = devices.as_ref() else {
                continue;
            };
            if let Some((author, at)) = verify_listed_with(&key, &post, devices, now) {
                self.recent
                    .insert_with_text(&key, author, at, crate::recent::search_text(&post));
            }
        }
    }

    /// 反応の索引に取り込み済みの投稿か(期限延長の再 put で検証し直さない)。
    pub fn reaction_seen(&self, key: &[u8]) -> bool {
        self.reactions.seen(key)
    }

    /// 検証済みの投稿が参照する反応・削除の対象(保存位置キー→同一性)を有界に覚える。
    fn remember_ref_identities(&mut self, post: &kamelio_core::objects::PublicPost) {
        for r in post.attachment_refs.iter().take(16) {
            let target = if let Some(t) = r.strip_prefix("lk:") {
                t
            } else if let Some(t) = r.strip_prefix("ul:") {
                t
            } else if let Some(t) = r.strip_prefix("rp:") {
                t
            } else if let Some(t) = r.strip_prefix("ur:") {
                t
            } else if let Some(t) = r.strip_prefix("re:") {
                t
            } else {
                continue;
            };
            let (Some(id), Some(legacy)) = (
                crate::reactions::identity_key(target),
                crate::reactions::node_key(target),
            ) else {
                continue;
            };
            if let Ok(id) = <[u8; 80]>::try_from(id.as_slice()) {
                self.post_ref_identities.remember(&legacy, id);
            }
        }
    }

    /// 署名を確かめた投稿の反応を数に入れる。保管中の中身が確かめたものと同じときだけ。
    pub fn reaction_apply(
        &mut self,
        key: &[u8],
        object: &[u8],
        post: &kamelio_core::objects::PublicPost,
        now: u64,
        expected_root: &[u8],
        expected_devices: &[u8],
    ) {
        let author = key.get(..32).and_then(|a| <[u8; 32]>::try_from(a).ok());
        let stored_meta = self
            .objects
            .stored_raw(crate::recent::kinds::POST, key)
            .filter(|s| s.expires_at > now && s.object == object)
            .map(|s| (s.version, s.revision));
        if let Some((version, revision)) = stored_meta {
            if author.is_some_and(|a| {
                self.verification_inputs_current(&a, expected_root, expected_devices, now)
            }) && !self.is_denied(key)
                && !self.post_object_denied_cached(
                    crate::recent::kinds::POST,
                    key,
                    version,
                    revision,
                    object,
                )
            {
                // 検証済みの本文から同一性をキャッシュする(後の反応数・削除の印の認可で
                // 保管物をデコードし直さない)。
                let mut id = [0u8; 80];
                id[..32].copy_from_slice(&post.author_id);
                id[32..48].copy_from_slice(&post.device_id);
                id[48..].copy_from_slice(&post.post_id);
                self.post_identity_cache
                    .insert(key, version, revision, Some(id));
                self.post_identities.remember(key, id);
                self.remember_ref_identities(post);
                self.reactions.apply(key, post);
            }
        }
    }

    /// 投稿ごとの反応の数((キー, `reactions::pack` した数))。拒否したものは 0。反応を書いた
    /// 投稿が今は無い(期限切れ・配信拒否・削除の印などで置き換え)ものは数えない。
    pub fn reaction_counts(&mut self, keys: &[Vec<u8>], now: u64) -> Vec<(Vec<u8>, u64)> {
        use crate::recent::kinds::POST;
        // 同じキーの繰り返しで走査を重ねさせない(重複は 1 回だけ答える)。見るキーの数も
        // 区切る(フレームいっぱいの重複キーでノードのロックを長く持たせない)。
        let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
        let mut uniq: Vec<&Vec<u8>> = Vec::new();
        for k in keys.iter().take(crate::reactions::MAX_QUERY_KEYS * 4) {
            if uniq.len() >= crate::reactions::MAX_QUERY_KEYS {
                break;
            }
            if seen.insert(k.as_slice()) {
                uniq.push(k);
            }
        }
        // フィールドごとに分けて借用する: alive のクロージャが同一性キャッシュを
        // 可変借用しつつ、反応索引を不変借用するため。
        let objects = &self.objects;
        let identities = &self.post_identities;
        let ref_identities = &self.post_ref_identities;
        let denied_prefixes = &self.denied_prefixes;
        let denied_post_ids = &self.denied_post_ids;
        let reactions = &self.reactions;
        let cache = &mut self.post_identity_cache;
        let mut budget = crate::reactions::MAX_ALIVE_CHECKS;
        let mut out = Vec::with_capacity(uniq.len());
        for k in uniq {
            let prefix_denied = denied_prefixes.iter().any(|p| k.starts_with(p));
            let (denied, target) = if k.len() == 80 {
                // 80 バイトの同一性照会は、post_id 拒否と保存位置キーの照会を同じ規則で
                // 適用する(直接の post_id 拒否・ミラーの隔離/期限切れ/版・キー拒否)。
                let Ok(target_id): Result<[u8; 80], _> = k.as_slice().try_into() else {
                    out.push((k.clone(), 0));
                    continue;
                };
                let denied = prefix_denied
                    || identity_target_denied(
                        objects,
                        cache,
                        identities,
                        ref_identities,
                        denied_prefixes,
                        denied_post_ids,
                        &target_id,
                        now,
                    );
                (denied, k.clone())
            } else {
                // 隔離中(配信拒否)・版 1 以外(削除の印など)・期限切れの対象は 0 を返す。
                // stored_raw を使い、隔離状態を確実に判定する。
                let raw = objects.stored_raw(POST, k);
                match raw {
                    Some(s) if s.quarantined || s.version != 1 || s.expires_at <= now => {
                        (true, k.clone())
                    }
                    Some(s) => {
                        let identity =
                            cache.get_or_decode(k, s.version, s.revision, &s.object);
                        let post_denied = !denied_post_ids.is_empty()
                            && identity.is_some_and(|id| {
                                denied_post_ids.contains(&identity_post_id(&id))
                            });
                        // 著者の削除記録(dl:)が届いている対象は、保管物がまだ版 1 でも 0。
                        let target_deleted = identity
                            .as_ref()
                            .is_some_and(|id| reactions.author_deleted_identity(&id[..]));
                        let target = identity
                            .map(|id| id.to_vec())
                            .unwrap_or_else(|| k.clone());
                        (prefix_denied || post_denied || target_deleted, target)
                    }
                    // 対象の保管物が無い(消えた・期限切れで掃除済み)なら数えない。
                    // 旧クエリ互換の写像に古い集計が残っていても対象が生きているとは限らない。
                    None => (true, k.clone()),
                }
            };
            // 同一性キーで問い合わせられた場合も、著者の削除記録があれば 0。
            // 保管物が既に無い旧キー問い合わせも、保存位置キーの削除記録があれば 0。
            let target_deleted = (target.len() == 80
                && reactions.author_deleted_identity(target.as_slice()))
                || (objects.stored_raw(POST, k).is_none() && reactions.author_deleted(k));
            if denied || target_deleted {
                out.push((k.clone(), 0));
                continue;
            }
            let alive = |src: &[u8]| {
                let Some(s) = objects.stored_raw(POST, src) else {
                    return false;
                };
                if s.version != 1
                    || s.expires_at <= now
                    || s.quarantined
                    || denied_prefixes.iter().any(|p| src.starts_with(p))
                {
                    return false;
                }
                // 投稿 ID で拒否された反応元・著者が削除した反応元を除く。同一性は
                // キャッシュを使い、依頼ごとに保管物をデコードし直さない(デコード不能
                // なら従来どおり拒否対象ではないものとして数える)。
                match cache.get_or_decode(src, s.version, s.revision, &s.object) {
                    Some(id) => {
                        !denied_post_ids.contains(&identity_post_id(&id))
                            && !reactions.author_deleted_identity(&id[..])
                    }
                    None => true,
                }
            };
            let (l, r, p) = reactions.counts_budgeted(&target, alive, &mut budget);
            out.push((k.clone(), crate::reactions::pack(l, r, p)));
        }
        out
    }

    fn post_deleted_identity(&self, key: &[u8], object: &[u8]) -> bool {
        kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(object)
            .ok()
            .map(|o| {
                let mut id = Vec::with_capacity(80);
                id.extend_from_slice(&o.payload.author_id);
                id.extend_from_slice(&o.payload.device_id);
                id.extend_from_slice(&o.payload.post_id);
                self.reactions.author_deleted_identity(&id)
            })
            .unwrap_or_else(|| self.reactions.author_deleted(key))
    }

    /// 反応の索引を保管中の投稿から作り直す(起動時)。新しいものから、確かめる件数に
    /// 上限を置き、古い順に取り込む(取り消し・削除が後の操作として効くように)。
    pub fn rebuild_reactions(&mut self, now: u64) {
        use crate::recent::{kinds, verify_devices, verify_post_with, VerifiedDevices};
        const REBUILD_LIMIT: usize = 50_000;
        // 候補はキーと時刻だけを集める(中身の写しは上限で絞った後に、1 件ずつ)。
        let mut cands: Vec<(u64, Vec<u8>)> = {
            let objects = &self.objects;
            let identities = &self.post_identities;
            let cache = &mut self.post_identity_cache;
            let denied_prefixes = &self.denied_prefixes;
            let denied_post_ids = &self.denied_post_ids;
            objects
                .iter()
                .filter(|((kind, key), s)| {
                    *kind == kinds::POST
                        && s.version == 1
                        && s.expires_at > now
                        && !s.quarantined
                        && !denied_prefixes.iter().any(|p| key.starts_with(p))
                        && !cached_post_object_denied(
                            cache,
                            identities,
                            denied_post_ids,
                            kinds::POST,
                            key,
                            s.version,
                            s.revision,
                            &s.object,
                        )
                })
                .filter_map(|((_, key), s)| {
                    let o = kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(&s.object)
                        .ok()?;
                    crate::reactions::has_reactions(&o.payload).then(|| (o.payload.created_at, key.clone()))
                })
                .collect()
        };
        // 古い順(同じ秒はキー = 端末と連番の順)。再起動のたびに同じ結果になるようにする。
        cands.sort_unstable();
        let skip = cands.len().saturating_sub(REBUILD_LIMIT);
        cands.drain(..skip);
        self.reactions = crate::reactions::ReactionIndex::new();
        // 起動時の再構築では保管中の投稿が直接 restore されている場合もあるため、
        // 同一性キャッシュは必ず作り直す(古い同一性を残さない)。
        self.post_identity_cache = PostIdentityCache::new();
        // 端末リストは著者ごとに 1 回だけ確かめる(投稿ごとに繰り返すと起動が遅くなる)。
        let mut inputs: HashMap<Vec<u8>, Option<VerifiedDevices>> = HashMap::new();
        for (_, key) in cands {
            let Some(author) = key.get(..32) else {
                continue;
            };
            let devices = inputs.entry(author.to_vec()).or_insert_with(|| {
                self.listed_verification_inputs(&key, now)
                    .and_then(|(root, devices)| verify_devices(&root, &devices, now))
            });
            let Some(devices) = devices.as_ref() else {
                continue;
            };
            let verified = self
                .objects
                .stored(kinds::POST, &key)
                .and_then(|s| verify_post_with(&key, &s.object, devices, now));
            if let Some(obj) = verified {
                // 起動時の再構築でも検証済み本文から同一性をキャッシュしておく
                // (再起動後の反応数・削除の印の認可で保管物をデコードし直さない)。
                let stored_meta = self
                    .objects
                    .stored_raw(kinds::POST, &key)
                    .map(|s| (s.version, s.revision));
                if let Some((version, revision)) = stored_meta {
                    let mut id = [0u8; 80];
                    id[..32].copy_from_slice(&obj.payload.author_id);
                    id[32..48].copy_from_slice(&obj.payload.device_id);
                    id[48..].copy_from_slice(&obj.payload.post_id);
                    self.post_identity_cache.insert_known_revision(
                        &key,
                        version,
                        revision,
                        Some(id),
                    );
                    self.post_identities.remember(&key, id);
                }
                self.remember_ref_identities(&obj.payload);
                self.reactions.apply(&key, &obj.payload);
            }
        }
    }

    /// 配信拒否のキー接頭辞。
    pub fn denied_prefixes(&self) -> &[Vec<u8>] {
        &self.denied_prefixes
    }

    /// 投稿 ID として拒否しているもの(キー接頭辞とは別名空間)。
    pub fn denied_post_ids(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.denied_post_ids.iter()
    }

    /// 配信拒否の対象か。
    pub fn is_denied(&self, key: &[u8]) -> bool {
        self.denied_prefixes.iter().any(|p| key.starts_with(p))
    }

    /// 投稿 ID で拒否された公開投稿か(同一性キャッシュを使い、毎回デコードしない)。
    fn post_object_denied_cached(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        revision: u64,
        object: &[u8],
    ) -> bool {
        let cache = &mut self.post_identity_cache;
        let identities = &self.post_identities;
        let denied_post_ids = &self.denied_post_ids;
        cached_post_object_denied(
            cache,
            identities,
            denied_post_ids,
            kind,
            key,
            version,
            revision,
            object,
        )
    }

    /// 保管済みオブジェクトを配信してよいか(キー接頭辞と post_id の拒否)。
    /// 取得・一括取得の経路で、直接投入されたミラー写しも含めて確認する。
    /// 既知の保管物と同じ版・内容なら改訂番号を使ってデコード済みの同一性を再利用する。
    pub fn is_denied_object(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        object: &[u8],
    ) -> bool {
        let revision = self
            .objects
            .stored_raw(kind, key)
            .filter(|o| o.version == version && o.object.as_slice() == object)
            .map(|o| o.revision)
            .unwrap_or(0);
        self.post_object_denied_cached(kind, key, version, revision, object)
    }

    /// 保管済みオブジェクトを配信してよいか。呼び出し側が保管物の改訂番号も持つ場合に
    /// オブジェクトの再比較・ハッシュを省く。
    pub fn is_denied_object_with_revision(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        revision: u64,
        object: &[u8],
    ) -> bool {
        self.post_object_denied_cached(kind, key, version, revision, object)
    }

    /// 検証許可証が今の窓で取れるか(消費しない)。取り込み直しがタイムスタンプだけ
    /// 進めて許可証待ちで取りこぼすのを防ぐための事前確認。
    pub fn verification_permit_available_for(&self, owner_key: &[u8], now: u64) -> bool {
        let mut owner = [0u8; 32];
        let n = owner_key.len().min(32);
        owner[..n].copy_from_slice(&owner_key[..n]);
        let key_ok = self
            .key_verification_budgets
            .get(&owner)
            .is_none_or(|b| budget_has_room(b, now, VERIFICATION_KEY_BURST));
        key_ok && budget_has_room(&self.verification_budget, now, VERIFICATION_BURST)
    }

    /// 検証許可証の枯渇で索引へ入れられなかった投稿を、次のリクエスト処理で
    /// 再試行するために記録する(キーと内容ハッシュで重複排除・有界)。
    pub fn defer_post_reindex(&mut self, key: &[u8], object: &[u8]) {
        let hash = sha256(object);
        if self
            .deferred_post_reindex
            .iter()
            .any(|(k, h)| k.as_slice() == key && *h == hash)
        {
            return;
        }
        while self.deferred_post_reindex.len() >= MAX_DEFERRED_POST_REINDEX {
            self.deferred_post_reindex.pop_front();
        }
        self.deferred_post_reindex
            .push_back((key.to_vec(), hash));
    }

    /// 再試行待ちの投稿を最大 `limit` 件取り出す(現在の保管内容と内容ハッシュが
    /// 一致するものだけ。消えた・置き換わったものは捨てる)。
    pub fn take_deferred_post_reindex(&mut self, limit: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        for _ in 0..limit {
            let Some((key, hash)) = self.deferred_post_reindex.pop_front() else {
                break;
            };
            let Some(stored) = self
                .objects
                .stored_raw(crate::recent::kinds::POST, &key)
                .filter(|s| !s.quarantined && sha256(&s.object) == hash)
            else {
                continue;
            };
            out.push((key, stored.object.clone()));
        }
        out
    }

    /// 期限切れを即座に掃除する(1 秒に 1 回の制限を無視する。起動時の再生後に使う)。
    pub(crate) fn purge_expired_now(&mut self, now: u64) {
        self.last_sweep = None;
        self.purge_all_expired(now);
    }

    /// 直前の操作がディスクへの同期を待つべきなら、その札を返す(登録の後)。
    /// 呼び出し側はノードのロックを手放してから `SyncTicket::wait` すること。
    pub fn take_sync_ticket(&mut self) -> Option<crate::journal::SyncTicket> {
        self.sync_ticket.take()
    }

    /// 署名検証の結果を取得する(文脈が一致すれば正/負を返す)。
    pub fn verification_cache_get(
        &self,
        domain: u8,
        key: &[u8],
        object_hash: &[u8; 32],
        context: &[u8; 32],
        now: u64,
        payload_expires_at: u64,
    ) -> Option<bool> {
        self.verification_cache
            .get(domain, key, object_hash, context, now, payload_expires_at)
    }

    /// 署名検証の結果を記録する(有界・文脈つき)。`payload_expires_at` は検証に
    /// 使った端末リストのペイロード期限(期限なしは u64::MAX)。
    #[allow(clippy::too_many_arguments)]
    pub fn verification_cache_put(
        &mut self,
        domain: u8,
        key: &[u8],
        object_hash: &[u8; 32],
        context: &[u8; 32],
        ok: bool,
        now: u64,
        payload_expires_at: u64,
    ) {
        self.verification_cache
            .put(domain, key, object_hash, context, ok, now, payload_expires_at);
    }

    /// ハイブリッド署名検証の許可を 1 回分取る(ノード全体で 1 秒に一定回数まで)。
    pub fn take_verification_permit(&mut self, now: u64) -> bool {
        take_budget_permit(&mut self.verification_budget, now, VERIFICATION_BURST)
    }

    /// 所有者キー単位の制限も含めて検証許可を取る。キーの先頭 32 バイト
    /// (投稿キーなら著者、プロフィール拡張ならアカウント)ごとに 1 秒の窓を持つ。
    pub fn take_verification_permit_for(&mut self, owner_key: &[u8], now: u64) -> bool {
        let mut owner = [0u8; 32];
        let n = owner_key.len().min(32);
        owner[..n].copy_from_slice(&owner_key[..n]);
        if !self.key_verification_budgets.contains_key(&owner)
            && self.key_verification_budgets.len() >= MAX_VERIFICATION_KEY_BUDGETS
        {
            self.key_verification_budgets.clear();
        }
        let budget = self.key_verification_budgets.entry(owner).or_default();
        if !take_budget_permit(budget, now, VERIFICATION_KEY_BURST) {
            return false;
        }
        take_budget_permit(&mut self.verification_budget, now, VERIFICATION_BURST)
    }

    /// 検証済み端末リストのキャッシュを引く。
    pub fn verified_devices_get(
        &self,
        root_hash: &[u8; 32],
        devices_hash: &[u8; 32],
        now: u64,
    ) -> Option<crate::recent::VerifiedDevices> {
        let (at, devices) = self
            .verified_devices_cache
            .get(&(*root_hash, *devices_hash))?;
        if now < *at
            || now.saturating_sub(*at) > VERIFIED_DEVICE_CACHE_TTL_SECS
            || devices.expires_at() <= now
        {
            return None;
        }
        Some(devices.clone())
    }

    /// 検証済み端末リストを記録する(有界)。
    pub fn verified_devices_put(
        &mut self,
        root_hash: [u8; 32],
        devices_hash: [u8; 32],
        now: u64,
        devices: crate::recent::VerifiedDevices,
    ) {
        let key = (root_hash, devices_hash);
        if self.verified_devices_cache.len() >= MAX_VERIFIED_DEVICE_CACHE
            && !self.verified_devices_cache.contains_key(&key)
        {
            self.verified_devices_cache.clear();
        }
        self.verified_devices_cache.insert(key, (now, devices));
    }

    pub(crate) fn attach_journal(&mut self, j: crate::journal::Journal) {
        self.journal = Some(j);
    }

    /// 現在の生きている状態を、ジャーナルのレコード列として書き出す(圧縮用)。
    pub(crate) fn for_each_live_record(
        &self,
        now: u64,
        mut f: impl FnMut(&crate::journal::Record<'_>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        use crate::journal::Record;
        for (id, m) in &self.mailboxes {
            f(&Record::Mailbox { id, caps: &m.caps })?;
            for e in &m.envelopes {
                if e.expires_at <= now {
                    continue;
                }
                f(&Record::Envelope {
                    mailbox: id,
                    blob: &e.blob,
                    deposited_at: e.deposited_at,
                    expires_at: e.expires_at,
                })?;
            }
        }
        for ((kind, key), o) in self.objects.iter() {
            if o.expires_at <= now {
                continue;
            }
            // 圧縮時点の生存状態は上限内なので、再生時に捨てる必要はない(at = 0)。
            f(&Record::Object {
                kind: *kind,
                key,
                version: o.version,
                object: &o.object,
                expires_at: o.expires_at,
                at: 0,
            })?;
            if o.quarantined {
                f(&Record::ObjectQuarantine {
                    kind: *kind,
                    key,
                    quarantined: true,
                })?;
            }
        }
        // 削除の印は中身に同一性が無いので、対応表も書き出す(post_id 拒否・
        // 印の認可を再起動後も同じに保つ)。
        for (key, id) in self.post_identities.entries() {
            let is_marker = self
                .objects
                .stored_raw(crate::recent::kinds::POST, key)
                .is_some_and(|o| o.object.as_slice() == DELETED_MARKER);
            if is_marker {
                f(&Record::PostIdentity {
                    key,
                    identity: &id,
                })?;
            }
        }
        Ok(())
    }

    /// ジャーナル再生で、保管中の版 1 投稿の同一性を覚える。復元できたものだけ。
    pub(crate) fn restore_post_object_identity(&mut self, key: &[u8], version: u64, object: &[u8]) {
        if !crate::objects::valid_key_shape(crate::recent::kinds::POST, key)
            || object == DELETED_MARKER
        {
            return;
        }
        let matches = self
            .objects
            .stored_raw(crate::recent::kinds::POST, key)
            .is_some_and(|s| s.version == version && s.object == object);
        if !matches {
            return;
        }
        if let Some(id) = decode_post_identity(object) {
            self.post_identities.remember(key, id);
        }
    }

    /// ジャーナル再生で、削除の印のキー→同一性の対応を戻す。
    pub(crate) fn restore_post_identity(&mut self, key: &[u8], identity: &[u8; 80]) {
        if !crate::objects::valid_key_shape(crate::recent::kinds::POST, key) {
            return;
        }
        self.post_identities.remember(key, *identity);
    }

    // --- ジャーナルの再生(起動時)。上限・形式はここでも検査する ---

    pub(crate) fn restore_mailbox(&mut self, id: &[u8], caps: Caps) {
        if id.is_empty() || id.len() > MAX_MAILBOX_ID_LEN {
            return;
        }
        if let Some(m) = self.mailboxes.get_mut(id) {
            m.caps = caps;
        } else if self.mailboxes.len() < MAX_MAILBOXES {
            self.mailboxes.insert(
                id.to_vec(),
                Mailbox {
                    caps,
                    envelopes: Vec::new(),
                    bytes: 0,
                    used_challenges: HashMap::new(),
                },
            );
        }
    }

    pub(crate) fn restore_envelope(
        &mut self,
        mailbox_id: &[u8],
        blob: Vec<u8>,
        deposited_at: u64,
        expires_at: u64,
        now: u64,
    ) {
        if blob.len() > MAX_BLOB_LEN {
            return;
        }
        // 記録時刻(deposited_at)で既に期限切れの不正なレコードは拒否する。時計が
        // 巻き戻って deposited_at > now になっても、記録時点で有効だったものは捨てず、
        // 期限は再生時刻 + 上限へ丸める(拡張後の期限は deposited_at より後でありうる)。
        if expires_at <= deposited_at {
            return;
        }
        let expires_at = expires_at.min(now.saturating_add(MAX_ENVELOPE_TTL_SECS));
        let Some(m) = self.mailboxes.get_mut(mailbox_id) else {
            return;
        };
        let env = Envelope::new(blob, deposited_at, expires_at);
        if let Some(existing) = m.envelopes.iter_mut().find(|e| e.id == env.id) {
            existing.deposited_at = deposited_at;
            existing.expires_at = expires_at;
            return;
        }
        let cost = env.cost();
        // 実行時の受け入れを再現する: 上限に当たったら、このレコードが書かれた時点
        // (deposited_at)で期限切れだったものを捨てて再判定する。実行時も預け入れの
        // 時点で同じものを捨てていたので、再生中の状態は実行時と同じく上限内に収まり、
        // 期限切れのごみレコードが生きているレコードを押し出すことはない。
        // (再生の時点ではなく記録の時点で判断するので、後で期限が延びたものは
        // 捨てない — 延長は期限切れ前にしか起きず、期限切れ後の再預け入れは本体ごと
        // 記録される。時計の巻き戻し・改ざんで deposited_at が未来でも全件を
        // 押し出さないよう、再生時刻より後にはしない。)
        let at = deposited_at.min(now);
        if m.envelopes.len() >= MAX_ENVELOPES_PER_MAILBOX
            || m.bytes.saturating_add(cost) > MAX_MAILBOX_BYTES
        {
            let freed = m.purge_expired(at);
            self.total_bytes = self.total_bytes.saturating_sub(freed);
        }
        if self.total_bytes.saturating_add(cost) > MAX_TOTAL_ENVELOPE_BYTES {
            self.purge_expired_now(at);
        }
        let Some(m) = self.mailboxes.get_mut(mailbox_id) else {
            return;
        };
        if m.envelopes.len() >= MAX_ENVELOPES_PER_MAILBOX
            || m.bytes.saturating_add(cost) > MAX_MAILBOX_BYTES
            || self.total_bytes.saturating_add(cost) > MAX_TOTAL_ENVELOPE_BYTES
        {
            return;
        }
        m.bytes += cost;
        self.total_bytes += cost;
        m.envelopes.push(env);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore_envelope_meta(
        &mut self,
        mailbox_id: &[u8],
        id: &[u8; 32],
        deposited_at: u64,
        expires_at: u64,
        write_at: u64,
        now: u64,
    ) {
        if expires_at <= deposited_at {
            return;
        }
        let cap = now.saturating_add(MAX_ENVELOPE_TTL_SECS);
        let expires_at = if write_at == 0 {
            // 旧形式(記録時刻なし): 再生時刻より後に期限があるものだけ適用する。
            if expires_at <= now {
                return;
            }
            expires_at.min(cap)
        } else {
            // 記録時刻を基準に検査する(時計の巻き戻しで write_at > now でも有効)。
            if expires_at <= write_at {
                return;
            }
            expires_at.min(cap)
        };
        if let Some(e) = self
            .mailboxes
            .get_mut(mailbox_id)
            .and_then(|m| m.envelopes.iter_mut().find(|e| &e.id == id))
        {
            e.deposited_at = deposited_at;
            e.expires_at = expires_at;
        }
    }

    pub(crate) fn restore_remove(&mut self, mailbox_id: &[u8], ids: &[[u8; 32]]) {
        let _ = self.remove_envelopes(mailbox_id, ids);
    }
}

fn budget_has_room(budget: &VerificationBudget, now: u64, burst: u32) -> bool {
    let window = now / VERIFICATION_WINDOW_SECS;
    budget.window_at != Some(window) || budget.used < burst
}

fn take_budget_permit(budget: &mut VerificationBudget, now: u64, burst: u32) -> bool {
    let window = now / VERIFICATION_WINDOW_SECS;
    if budget.window_at != Some(window) {
        budget.window_at = Some(window);
        budget.used = 0;
    }
    if budget.used >= burst {
        return false;
    }
    budget.used += 1;
    true
}

/// チャレンジの連番(先頭 8 バイト、ビッグエンディアン)。
fn challenge_serial(challenge: &[u8; 32]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&challenge[..8]);
    u64::from_be_bytes(b)
}

/// チャレンジの MAC(先頭 16 バイト)。
fn challenge_tag(key: &[u8; 32], serial: u64, nonce: &[u8], expiry: u64) -> [u8; 16] {
    let mut msg = Vec::with_capacity(48 + nonce.len());
    msg.extend_from_slice(b"kamelio-node-challenge-v2");
    msg.push(0);
    msg.extend_from_slice(&serial.to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&expiry.to_be_bytes());
    let full = kamelio_crypto::mac::hmac_sha256(key, &msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// 定数時間の比較。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    std::hint::black_box(acc) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn discovered_addresses_cannot_point_into_local_networks() {
        for bad in [
            "127.0.0.1:9393",
            "10.0.0.5:80",
            "192.168.1.1:80",
            "172.16.0.1:9393",
            "169.254.1.1:9393",
            "0.0.0.0:9393",
            "0.1.2.3:9393",
            "240.0.0.1:9393",
            "255.255.255.255:9393",
            "192.0.0.1:9393",
            "198.18.0.1:9393",
            "192.88.99.1:9393",
            "100.64.0.1:9393",
            "[::1]:9393",
            "[fe80::1]:9393",
            "[fd00::1]:9393",
            "[fec0::1]:9393",
            "[::ffff:127.0.0.1]:9393",
            "[::ffff:100.64.0.1]:9393",
            "[::ffff:224.0.0.1]:9393",
            "[::ffff:8.8.8.8]:9393",
            "[2001:db8::1]:9393",
            "[2002:7f00:1::]:9393",
            "[64:ff9b::7f00:1]:9393",
            "[100::1]:9393",
            "localhost:9393",
            "localhost.:9393",
            "printer.local:631",
            "127.1:22",
            "2130706433:80",
            "0x7f.1:80",
            "10.1:80",
            "router:80",
            "nas.lan:445",
            "db.internal:5432",
            "box.home.arpa:80",
            "localhost.localdomain:6379",
            "ip6-localhost:9393",
        ] {
            assert!(!routable_discovered_addr(bad), "{bad}");
        }
        for ok in [
            "8.8.8.8:9393",
            "node.example.com:9393",
            "[2001:4860::1]:9393",
            "[2606:4700:4700::1111]:9393",
            "cafe.be:9393",
            "deadbeef.example:9393",
        ] {
            assert!(routable_discovered_addr(ok), "{ok}");
        }
    }

    #[test]
    fn identical_reregistration_is_idempotent_and_excluded_peers_stay_out() {
        let mut node = MailboxNode::new();
        let caps = || Caps {
            read: [1; 32],
            ack: [2; 32],
            delete: [3; 32],
        };
        node.register(b"m", caps(), None, 1000).unwrap();
        // 同じ鍵なら証明なしで成功(やり直し)。違う鍵なら上書きの証明が要る。
        node.register(b"m", caps(), None, 1001).unwrap();
        let other = Caps {
            read: [9; 32],
            ack: [2; 32],
            delete: [3; 32],
        };
        assert!(node.register(b"m", other, None, 1002).is_err());
        // 除外したアドレスは、他から告知されてもピア表に入らない。
        node.exclude_peer("abc.example:9393");
        node.announce_peers(
            vec!["ABC.example:9393".to_string(), "x.example:1".to_string()],
            5,
        );
        assert!(!node
            .list_peers()
            .iter()
            .any(|a| a.eq_ignore_ascii_case("abc.example:9393")));
    }

    #[test]
    fn deleted_marker_cannot_be_placed_at_version_one() {
        let mut node = MailboxNode::new();
        let key = [7u8; 56];
        // 版 1 の印は拒否し、正当な投稿のキーを塞がせない。
        assert_eq!(
            node.put_object(
                4,
                &key,
                1,
                DELETED_MARKER.to_vec(),
                2000,
                1000,
                true,
            ),
            Err(DeliveryError::ProofInvalid)
        );
        node.put_object(4, &key, 1, b"post".to_vec(), 2000, 1000, true)
            .unwrap();
        assert_eq!(
            node.objects.get(4, &key, 1000).unwrap().1,
            b"post".to_vec()
        );
        // 著者の削除を確かめていない版 2 の印も拒否する。
        assert_eq!(
            node.put_object(
                4,
                &key,
                2,
                DELETED_MARKER.to_vec(),
                2000,
                1000,
                true,
            ),
            Err(DeliveryError::ProofInvalid)
        );
        // 更新前のノードに置かれていた版 1 の印は、正規のものとは限らないので
        // 著者の削除を確かめずに版 2 へ延長させない。
        let legacy_key = [8u8; 56];
        node.objects
            .put(4, &legacy_key, 1, DELETED_MARKER.to_vec(), 2000, 1000)
            .unwrap();
        assert_eq!(
            node.put_object(
                4,
                &legacy_key,
                2,
                DELETED_MARKER.to_vec(),
                3000,
                1000,
                true,
            ),
            Err(DeliveryError::ProofInvalid)
        );
        // 正規の版 2 の印(著者の削除を確かめたもの)の再 put は期限だけ延長する。
        let legit_key = [9u8; 56];
        node.objects
            .put(4, &legit_key, 2, DELETED_MARKER.to_vec(), 2000, 1000)
            .unwrap();
        node.put_object(
            4,
            &legit_key,
            2,
            DELETED_MARKER.to_vec(),
            3000,
            1000,
            true,
        )
        .unwrap();
        assert_eq!(
            node.objects.get(4, &legit_key, 1000).unwrap(),
            (2, DELETED_MARKER.to_vec())
        );
        assert_eq!(
            node.objects.stored(4, &legit_key).unwrap().expires_at,
            3000
        );
        // 更新前のノードに置かれていた版 1 の印でも、著者の削除を確かめられれば
        // 版 2 に正規化して受け付ける(版 1 のままでは「みんなの投稿」の版 1 判定や
        // 再起動後の索引から外れない)。
        let mut target_key = Vec::new();
        target_key.extend_from_slice(&[5u8; 32]);
        target_key.extend_from_slice(&[6u8; 16]);
        target_key.extend_from_slice(&1u64.to_be_bytes());
        let target_ref = format!("{}.{}.1.{}", "05".repeat(32), "06".repeat(16), "01".repeat(32));
        let tomb_post = kamelio_core::objects::PublicPost {
            post_id: [2u8; 32],
            author_id: [5u8; 32],
            device_id: [6u8; 16],
            device_sequence: 5,
            previous_hash: [0u8; 32],
            created_at: 1000,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: vec![format!("dl:{target_ref}")],
            revision: 1,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        node.reactions.apply(&[3u8; 56], &tomb_post);
        node.objects
            .put(4, &target_key, 1, DELETED_MARKER.to_vec(), 2000, 1000)
            .unwrap();
        node.put_object(
            4,
            &target_key,
            2,
            DELETED_MARKER.to_vec(),
            3000,
            1000,
            true,
        )
        .unwrap();
        assert_eq!(
            node.objects.get(4, &target_key, 1000).unwrap(),
            (2, DELETED_MARKER.to_vec())
        );
        assert_eq!(
            node.objects.stored(4, &target_key).unwrap().expires_at,
            3000
        );
    }

    fn hex_str(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn signed_post_for(
        acc: &kamelio_core::account::Account,
        seq: u64,
        post_id: [u8; 32],
        at: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let p = kamelio_core::objects::PublicPost {
            post_id,
            author_id: acc.account_id(),
            device_id: acc.device().device_id(),
            device_sequence: seq,
            previous_hash: [0u8; 32],
            created_at: at,
            visibility: "public".into(),
            content: format!("post {seq}"),
            attachment_refs: Vec::new(),
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let bytes =
            kamelio_core::objects::SignedObject::sign(p, acc.device().signing_key())
                .unwrap()
                .encode_envelope()
                .unwrap();
        let mut key = acc.account_id().to_vec();
        key.extend_from_slice(&acc.device().device_id());
        key.extend_from_slice(&seq.to_be_bytes());
        (key, bytes)
    }

    fn post_ref_for(
        acc: &kamelio_core::account::Account,
        seq: u64,
        post_id: [u8; 32],
    ) -> String {
        format!(
            "{}.{}.{}.{}",
            hex_str(&acc.account_id()),
            hex_str(&acc.device().device_id()),
            seq,
            hex_str(&post_id)
        )
    }

    fn deletion_post(
        acc: &kamelio_core::account::Account,
        seq: u64,
        target_ref: String,
    ) -> (Vec<u8>, kamelio_core::objects::PublicPost) {
        let p = kamelio_core::objects::PublicPost {
            post_id: [0xEE; 32],
            author_id: acc.account_id(),
            device_id: acc.device().device_id(),
            device_sequence: seq,
            previous_hash: [0u8; 32],
            created_at: 1000,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: vec![format!("dl:{target_ref}")],
            revision: 1,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let mut key = acc.account_id().to_vec();
        key.extend_from_slice(&acc.device().device_id());
        key.extend_from_slice(&seq.to_be_bytes());
        (key, p)
    }

    #[test]
    fn marker_uses_cached_identity_and_mirrored_deletion_authorizes() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let post_id = [0x11; 32];
        let (mirror_key, post_bytes) = signed_post_for(&acc, 7, post_id, now);
        node.put_object(4, &mirror_key, 1, post_bytes, exp, now, true)
            .unwrap();
        let base_decodes = node.post_identity_cache.decodes;
        // 著者の削除を確かめていない印は拒否。同一性は初回だけデコードしてキャッシュする。
        assert_eq!(
            node.put_object(4, &mirror_key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        );
        assert_eq!(node.post_identity_cache.decodes, base_decodes + 1);
        for _ in 0..5 {
            assert_eq!(
                node.put_object(4, &mirror_key, 2, DELETED_MARKER.to_vec(), exp, now, true),
                Err(DeliveryError::ProofInvalid)
            );
        }
        assert_eq!(
            node.post_identity_cache.decodes,
            base_decodes + 1,
            "repeated marker rejections must use the cached identity"
        );
        // 削除の参照が別の保存位置(seq 5)を指していても、同一性が一致すれば
        // ミラーされた本物の投稿(seq 7)の印を許可する。
        let (tomb_key, tomb) =
            deletion_post(&acc, 5, post_ref_for(&acc, 5, post_id));
        node.reactions.apply(&tomb_key, &tomb);
        node.put_object(4, &mirror_key, 2, DELETED_MARKER.to_vec(), exp, now, true)
            .unwrap();
        assert_eq!(
            node.objects.get(4, &mirror_key, now).unwrap(),
            (2, DELETED_MARKER.to_vec())
        );
        // 同じ保存位置キー(seq 6)でも、保管中の別投稿の同一性が削除対象と違うなら
        // 旧保存位置キーのフォールバックで通してはいけない。
        let (other_key, other_bytes) = signed_post_for(&acc, 6, [0x22; 32], now);
        node.put_object(4, &other_key, 1, other_bytes, exp, now, true)
            .unwrap();
        let (tomb2_key, tomb2) = deletion_post(&acc, 6, post_ref_for(&acc, 6, post_id));
        node.reactions.apply(&tomb2_key, &tomb2);
        assert_eq!(
            node.put_object(4, &other_key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        );
    }

    #[test]
    fn reaction_counts_zero_for_quarantined_and_post_id_denied_and_cached() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let target_id = [0x33; 32];
        let (target_key, target_bytes) = signed_post_for(&acc, 1, target_id, now);
        node.put_object(4, &target_key, 1, target_bytes, exp, now, true)
            .unwrap();
        // 反応を書いた投稿(生存確認用に保管だけする)。
        let source_key = {
            let mut k = [0x55u8; 32].to_vec();
            k.extend_from_slice(&[0x66u8; 16]);
            k.extend_from_slice(&1u64.to_be_bytes());
            k
        };
        node.objects
            .put(4, &source_key, 1, b"source".to_vec(), exp, now)
            .unwrap();
        let target_ref = post_ref_for(&acc, 1, target_id);
        let reaction_post = kamelio_core::objects::PublicPost {
            post_id: [0x77; 32],
            author_id: [0x55; 32],
            device_id: [0x66; 16],
            device_sequence: 1,
            previous_hash: [0u8; 32],
            created_at: now,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: vec![format!("lk:{target_ref}")],
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        node.reactions.apply(&source_key, &reaction_post);
        let expected = crate::reactions::pack(1, 0, 0);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            expected
        );
        let decodes = node.post_identity_cache.decodes;
        // 2 回目はキャッシュヒットでデコードしない。
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            expected
        );
        assert_eq!(node.post_identity_cache.decodes, decodes);
        // 隔離中(配信拒否)の対象は 0。旧実装は stored() が隔離を隠して
        // 生キーのフォールバックで非 0 を返していた。
        node.objects.restore_quarantine(4, &target_key, true);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            0
        );
        assert_eq!(node.post_identity_cache.decodes, decodes);
        node.objects.restore_quarantine(4, &target_key, false);
        // 無関係な投稿 ID が拒否されていても、生存確認の反応元デコードはキャッシュされ
        // 2 回目以降は増えない。
        node.denied_post_ids.insert([0x99; 32]);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            expected
        );
        let after_source_decode = node.post_identity_cache.decodes;
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            expected
        );
        assert_eq!(node.post_identity_cache.decodes, after_source_decode);
        node.denied_post_ids.clear();
        // 投稿 ID で拒否された対象も、隔離されていない状態で 0。
        node.denied_post_ids.insert(target_id);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            0
        );
        node.denied_post_ids.clear();
        // 公開 API からの投稿 ID 拒否は隔離も伴うが、どちらでも 0 になる。
        let _ = node.set_denied_objects(Vec::new(), vec![target_id], now);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&target_key), now)[0].1,
            0
        );
    }

    #[test]
    fn reaction_counts_zero_for_swept_target_and_unknown_identity() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let target_exp = 2000;
        let source_exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let add = |node: &mut MailboxNode, seq: u64, target_id: [u8; 32], store_target: bool| {
            let (target_key, target_bytes) = signed_post_for(&acc, seq, target_id, now);
            if store_target {
                node.put_object(4, &target_key, 1, target_bytes, target_exp, now, true)
                    .unwrap();
            }
            let mut source_key = [0x55u8; 32].to_vec();
            source_key.extend_from_slice(&[0x66u8; 16]);
            source_key.extend_from_slice(&(100 + seq).to_be_bytes());
            node.objects
                .put(4, &source_key, 1, b"source".to_vec(), source_exp, now)
                .unwrap();
            let reaction_post = kamelio_core::objects::PublicPost {
                post_id: [seq as u8; 32],
                author_id: [0x55; 32],
                device_id: [0x66; 16],
                device_sequence: 100 + seq,
                previous_hash: [0u8; 32],
                created_at: now,
                visibility: "public".into(),
                content: String::new(),
                attachment_refs: vec![format!("lk:{}", post_ref_for(&acc, seq, target_id))],
                revision: 0,
                cw: None,
                poll: None,
                extra_fields: Vec::new(),
            };
            node.reactions.apply(&source_key, &reaction_post);
            target_key
        };
        let expected = crate::reactions::pack(1, 0, 0);

        // 保管していた対象が期限切れで掃除された後は、旧写像が残っていても 0。
        let swept_key = add(&mut node, 1, [0x71; 32], true);
        let mut swept_identity = acc.account_id().to_vec();
        swept_identity.extend_from_slice(&acc.device().device_id());
        swept_identity.extend_from_slice(&[0x71; 32]);
        for k in [&swept_key, &swept_identity] {
            assert_eq!(
                node.reaction_counts(std::slice::from_ref(k), now)[0].1,
                expected
            );
        }
        // 対象だけを期限切れで掃除する(反応元の投稿は期限内のまま)。
        node.objects.purge_expired_now(target_exp);
        assert!(node.objects.stored_raw(4, &swept_key).is_none());
        for k in [&swept_key, &swept_identity] {
            assert_eq!(
                node.reaction_counts(std::slice::from_ref(k), target_exp)[0].1,
                0,
                "vanished target must count as zero"
            );
        }

        // 一度も保管されていない同一性(未知の対象)への反応は 0。
        let unknown_key = add(&mut node, 2, [0x72; 32], false);
        let mut unknown_identity = acc.account_id().to_vec();
        unknown_identity.extend_from_slice(&acc.device().device_id());
        unknown_identity.extend_from_slice(&[0x72; 32]);
        for k in [&unknown_key, &unknown_identity] {
            assert_eq!(
                node.reaction_counts(std::slice::from_ref(k), now)[0].1,
                0,
                "unknown identity/target must count as zero"
            );
        }
    }

    #[test]
    fn quarantined_marker_replacement_and_extension_survive_restart() {
        let dir = std::env::temp_dir().join(format!(
            "kamelio-node-marker-journal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.journal");
        let now = 12_000_000;
        let exp = now + 3600;
        let ext = exp + 3600;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let post_id = [0x42u8; 32];
        let (key, post_bytes) = signed_post_for(&acc, 0, post_id, now);
        let (tomb_key, tomb_post) = deletion_post(&acc, 1, post_ref_for(&acc, 0, post_id));
        {
            let mut node = crate::journal::open_node(&path, now).unwrap();
            node.put_object(4, &key, 1, post_bytes, exp, now, true)
                .unwrap();
            node.reactions.apply(&tomb_key, &tomb_post);
            let _ = node.set_denied_objects(Vec::new(), vec![post_id], now);
            assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
            // 隔離中の投稿を削除の印に置き換え、さらに期限を延長する。
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now + 1, true)
                .unwrap();
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), ext, now + 2, true)
                .unwrap();
            let s = node.objects.stored_raw(4, &key).unwrap();
            assert_eq!(s.version, 2);
            assert_eq!(s.expires_at, ext);
            assert!(s.quarantined);
        }
        {
            // 再起動: 印・延長・隔離が残り、元の版 1 投稿は戻らない。
            let mut node = crate::journal::open_node(&path, now + 3).unwrap();
            let s = node.objects.stored_raw(4, &key).unwrap();
            assert_eq!(s.version, 2);
            assert_eq!(s.object, DELETED_MARKER.to_vec());
            assert_eq!(s.expires_at, ext);
            assert!(s.quarantined);
            assert!(node.objects.get(4, &key, now + 3).is_none());
            assert!(node
                .list_objects(4, &key[..32], None, now + 3, 64)
                .is_empty());
            // 再起動後に post_id 拒否を再適用しても、保存した同一性で隔離は維持される。
            let _ = node.set_denied_objects(Vec::new(), vec![post_id], now + 4);
            assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
            // 拒否解除で印が配信へ戻る(元の版 1 投稿ではなく版 2 の印)。
            let _ = node.set_denied_objects(Vec::new(), Vec::new(), now + 5);
            let s = node.objects.stored_raw(4, &key).unwrap();
            assert!(!s.quarantined);
            assert_eq!(s.version, 2);
            assert_eq!(s.object, DELETED_MARKER.to_vec());
            assert_eq!(s.expires_at, ext);
            node.force_compact_for_test().unwrap();
        }
        // 圧縮後も状態が保たれ、古い版 1 投稿は復活しない。
        let mut node = crate::journal::open_node(&path, now + 6).unwrap();
        let s = node.objects.stored_raw(4, &key).unwrap();
        assert!(!s.quarantined);
        assert_eq!(s.version, 2);
        assert_eq!(s.object, DELETED_MARKER.to_vec());
        assert_eq!(s.expires_at, ext);
        assert_eq!(
            node.objects.get(4, &key, now + 6).unwrap(),
            (2, DELETED_MARKER.to_vec())
        );
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_marker_keeps_quarantine_while_any_deny_active() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let key = [0x77u8; 56];
        node.objects
            .put(4, &key, 2, DELETED_MARKER.to_vec(), 100_000, now)
            .unwrap();
        node.objects.restore_quarantine(4, &key, true);
        assert!(node.post_identities.identity_for_key(&key).is_none());
        // 有効な拒否(別の post_id)がある間は、同一性の分からない印の隔離を解除しない。
        let _ = node.set_denied_objects(Vec::new(), vec![[0x99; 32]], now);
        assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
        // キー接頭辞の拒否だけがある間も同様。
        let _ = node.set_denied_objects(vec![[0x88; 32].to_vec()], Vec::new(), now);
        assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
        // 拒否がすべて外れれば配信へ戻す。
        let _ = node.set_denied_objects(Vec::new(), Vec::new(), now);
        assert!(!node.objects.stored_raw(4, &key).unwrap().quarantined);
    }

    #[test]
    fn denied_prefixes_quarantine_and_restore_objects() {
        let mut node = MailboxNode::new();
        let acct = [5u8; 32];
        let mut post = acct.to_vec();
        post.extend_from_slice(&[0u8; 24]);
        node.put_object(4, &post, 1, b"p".to_vec(), 2000, 1000, true)
            .unwrap();
        node.put_object(1, &acct, 1, b"profile".to_vec(), 2000, 1000, false)
            .unwrap();
        node.put_object(1, &[6u8; 32], 1, b"other".to_vec(), 2000, 1000, false)
            .unwrap();
        let _restored = node.set_denied_prefixes(vec![acct.to_vec()], 1000);
        // 配信には出ないが TTL 内では保管したまま。以後の公開は拒否される。
        assert!(node.objects.get(4, &post, 1001).is_none());
        assert!(node.objects.get(1, &acct, 1001).is_none());
        assert!(node.objects.get(1, &[6u8; 32], 1001).is_some());
        assert_eq!(node.objects.len(), 3);
        assert_eq!(
            node.put_object(4, &post, 1, b"p".to_vec(), 2000, 1000, true),
            Err(DeliveryError::Denied)
        );
        assert!(node.is_denied(&post));
        // 拒否を外せば期限内のものは配信へ戻る。期限切れは通常どおり落ちる。
        let _restored = node.set_denied_prefixes(Vec::new(), 1001);
        assert_eq!(node.objects.get(4, &post, 1001).unwrap().1, b"p".to_vec());
        assert_eq!(
            node.objects.get(1, &acct, 1001).unwrap().1,
            b"profile".to_vec()
        );
        assert!(node.objects.get(4, &post, 2001).is_none());
        assert!(node.objects.get(1, &acct, 2001).is_none());
        assert!(node.objects.get(1, &[6u8; 32], 2001).is_none());
        assert_eq!(node.objects.len(), 0);
    }

    #[test]
    fn registration_pow_is_required_only_for_new_mailboxes_when_enabled() {
        let mut node = MailboxNode::new();
        let caps = || Caps {
            read: [1; 32],
            ack: [2; 32],
            delete: [3; 32],
        };
        node.set_register_pow_bits(10);
        assert_eq!(
            node.register_with_pow(b"m", caps(), None, None, 1000),
            Err(DeliveryError::PowRequired(10))
        );
        let (ch, exp) = node.issue_challenge(1000);
        let nonce = crate::pow::solve(b"m", &ch, exp, 10).unwrap();
        // 別の ID 向けの証明は通らない。
        assert!(
            node.register_with_pow(b"x", caps(), None, Some((&ch, exp, nonce)), 1000)
                .is_err()
                || crate::pow::verify(b"x", &ch, exp, nonce, 10)
        );
        node.register_with_pow(b"m", caps(), None, Some((&ch, exp, nonce)), 1000)
            .unwrap();
        // 既存メールボックスの(同じ鍵での)再登録には不要。
        node.register_with_pow(b"m", caps(), None, None, 1001)
            .unwrap();
        // 無効(0)なら従来どおり。
        node.set_register_pow_bits(0);
        node.register_with_pow(b"n", caps(), None, None, 1002)
            .unwrap();
    }

    #[test]
    fn peer_table_bounds_and_validation() {
        let mut node = MailboxNode::new();
        // 形式検査
        assert!(valid_node_addr("node1.example.com:9000"));
        assert!(valid_node_addr("[::1]:9393"));
        assert!(valid_node_addr("x.onion:9393"));
        assert!(!routable_discovered_addr("x.onion:9393"));
        assert!(!routable_discovered_addr("x.onion.:9393"));
        assert!(!routable_discovered_addr("X.ONION.:9393"));
        assert!(!routable_discovered_addr("[x.onion]:9393"));
        assert!(!valid_node_addr("no-port"));
        assert!(!valid_node_addr("has space:9000"));
        assert!(!valid_node_addr("a:notaport"));
        assert!(!valid_node_addr(":9393"));
        assert!(!valid_node_addr(""));
        // 告知されたものは確かめるまで一覧に載らない。
        node.announce_peers(
            vec!["a.example.com:1".to_string(), "b.example.com:2".to_string()],
            100,
        );
        assert!(node.list_peers().is_empty());
        node.peer_reachable("a.example.com:1", 101);
        node.peer_reachable("b.example.com:2", 102);
        assert_eq!(
            node.list_peers(),
            vec!["b.example.com:2".to_string(), "a.example.com:1".to_string()]
        );
        // 不正なもの・手元のネットワークを指すものは入らない
        node.announce_peers(
            vec![
                "garbage".to_string(),
                "127.0.0.1:9393".to_string(),
                "10.0.0.1:22".to_string(),
            ],
            100,
        );
        assert_eq!(node.gossip_targets(10, 10, |_| true).1.len(), 0);
        // 1 回の告知で新しく保留に入るのは MAX_NEW_PER_ANNOUNCE 件まで、保留全体は
        // MAX_UNVERIFIED_PEERS 件まで。偽のアドレスを流し続けても確かめたものは押し出されない。
        let v: Vec<String> = (0..MAX_ANNOUNCE_BATCH)
            .map(|i| format!("x{i}.example.com:9000"))
            .collect();
        node.announce_peers(v, 200);
        assert_eq!(
            node.gossip_targets(0, 1000, |_| true).1.len(),
            MAX_NEW_PER_ANNOUNCE
        );
        for batch in 0..(MAX_PEERS / MAX_NEW_PER_ANNOUNCE + 4) {
            let v: Vec<String> = (0..MAX_NEW_PER_ANNOUNCE)
                .map(|i| format!("n{batch}x{i}.example.com:9000"))
                .collect();
            node.announce_peers(v, 300);
        }
        assert_eq!(
            node.gossip_targets(0, 10_000, |_| true).1.len(),
            MAX_UNVERIFIED_PEERS
        );
        assert_eq!(node.list_peers().len(), 2);
        // 未確認は 2 回、確認済みは続けて 6 回つながらなければ外す。運用者の指定は外さない。
        node.add_trusted_peers(vec!["seed.example.com:1".to_string()], 400);
        for _ in 0..PEER_FAILS_VERIFIED {
            node.peer_unreachable("a.example.com:1", 400);
            node.peer_unreachable("seed.example.com:1", 400);
        }
        assert!(!node.list_peers().contains(&"a.example.com:1".to_string()));
        assert!(node
            .list_peers()
            .contains(&"seed.example.com:1".to_string()));
        let pending = node.gossip_targets(0, 1, |_| true).1[0].clone();
        node.peer_unreachable(&pending, 400);
        node.peer_unreachable(&pending, 400);
        assert!(!node
            .gossip_targets(0, 10_000, |_| true)
            .1
            .contains(&pending));
        // 外したものは、しばらく告知し直されても受け付けない(任意のホストへ接続を繰り返させない)。
        node.announce_peers(vec![pending.clone()], 401);
        assert!(!node
            .gossip_targets(0, 10_000, |_| true)
            .1
            .contains(&pending));
        node.announce_peers(vec![pending.clone()], 400 + REJECTED_PEER_TTL_SECS);
        assert!(node
            .gossip_targets(0, 10_000, |_| true)
            .1
            .contains(&pending));
        // 確かめたものは確かめた時刻の古い順に巡回する。接続しないものは枠に数えない。
        assert_eq!(
            node.gossip_targets(1, 0, |_| true).0,
            vec!["b.example.com:2".to_string()]
        );
        assert_eq!(
            node.gossip_targets(1, 0, |a| a != "b.example.com:2").0,
            vec!["seed.example.com:1".to_string()]
        );
        // 除去
        node.remove_peer("b.example.com:2");
        assert!(!node.list_peers().contains(&"b.example.com:2".to_string()));
    }

    #[test]
    fn onion_peers_are_not_stored_listed_or_gossiped() {
        let mut node = MailboxNode::new();
        node.announce_peers(
            vec![
                "abcdef.onion:9393".to_string(),
                "trailing.onion.:9393".to_string(),
                "c.example.com:1".to_string(),
            ],
            10,
        );
        // 告知で onion は保留にも入れない(末尾ドット付きも含む)。
        assert!(!node.gossip_targets(0, 100, |_| true).1.iter().any(|a| a.contains(".onion")));
        // 運用者の指定や確認済みとして登録しても、一覧とゴシップ対象からは外す。
        node.add_trusted_peers(vec!["trusted.onion:9393".to_string()], 10);
        node.add_trusted_peers(vec!["trusted.onion.:9393".to_string()], 10);
        node.peer_reachable("reachable.onion:9393", 11);
        node.peer_reachable("reachable.onion.:9393", 11);
        node.peer_reachable("c.example.com:1", 11);
        assert_eq!(node.list_peers(), vec!["c.example.com:1".to_string()]);
        assert!(node.gossip_targets(100, 100, |_| true).0.iter().all(|a| !a.contains(".onion")));
        assert!(node.gossip_targets(100, 100, |_| true).1.iter().all(|a| !a.contains(".onion")));
    }

    use super::*;

    fn setup() -> (MailboxNode, Vec<u8>, [u8; 32]) {
        let mut node = MailboxNode::new();
        let master = [7u8; 32];
        let mbox = b"mbox-1".to_vec();
        let caps = Caps {
            read: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Read).unwrap(),
            ack: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Ack).unwrap(),
            delete: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete)
                .unwrap(),
        };
        node.register(&mbox, caps, None, 1000).unwrap();
        (node, mbox, master)
    }

    fn prove_for(
        master: &[u8; 32],
        mbox: &[u8],
        req: ProofRequest<'_>,
        ch: &[u8; 32],
        exp: u64,
    ) -> [u8; HMAC_LEN] {
        let cap = mailbox::derive_capability(master, b"node-1", mbox, req.capability()).unwrap();
        mailbox::prove(&cap, mbox, &req, ch, exp)
    }

    fn overwrite_req(c: &Caps) -> ProofRequest<'_> {
        ProofRequest::RegisterOverwrite {
            read: &c.read,
            ack: &c.ack,
            delete: &c.delete,
        }
    }

    #[test]
    fn deposit_fetch_ack_flow() {
        let (mut node, mbox, master) = setup();
        let id = node
            .deposit(&mbox, b"ciphertext".to_vec(), 1000, 2000)
            .unwrap();

        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        let envs = node.fetch(&mbox, &ch, exp, &proof, 1001).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].id, id);
        // 取得しても消えない(§7.3)。
        let (ch2, exp2) = node.issue_challenge(1002);
        let proof2 = prove_for(&master, &mbox, ProofRequest::Read, &ch2, exp2);
        assert_eq!(
            node.fetch(&mbox, &ch2, exp2, &proof2, 1002).unwrap().len(),
            1
        );

        // Ack で削除される。
        let (ch3, exp3) = node.issue_challenge(1003);
        let proof3 = prove_for(&master, &mbox, ProofRequest::Ack(&[id]), &ch3, exp3);
        assert_eq!(
            node.ack(&mbox, &[id], &ch3, exp3, &proof3, 1003).unwrap(),
            1
        );
        let (ch4, exp4) = node.issue_challenge(1004);
        let proof4 = prove_for(&master, &mbox, ProofRequest::Read, &ch4, exp4);
        assert!(node
            .fetch(&mbox, &ch4, exp4, &proof4, 1004)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn wrong_proof_rejected() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"x".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        // read の証明は正しい操作で作る必要がある。delete 用鍵の証明で read はできない。
        let delete_cap =
            mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete).unwrap();
        let bad = mailbox::prove(&delete_cap, &mbox, &ProofRequest::Delete(&[]), &ch, exp);
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &bad, 1000),
            Err(DeliveryError::ProofInvalid)
        ));
    }

    #[test]
    fn challenge_single_use() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"x".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        node.fetch(&mbox, &ch, exp, &proof, 1000).unwrap();
        // 同じチャレンジの再利用はリプレイとして拒否(§18.4)。
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &proof, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
    }

    #[test]
    fn failed_proof_is_rejected_and_not_recorded() {
        // 証明(HMAC-SHA-256)の総当たりは不可能なので、失敗した試行は記録しない
        // (第三者が使用済み記録を増やせないようにする)。成功後は再使用不可。
        let (mut node, mbox, master) = setup();
        let (ch, exp) = node.issue_challenge(1000);
        let mut bad = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        bad[0] ^= 1;
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &bad, 1000),
            Err(DeliveryError::ProofInvalid)
        ));
        let good = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        assert!(node.fetch(&mbox, &ch, exp, &good, 1000).is_ok());
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &good, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
    }

    #[test]
    fn expiry_enforced() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"x".to_vec(), 1000, 1500).unwrap();
        let (ch, exp) = node.issue_challenge(1600);
        let proof = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        // 期限切れのエンベロープは返さない。
        assert!(node
            .fetch(&mbox, &ch, exp, &proof, 1601)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn delete_op_for_revoke() {
        let (mut node, mbox, master) = setup();
        let id = node
            .deposit(&mbox, b"to-revoke".to_vec(), 1000, 2000)
            .unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Delete(&[id]), &ch, exp);
        assert_eq!(
            node.delete(&mbox, &[id], &ch, exp, &proof, 1000).unwrap(),
            1
        );
    }

    #[test]
    fn duplicate_deposit_deduped() {
        let (mut node, mbox, _) = setup();
        node.deposit(&mbox, b"same".to_vec(), 1000, 2000).unwrap();
        node.deposit(&mbox, b"same".to_vec(), 1001, 2000).unwrap();
        let m = node.mailboxes.get(&mbox).unwrap();
        assert_eq!(m.envelopes.len(), 1);
    }

    #[test]
    fn capacity_enforced() {
        let (mut node, mbox, _) = setup();
        let big = vec![0u8; MAX_BLOB_LEN + 1];
        assert!(matches!(
            node.deposit(&mbox, big, 1000, 2000),
            Err(DeliveryError::CapacityExceeded)
        ));
    }

    #[test]
    fn fetch_response_is_paged_within_frame_budget() {
        // 1 MiB 級の blob を複数預けても、1 回の応答は予算内に収まる
        // (以前は全件を返し、2 MiB のフレーム上限を超えて取得不能になった)。
        let (mut node, mbox, master) = setup();
        for i in 0..4u8 {
            let mut blob = vec![i; MAX_BLOB_LEN];
            blob[0] = i;
            node.deposit(&mbox, blob, 1000, 2000).unwrap();
        }
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        let page = node.fetch(&mbox, &ch, exp, &proof, 1000).unwrap();
        let bytes: usize = page
            .iter()
            .map(|e| e.blob.len() + FETCH_ENTRY_OVERHEAD)
            .sum();
        assert_eq!(page.len(), 1, "only one 1 MiB envelope fits the budget");
        assert!(bytes <= MAX_FETCH_BYTES);
        // 受領確認すると次のページが返る(進行が保証される)。
        let ids: Vec<[u8; 32]> = page.iter().map(|e| e.id).collect();
        let (ch2, exp2) = node.issue_challenge(1000);
        let ack = prove_for(&master, &mbox, ProofRequest::Ack(&ids), &ch2, exp2);
        node.ack(&mbox, &ids, &ch2, exp2, &ack, 1000).unwrap();
        let (ch3, exp3) = node.issue_challenge(1000);
        let proof3 = prove_for(&master, &mbox, ProofRequest::Read, &ch3, exp3);
        let page2 = node.fetch(&mbox, &ch3, exp3, &proof3, 1000).unwrap();
        assert_eq!(page2.len(), 1);
        assert_ne!(page2[0].id, page[0].id);
    }

    #[test]
    fn small_envelopes_fill_page_in_order() {
        let (mut node, mbox, master) = setup();
        let mut ids = Vec::new();
        for i in 0..10u32 {
            ids.push(
                node.deposit(&mbox, i.to_be_bytes().to_vec(), 1000, 2000)
                    .unwrap(),
            );
        }
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        let page = node.fetch(&mbox, &ch, exp, &proof, 1000).unwrap();
        let got: Vec<[u8; 32]> = page.iter().map(|e| e.id).collect();
        assert_eq!(got, ids, "small envelopes all fit, oldest first");
    }

    #[test]
    fn envelope_expiry_is_capped() {
        // 遠未来の期限は MAX_ENVELOPE_TTL_SECS に丸められ、恒久占有できない。
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"junk".to_vec(), 1000, u64::MAX)
            .unwrap();
        let later = 1000 + MAX_ENVELOPE_TTL_SECS;
        let (ch, exp) = node.issue_challenge(later);
        let proof = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        assert!(node
            .fetch(&mbox, &ch, exp, &proof, later)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn mailbox_byte_quota_enforced_and_released() {
        let (mut node, mbox, master) = setup();
        let per = MAX_BLOB_LEN;
        let fit = MAX_MAILBOX_BYTES / (per + ENVELOPE_OVERHEAD);
        let mut ids = Vec::new();
        for i in 0..fit {
            let mut blob = vec![0u8; per];
            blob[..8].copy_from_slice(&(i as u64).to_be_bytes());
            ids.push(node.deposit(&mbox, blob, 1000, 2000).unwrap());
        }
        let mut over = vec![1u8; per];
        over[0] = 0xff;
        assert!(matches!(
            node.deposit(&mbox, over.clone(), 1000, 2000),
            Err(DeliveryError::CapacityExceeded)
        ));
        assert_eq!(node.total_bytes, fit * (per + ENVELOPE_OVERHEAD));
        // 受領確認で容量が解放され、全体計上も減る。
        let (ch, exp) = node.issue_challenge(1000);
        let ack = prove_for(&master, &mbox, ProofRequest::Ack(&ids[..1]), &ch, exp);
        node.ack(&mbox, &ids[..1], &ch, exp, &ack, 1000).unwrap();
        assert_eq!(node.total_bytes, (fit - 1) * (per + ENVELOPE_OVERHEAD));
        node.deposit(&mbox, over, 1000, 2000).unwrap();
    }

    #[test]
    fn tiny_envelopes_are_charged_overhead() {
        // 極小 blob でも 1 件ごとにオーバーヘッドが計上され、件数 × 構造体の
        // 実メモリが計上をすり抜けない。
        let (mut node, mbox, _) = setup();
        for i in 0..100u32 {
            node.deposit(&mbox, i.to_be_bytes()[2..].to_vec(), 1000, 2000)
                .unwrap();
        }
        assert_eq!(node.total_bytes, 100 * (2 + ENVELOPE_OVERHEAD));
        // 上限 = 件数 1024 か計上バイトの早い方。
        const { assert!(MAX_MAILBOX_BYTES / (2 + ENVELOPE_OVERHEAD) >= MAX_ENVELOPES_PER_MAILBOX) };
    }

    #[test]
    fn oversized_id_list_rejected() {
        let (mut node, mbox, master) = setup();
        let ids = vec![[0u8; 32]; MAX_IDS_PER_REQUEST + 1];
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Ack(&ids), &ch, exp);
        assert!(matches!(
            node.ack(&mbox, &ids, &ch, exp, &proof, 1000),
            Err(DeliveryError::CapacityExceeded)
        ));
    }

    #[test]
    fn mailbox_count_capped() {
        let mut node = MailboxNode::new();
        let caps = Caps {
            read: [1; 32],
            ack: [2; 32],
            delete: [3; 32],
        };
        for i in 0..MAX_MAILBOXES as u64 {
            node.register(&i.to_be_bytes(), caps.clone(), None, 1000)
                .unwrap();
        }
        assert!(matches!(
            node.register(b"one-more", caps.clone(), None, 1000),
            Err(DeliveryError::CapacityExceeded)
        ));
        // 登録済み ID は時間が経っても回収されない(回収すると公開 ID が
        // 第三者の新規登録に開放され乗っ取られる)。
        assert!(matches!(
            node.register(b"one-more", caps, None, 1000 + 365 * 24 * 3600),
            Err(DeliveryError::CapacityExceeded)
        ));
    }

    #[test]
    fn challenge_flood_does_not_invalidate_legit_challenge() {
        // 無認証の大量発行でも、正規の未使用チャレンジは失効しない(保存しないため)。
        let (mut node, mbox, master) = setup();
        let (ch, exp) = node.issue_challenge(1000);
        for _ in 0..100_000 {
            node.issue_challenge(1000);
        }
        let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        assert!(node.fetch(&mbox, &ch, exp, &p, 1001).is_ok());
    }

    #[test]
    fn register_overwrite_requires_proof() {
        let (mut node, mbox, master) = setup();
        // 証明なしの上書きは乗っ取りとして拒否。
        let evil = Caps {
            read: [9; 32],
            ack: [9; 32],
            delete: [9; 32],
        };
        assert!(matches!(
            node.register(&mbox, evil.clone(), None, 1000),
            Err(DeliveryError::ProofInvalid)
        ));
        // 誤った証明でも拒否。
        let (ch, exp) = node.issue_challenge(1000);
        let wrong_cap = [0u8; 32];
        let bad_proof = mailbox::prove(&wrong_cap, &mbox, &overwrite_req(&evil), &ch, exp);
        assert!(matches!(
            node.register(&mbox, evil.clone(), Some((&ch, exp, &bad_proof)), 1000),
            Err(DeliveryError::ProofInvalid)
        ));
        // 正しい旧 delete 鍵の証明があれば上書きできる。
        let (ch2, exp2) = node.issue_challenge(1000);
        let delete_cap =
            mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete).unwrap();
        let good_proof = mailbox::prove(&delete_cap, &mbox, &overwrite_req(&evil), &ch2, exp2);
        node.register(&mbox, evil, Some((&ch2, exp2, &good_proof)), 1000)
            .unwrap();
    }

    #[test]
    fn overwrite_with_substituted_caps_rejected() {
        // 経路上の攻撃者が正規の上書き登録要求の新ケイパビリティを差し替えても、
        // 証明が新ケイパビリティに束縛されているため拒否される。
        let (mut node, mbox, master) = setup();
        let mine = Caps {
            read: [1; 32],
            ack: [2; 32],
            delete: [3; 32],
        };
        let evil = Caps {
            read: [9; 32],
            ack: [9; 32],
            delete: [9; 32],
        };
        let (ch, exp) = node.issue_challenge(1000);
        let delete_cap =
            mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete).unwrap();
        let proof = mailbox::prove(&delete_cap, &mbox, &overwrite_req(&mine), &ch, exp);
        assert!(matches!(
            node.register(&mbox, evil, Some((&ch, exp, &proof)), 1000),
            Err(DeliveryError::ProofInvalid)
        ));
    }

    #[test]
    fn intercepted_delete_proof_cannot_overwrite() {
        // 横取りした削除要求の証明(同じ旧 delete 鍵)では上書き登録できない。
        let (mut node, mbox, master) = setup();
        let id = node.deposit(&mbox, b"x".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        let del = prove_for(&master, &mbox, ProofRequest::Delete(&[id]), &ch, exp);
        let evil = Caps {
            read: [9; 32],
            ack: [9; 32],
            delete: [9; 32],
        };
        assert!(matches!(
            node.register(&mbox, evil, Some((&ch, exp, &del)), 1000),
            Err(DeliveryError::ProofInvalid)
        ));
    }

    #[test]
    fn ack_with_substituted_ids_rejected() {
        // 受領確認の対象 id を差し替えた要求は拒否され、未取得分は消えない。
        let (mut node, mbox, master) = setup();
        let a = node.deposit(&mbox, b"a".to_vec(), 1000, 2000).unwrap();
        let b = node.deposit(&mbox, b"b".to_vec(), 1000, 2000).unwrap();
        let (ch, exp) = node.issue_challenge(1000);
        let proof = prove_for(&master, &mbox, ProofRequest::Ack(&[a]), &ch, exp);
        assert!(matches!(
            node.ack(&mbox, &[a, b], &ch, exp, &proof, 1000),
            Err(DeliveryError::ProofInvalid)
        ));
        let (ch2, exp2) = node.issue_challenge(1000);
        let read = prove_for(&master, &mbox, ProofRequest::Read, &ch2, exp2);
        assert_eq!(node.fetch(&mbox, &ch2, exp2, &read, 1000).unwrap().len(), 2);
    }

    #[test]
    fn overwrite_proof_challenge_single_use() {
        let (mut node, mbox, master) = setup();
        let evil = Caps {
            read: [9; 32],
            ack: [9; 32],
            delete: [9; 32],
        };
        let (ch, exp) = node.issue_challenge(1000);
        let delete_cap =
            mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete).unwrap();
        let proof = mailbox::prove(&delete_cap, &mbox, &overwrite_req(&evil), &ch, exp);
        node.register(&mbox, evil.clone(), Some((&ch, exp, &proof)), 1000)
            .unwrap();
        // 全く同じ登録の再送は、状態を変えない冪等な成功(ケイパビリティが同一)。
        assert!(node
            .register(&mbox, evil.clone(), Some((&ch, exp, &proof)), 1000)
            .is_ok());
        // 同じチャレンジで別の鍵に差し替えようとするのは拒否(リプレイ防止)。
        // 現在の delete 鍵(evil のもの)で正しく作った証明でも、チャレンジは消費済み。
        let evil2 = Caps {
            read: [8; 32],
            ack: [8; 32],
            delete: [8; 32],
        };
        let proof2 = mailbox::prove(&evil.delete, &mbox, &overwrite_req(&evil2), &ch, exp);
        assert!(matches!(
            node.register(&mbox, evil2, Some((&ch, exp, &proof2)), 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
    }

    #[test]
    fn used_challenge_allows_out_of_order_unused_challenge() {
        let (mut node, mbox, master) = setup();
        let (ch_a, exp_a) = node.issue_challenge(1000);
        let (ch_b, exp_b) = node.issue_challenge(1000);
        let p_a = prove_for(&master, &mbox, ProofRequest::Read, &ch_a, exp_a);
        let p_b = prove_for(&master, &mbox, ProofRequest::Read, &ch_b, exp_b);
        // 新しい B を使用した後でも、未使用の古い A は順序に関係なく使える。
        node.fetch(&mbox, &ch_b, exp_b, &p_b, 1000).unwrap();
        node.fetch(&mbox, &ch_a, exp_a, &p_a, 1001).unwrap();
        // 使用済み B の再生は拒否される。
        assert!(matches!(
            node.fetch(&mbox, &ch_b, exp_b, &p_b, 1002),
            Err(DeliveryError::ChallengeInvalid)
        ));
        assert_eq!(node.mailboxes[&mbox].used_challenges.len(), 2);
        // 期限切れの記録は掃除され、新しいチャレンジは再び受理される。
        let t = 1000 + CHALLENGE_TTL_SECS + 1;
        let (ch, exp) = node.issue_challenge(t);
        let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        node.fetch(&mbox, &ch, exp, &p, t).unwrap();
        assert_eq!(node.mailboxes[&mbox].used_challenges.len(), 1);
    }

    #[test]
    fn third_party_cannot_consume_challenge_slots() {
        // 第三者は他人のメールボックスの使用済み記録を増やせない(証明失敗は
        // 記録されない)。未使用の古いチャレンジも締め出されない。
        let (mut node, mbox, master) = setup();
        let (ch_older, exp_older) = node.issue_challenge(1000);
        let older_proof = prove_for(&master, &mbox, ProofRequest::Read, &ch_older, exp_older);
        let (ch, exp) = node.issue_challenge(1000);
        let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        node.fetch(&mbox, &ch, exp, &p, 1000).unwrap();
        for _ in 0..2000 {
            let (c2, e2) = node.issue_challenge(1000);
            let _ = node.fetch(&mbox, &c2, e2, &[0u8; HMAC_LEN], 1000);
        }
        assert_eq!(node.mailboxes[&mbox].used_challenges.len(), 1);
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &p, 1001),
            Err(DeliveryError::ChallengeInvalid)
        ));
        // 高水位と違い、未使用の古いチャレンジは残っている。
        node.fetch(&mbox, &ch_older, exp_older, &older_proof, 1001)
            .unwrap();
        assert_eq!(node.mailboxes[&mbox].used_challenges.len(), 2);
    }

    #[test]
    fn many_proofs_from_one_mailbox_do_not_block_another() {
        let mut node = MailboxNode::new();
        let master = [7u8; 32];
        let a = b"mbox-a".to_vec();
        let b = b"mbox-b".to_vec();
        let caps_for = |mbox: &[u8]| Caps {
            read: *mailbox::derive_capability(&master, b"node-1", mbox, MailboxOp::Read).unwrap(),
            ack: *mailbox::derive_capability(&master, b"node-1", mbox, MailboxOp::Ack).unwrap(),
            delete: *mailbox::derive_capability(&master, b"node-1", mbox, MailboxOp::Delete)
                .unwrap(),
        };
        node.register(&a, caps_for(&a), None, 1000).unwrap();
        node.register(&b, caps_for(&b), None, 1000).unwrap();
        // 1 メールボックスで上限まで証明を消費する。
        for _ in 0..MAX_USED_CHALLENGES_PER_MAILBOX {
            let (ch, exp) = node.issue_challenge(1000);
            let p = prove_for(&master, &a, ProofRequest::Read, &ch, exp);
            node.fetch(&a, &ch, exp, &p, 1000).unwrap();
        }
        assert_eq!(
            node.mailboxes[&a].used_challenges.len(),
            MAX_USED_CHALLENGES_PER_MAILBOX
        );
        // 上限に達した A だけ新しい証明が拒否される。B は影響を受けない。
        let (ch_full, exp_full) = node.issue_challenge(1000);
        let p_full = prove_for(&master, &a, ProofRequest::Read, &ch_full, exp_full);
        assert!(matches!(
            node.fetch(&a, &ch_full, exp_full, &p_full, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
        let (ch_b, exp_b) = node.issue_challenge(1000);
        let p_b = prove_for(&master, &b, ProofRequest::Read, &ch_b, exp_b);
        node.fetch(&b, &ch_b, exp_b, &p_b, 1000).unwrap();
        assert_eq!(node.mailboxes[&b].used_challenges.len(), 1);
        // 期限切れの掃除で A の枠が戻れば、A も再び使える。
        let t = 1000 + CHALLENGE_TTL_SECS + 1;
        let (ch_new, exp_new) = node.issue_challenge(t);
        let p_new = prove_for(&master, &a, ProofRequest::Read, &ch_new, exp_new);
        node.fetch(&a, &ch_new, exp_new, &p_new, t).unwrap();
        assert_eq!(node.mailboxes[&a].used_challenges.len(), 1);
    }

    #[test]
    fn unacked_envelopes_do_not_block_fetch() {
        // 受領確認されないエンベロープは次回以降後回しになり、新着を塞がない。
        let (mut node, mbox, master) = setup();
        for i in 0..2u8 {
            let mut junk = vec![i; MAX_BLOB_LEN];
            junk[1] = 0xee;
            node.deposit(&mbox, junk, 1000, 2000).unwrap();
        }
        let fresh = node.deposit(&mbox, b"fresh".to_vec(), 1000, 2000).unwrap();
        let mut seen_fresh = false;
        for _ in 0..3 {
            let (ch, exp) = node.issue_challenge(1000);
            let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
            let page = node.fetch(&mbox, &ch, exp, &p, 1000).unwrap();
            if page.iter().any(|e| e.id == fresh) {
                seen_fresh = true;
            }
        }
        assert!(
            seen_fresh,
            "fresh envelope must surface despite unacked junk"
        );
    }

    #[test]
    fn re_register_keeps_queued_envelopes() {
        let (mut node, mbox, master) = setup();
        node.deposit(&mbox, b"waiting".to_vec(), 1000, 2000)
            .unwrap();
        let caps = node.mailboxes[&mbox].caps.clone();
        let (ch, exp) = node.issue_challenge(1000);
        let delete_cap =
            mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete).unwrap();
        let proof = mailbox::prove(&delete_cap, &mbox, &overwrite_req(&caps), &ch, exp);
        node.register(&mbox, caps, Some((&ch, exp, &proof)), 1000)
            .unwrap();
        assert_eq!(node.mailboxes[&mbox].envelopes.len(), 1);
    }

    #[test]
    fn forged_or_altered_challenges_rejected() {
        let (mut node, mbox, master) = setup();
        let (mut ch, exp) = node.issue_challenge(1000);
        // 自作のチャレンジ(MAC 不正)。
        let fake = [7u8; 32];
        let p = prove_for(&master, &mbox, ProofRequest::Read, &fake, exp);
        assert!(matches!(
            node.fetch(&mbox, &fake, exp, &p, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
        // 期限の改ざん(延命)。
        let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp + 1000);
        assert!(matches!(
            node.fetch(&mbox, &ch, exp + 1000, &p, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
        // MAC 部分の改ざん。
        ch[20] ^= 1;
        let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        assert!(matches!(
            node.fetch(&mbox, &ch, exp, &p, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
        // 別ノード(別鍵)のチャレンジは使えない。
        let mut other = MailboxNode::new();
        let (och, oexp) = other.issue_challenge(1000);
        let p = prove_for(&master, &mbox, ProofRequest::Read, &och, oexp);
        assert!(matches!(
            node.fetch(&mbox, &och, oexp, &p, 1000),
            Err(DeliveryError::ChallengeInvalid)
        ));
    }

    #[test]
    fn unknown_mailbox_rejected() {
        let (mut node, _mbox, master) = setup();
        let (ch, exp) = node.issue_challenge(1000);
        let cap =
            mailbox::derive_capability(&master, b"node-1", b"other", MailboxOp::Read).unwrap();
        let proof = mailbox::prove(&cap, b"other", &ProofRequest::Read, &ch, exp);
        assert!(matches!(
            node.fetch(b"other", &ch, exp, &proof, 1000),
            Err(DeliveryError::UnknownMailbox)
        ));
    }

    #[test]
    fn deposit_rejects_already_expired() {
        let (mut node, mbox, _master) = setup();
        assert!(matches!(
            node.deposit(&mbox, b"dead".to_vec(), 1000, 1000),
            Err(DeliveryError::ObjectExpired)
        ));
        assert!(matches!(
            node.deposit(&mbox, b"dead".to_vec(), 1000, 0),
            Err(DeliveryError::ObjectExpired)
        ));
    }

    #[test]
    fn preemptive_short_ttl_deposit_is_extended_by_legitimate_sender() {
        let (mut node, mbox, master) = setup();
        let blob = b"ciphertext-blob".to_vec();
        // 攻撃者が短い期限で先回り預け入れ。
        node.deposit(&mbox, blob.clone(), 1000, 1001).unwrap();
        // 正規送信者が 3600 秒の期限で再預け入れ -> 期限が延長される。
        node.deposit(&mbox, blob.clone(), 1000, 4600).unwrap();
        let (ch, exp) = node.issue_challenge(1100);
        let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
        let got = node.fetch(&mbox, &ch, exp, &p, 1100).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].blob, blob);

        // 期限切れ後に未掃除のまま残っていた重複も、再預け入れで復活・延長される。
        let blob2 = b"ciphertext-blob-2".to_vec();
        node.deposit(&mbox, blob2.clone(), 1000, 1005).unwrap();
        // t=1010 では期限切れだが purge 前。正規送信者が t=1010 で再預け入れ。
        node.deposit(&mbox, blob2.clone(), 1010, 5000).unwrap();
        let (ch2, exp2) = node.issue_challenge(1100);
        let p2 = prove_for(&master, &mbox, ProofRequest::Read, &ch2, exp2);
        let got2 = node.fetch(&mbox, &ch2, exp2, &p2, 1100).unwrap();
        assert_eq!(got2.len(), 2);
    }

    #[test]
    fn envelopes_vec_shrinks_after_purge_and_ack() {
        let (mut node, mbox, master) = setup();
        let mut ids = Vec::new();
        for i in 0..64u32 {
            let id = node
                .deposit(&mbox, i.to_be_bytes().to_vec(), 1000, 1010)
                .unwrap();
            ids.push(id);
        }
        assert!(node.mailboxes.get(&mbox).unwrap().envelopes.capacity() >= 64);
        let (ch, exp) = node.issue_challenge(1005);
        let p = prove_for(&master, &mbox, ProofRequest::Ack(&ids), &ch, exp);
        node.ack(&mbox, &ids, &ch, exp, &p, 1005).unwrap();
        assert_eq!(node.mailboxes.get(&mbox).unwrap().envelopes.capacity(), 0);
    }
    #[test]
    fn post_identity_cache_checks_content_hash_and_rebuild_clears() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let (key, bytes_a) = signed_post_for(&acc, 7, [0x11; 32], now);
        let (_, bytes_b) = signed_post_for(&acc, 7, [0x22; 32], now);
        assert_eq!(bytes_a.len(), bytes_b.len());
        node.put_object(4, &key, 1, bytes_a, exp, now, true)
            .unwrap();
        let base = node.post_identity_cache.decodes;
        // 初回のデコードでキャッシュに載る。
        assert!(matches!(
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        ));
        assert_eq!(node.post_identity_cache.decodes, base + 1);
        // 直接 restore で同じ版・同じ長さ・別内容に差し替えても、内容ハッシュで
        // キャッシュミスになり古い同一性を使わない(新しい投稿 B の削除を許す)。
        node.objects
            .restore(4, &key, 1, bytes_b.clone(), exp, now, now);
        let (tomb_key, tomb) = deletion_post(&acc, 5, post_ref_for(&acc, 5, [0x22; 32]));
        node.reactions.apply(&tomb_key, &tomb);
        node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true)
            .unwrap();
        assert_eq!(node.post_identity_cache.decodes, base + 2);

        // rebuild_reactions は同一性キャッシュを空にしてから作り直す。
        node.post_identity_cache.insert(&key, 1, 0, Some([0x55; 80]));
        assert!(!node.post_identity_cache.map.is_empty());
        node.rebuild_reactions(now);
        assert!(node.post_identity_cache.map.is_empty());
        assert!(node.post_identity_cache.order.is_empty());
    }

    #[test]
    fn verification_cache_and_permit_are_bounded() {
        let mut node = MailboxNode::new();
        let key = b"k";
        let hash = [1u8; 32];
        let ctx = [2u8; 32];
        assert_eq!(
            node.verification_cache_get(
                VERIFY_DOMAIN_PROFILE_EXT,
                key,
                &hash,
                &ctx,
                100,
                u64::MAX
            ),
            None
        );
        node.verification_cache_put(
            VERIFY_DOMAIN_PROFILE_EXT,
            key,
            &hash,
            &ctx,
            false,
            100,
            u64::MAX,
        );
        assert_eq!(
            node.verification_cache_get(
                VERIFY_DOMAIN_PROFILE_EXT,
                key,
                &hash,
                &ctx,
                100,
                u64::MAX
            ),
            Some(false)
        );
        // 文脈(端末リスト等)が違えばヒットしない。
        assert_eq!(
            node.verification_cache_get(
                VERIFY_DOMAIN_PROFILE_EXT,
                key,
                &hash,
                &[3u8; 32],
                100,
                u64::MAX
            ),
            None
        );
        // TTL を過ぎたら再検証する。
        assert_eq!(
            node.verification_cache_get(
                VERIFY_DOMAIN_PROFILE_EXT,
                key,
                &hash,
                &ctx,
                100 + VERIFICATION_CACHE_TTL_SECS + 1,
                u64::MAX
            ),
            None
        );
        // 正の結果でも、端末リストのペイロード期限を過ぎたらヒットしない
        // (キャッシュ TTL 600 秒より短い期限でも失効を守る)。
        node.verification_cache_put(
            VERIFY_DOMAIN_POST,
            key,
            &hash,
            &ctx,
            true,
            100,
            150,
        );
        assert_eq!(
            node.verification_cache_get(VERIFY_DOMAIN_POST, key, &hash, &ctx, 149, 150),
            Some(true)
        );
        assert_eq!(
            node.verification_cache_get(VERIFY_DOMAIN_POST, key, &hash, &ctx, 150, 150),
            None
        );
        // 有界(古いものから追い出す)。
        for i in 0..(MAX_VERIFICATION_CACHE + 100) {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_be_bytes());
            node.verification_cache.put(
                VERIFY_DOMAIN_POST,
                &i.to_be_bytes(),
                &h,
                &ctx,
                false,
                100,
                u64::MAX,
            );
        }
        assert!(node.verification_cache.map.len() <= MAX_VERIFICATION_CACHE);

        // 検証許可証は 1 秒窓で上限があり、次の窓で回復する。
        for _ in 0..VERIFICATION_BURST {
            assert!(node.take_verification_permit(200));
        }
        assert!(!node.take_verification_permit(200));
        assert!(node.take_verification_permit(201));
    }

    #[test]
    fn post_id_denial_quarantines_all_mirror_keys_and_filters_listing() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let post_id = [0x44; 32];
        let (key_a, bytes_a) = signed_post_for(&acc, 7, post_id, now);
        let mut key_b = key_a[..48].to_vec();
        key_b.extend_from_slice(&9u64.to_be_bytes());
        let (_, bytes_b) = signed_post_for(&acc, 9, post_id, now);
        // ミラー(別キー位置)として直接置く(put_object は拒否するので既存保管を模す)。
        node.objects.put(4, &key_a, 1, bytes_a, exp, now).unwrap();
        node.objects.put(4, &key_b, 1, bytes_b, exp, now).unwrap();
        let restored = node.set_denied_objects(Vec::new(), vec![post_id], now);
        assert!(restored.is_empty());
        for k in [&key_a, &key_b] {
            assert!(node.objects.stored_raw(4, k).unwrap().quarantined);
            assert!(node.objects.get(4, k, now).is_none());
        }
        assert!(node
            .list_objects(4, &key_a[..32], None, now, 64)
            .is_empty());
        // 拒否解除で期限内のミラーは両方配信へ戻る。
        let restored = node.set_denied_objects(Vec::new(), Vec::new(), now + 1);
        assert_eq!(restored.len(), 2);
        assert!(!node.objects.stored_raw(4, &key_a).unwrap().quarantined);
        assert!(!node.objects.stored_raw(4, &key_b).unwrap().quarantined);
    }

    #[test]
    fn denied_post_mirror_filtering_uses_cached_identity_across_writes() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let post_id = [0x45; 32];
        let (key_a, bytes_a) = signed_post_for(&acc, 7, post_id, now);
        let mut key_b = key_a[..48].to_vec();
        key_b.extend_from_slice(&9u64.to_be_bytes());
        let (_, bytes_b) = signed_post_for(&acc, 9, post_id, now);
        node.objects.put(4, &key_a, 1, bytes_a, exp, now).unwrap();
        let _ = node.set_denied_objects(Vec::new(), vec![post_id], now);
        // 拒否後に直接置かれたミラー(隔離されていない)。
        let base = node.post_identity_cache.decodes;
        node.objects
            .put(4, &key_b, 1, bytes_b.clone(), exp, now)
            .unwrap();
        node.recent
            .insert_with_text(&key_b, acc.account_id(), now, "post 9".into());
        // 同じプレフィックスの列挙を繰り返しても、同一性は内容ハッシュでキャッシュされ
        // デコードは初回の 1 回だけ。無関係なオブジェクトの書き込みでも破棄されない。
        for _ in 0..64 {
            assert!(node
                .list_objects(4, &key_a[..48], None, now, 64)
                .is_empty());
        }
        assert_eq!(node.post_identity_cache.decodes, base + 1);
        node.objects
            .put(1, &[0x77; 32], 1, b"unrelated".to_vec(), exp, now)
            .unwrap();
        assert!(node
            .list_objects(4, &key_a[..48], None, now, 64)
            .is_empty());
        assert!(node.is_denied_object(4, &key_b, 1, &bytes_b));
        assert!(node.search_recent(None, "", now).is_empty());
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&key_b), now)[0].1,
            0
        );
        assert_eq!(node.post_identity_cache.decodes, base + 1);
    }

    #[test]
    fn verification_inputs_current_rejects_expired_device_list_payload() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let root = acc.root().verifying_key().to_bytes();
        let list = acc.initial_device_list(now, 5);
        let devices = kamelio_core::objects::SignedObject::sign(list, acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let author = acc.account_id();
        // 保管期限は十分長いが、端末リストの署名ペイロードの期限は now+5。
        node.put_object(
            crate::recent::kinds::ROOT_KEY,
            &author,
            1,
            root.clone(),
            100_000,
            now,
            true,
        )
        .unwrap();
        node.put_object(
            crate::recent::kinds::DEVICE_LIST,
            &author,
            1,
            devices.clone(),
            100_000,
            now,
            true,
        )
        .unwrap();
        assert!(node.verification_inputs_current(&author, &root, &devices, now));
        assert!(node.verification_inputs_current(&author, &root, &devices, now + 4));
        assert!(!node.verification_inputs_current(&author, &root, &devices, now + 5));
        assert!(
            node.objects
                .stored(crate::recent::kinds::DEVICE_LIST, &author)
                .unwrap()
                .expires_at
                > now + 5
        );
    }

    #[test]
    fn reaction_counts_zero_for_marker_expiry_and_deleted_identity() {
        use kamelio_core::objects::PublicPost;
        let mut node = MailboxNode::new();
        let now = 1000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let add = |node: &mut MailboxNode,
                   seq: u64,
                   pid: [u8; 32],
                   exp: u64,
                   now: u64|
         -> Vec<u8> {
            let (target_key, target_bytes) = signed_post_for(&acc, seq, pid, now);
            node.put_object(4, &target_key, 1, target_bytes, exp, now, true)
                .unwrap();
            let mut source_key = [0x55u8; 32].to_vec();
            source_key.extend_from_slice(&[0x66u8; 16]);
            source_key.extend_from_slice(&(100 + seq).to_be_bytes());
            node.objects
                .put(4, &source_key, 1, b"source".to_vec(), exp, now)
                .unwrap();
            let reaction_post = PublicPost {
                post_id: [seq as u8; 32],
                author_id: [0x55; 32],
                device_id: [0x66; 16],
                device_sequence: 100 + seq,
                previous_hash: [0u8; 32],
                created_at: now,
                visibility: "public".into(),
                content: String::new(),
                attachment_refs: vec![format!("lk:{}", post_ref_for(&acc, seq, pid))],
                revision: 0,
                cw: None,
                poll: None,
                extra_fields: Vec::new(),
            };
            node.reactions.apply(&source_key, &reaction_post);
            target_key
        };
        let expected = crate::reactions::pack(1, 0, 0);

        // 削除の印(版 2)に置き換わった対象は 0。
        let marker_key = add(&mut node, 1, [0x51; 32], 100_000, now);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&marker_key), now)[0]
                .1,
            expected
        );
        node.objects
            .put(4, &marker_key, 2, DELETED_MARKER.to_vec(), 100_000, now)
            .unwrap();
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&marker_key), now)[0]
                .1,
            0
        );

        // 期限切れの対象は 0。
        let expired_key = add(&mut node, 2, [0x52; 32], 2000, now);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&expired_key), now)[0]
                .1,
            expected
        );
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&expired_key), 2000)[0]
                .1,
            0
        );

        // 著者の削除記録(dl:)が届いた対象は、版 1 の保管物が残っていても 0。
        let deleted_key = add(&mut node, 3, [0x53; 32], 100_000, now);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&deleted_key), now)[0]
                .1,
            expected
        );
        let (tomb_key, tomb) =
            deletion_post(&acc, 10, post_ref_for(&acc, 3, [0x53; 32]));
        node.reactions.apply(&tomb_key, &tomb);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&deleted_key), now)[0]
                .1,
            0
        );
        // 同一性キー(80 バイト)で問い合わせても 0。
        let mut identity = acc.account_id().to_vec();
        identity.extend_from_slice(&acc.device().device_id());
        identity.extend_from_slice(&[0x53; 32]);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&identity), now)[0]
                .1,
            0
        );
    }

    #[test]
    fn listed_backlog_does_not_advance_check_when_permits_exhausted() {
        use kamelio_core::objects::{DeviceList, PublicPost, SignedObject};
        let now = 1_800_000_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let author = acc.account_id();
        let exp = now + 86_400;
        let root = acc.root().verifying_key().to_bytes();
        let list: DeviceList = acc.initial_device_list(now, 30 * 86_400);
        let devices = SignedObject::sign(list, acc.root().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let post = PublicPost {
            post_id: [0x61; 32],
            author_id: author,
            device_id: acc.device().device_id(),
            device_sequence: 0,
            previous_hash: [0u8; 32],
            created_at: now - 10,
            visibility: "listed".into(),
            content: "listed".into(),
            attachment_refs: Vec::new(),
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        let post_bytes = SignedObject::sign(post, acc.device().signing_key())
            .unwrap()
            .encode_envelope()
            .unwrap();
        let mut key = author.to_vec();
        key.extend_from_slice(&acc.device().device_id());
        key.extend_from_slice(&0u64.to_be_bytes());
        let mut node = MailboxNode::new();
        node.objects
            .put(crate::recent::kinds::ROOT_KEY, &author, 1, root, exp, now)
            .unwrap();
        node.objects
            .put(
                crate::recent::kinds::DEVICE_LIST,
                &author,
                1,
                devices,
                exp,
                now,
            )
            .unwrap();
        node.objects
            .put(crate::recent::kinds::POST, &key, 1, post_bytes, exp, now)
            .unwrap();
        // 検証許可証を使い切った時間帯は取り込みの記録(タイムスタンプ)を進めない。
        for _ in 0..VERIFICATION_BURST {
            assert!(node.take_verification_permit(now));
        }
        assert!(node.listed_backlog(author.as_slice(), now).is_none());
        assert!(!node.backlog_checked.contains_key(&author));
        // 記録は無いが再試行の印は立ち、後続のリクエストが拾える。
        assert!(node.backlog_more(author.as_slice()));
        // 次の窓では通常どおり候補が返り、記録が確定する。
        let b = node
            .listed_backlog(author.as_slice(), now + 1)
            .expect("backlog after permit window");
        assert_eq!(b.listed.len(), 1);
        assert_eq!(b.listed[0].0, key);
        assert!(!node.backlog_more(author.as_slice()));
    }

    #[test]
    fn reaction_counts_identity_query_matches_post_key_denial_and_mirror_state() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let target_id = [0x33; 32];
        let (target_key, target_bytes) = signed_post_for(&acc, 1, target_id, now);
        node.put_object(4, &target_key, 1, target_bytes, exp, now, true)
            .unwrap();
        // 同じ同一性のミラー(別の保存位置)。
        let (mirror_key, mirror_bytes) = signed_post_for(&acc, 5, target_id, now);
        node.put_object(4, &mirror_key, 1, mirror_bytes, exp, now, true)
            .unwrap();
        let source_key = {
            let mut k = [0x55u8; 32].to_vec();
            k.extend_from_slice(&[0x66u8; 16]);
            k.extend_from_slice(&1u64.to_be_bytes());
            k
        };
        node.objects
            .put(4, &source_key, 1, b"source".to_vec(), exp, now)
            .unwrap();
        let reaction_post = kamelio_core::objects::PublicPost {
            post_id: [0x77; 32],
            author_id: [0x55; 32],
            device_id: [0x66; 16],
            device_sequence: 1,
            previous_hash: [0u8; 32],
            created_at: now,
            visibility: "public".into(),
            content: String::new(),
            attachment_refs: vec![format!("lk:{}", post_ref_for(&acc, 1, target_id))],
            revision: 0,
            cw: None,
            poll: None,
            extra_fields: Vec::new(),
        };
        node.reactions.apply(&source_key, &reaction_post);
        let expected = crate::reactions::pack(1, 0, 0);
        let mut identity = acc.account_id().to_vec();
        identity.extend_from_slice(&acc.device().device_id());
        identity.extend_from_slice(&target_id);
        // 通常は保存位置キーでも同一性キーでも同じ数。
        for k in [&target_key, &identity] {
            assert_eq!(
                node.reaction_counts(std::slice::from_ref(k), now)[0].1,
                expected
            );
        }
        // post_id 拒否は 56 バイトのキーと 80 バイトの同一性の両方で 0。
        let _ = node.set_denied_objects(Vec::new(), vec![target_id], now);
        for k in [&target_key, &mirror_key, &identity] {
            assert_eq!(
                node.reaction_counts(std::slice::from_ref(k), now)[0].1,
                0
            );
        }
        let _ = node.set_denied_objects(Vec::new(), Vec::new(), now + 1);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&identity), now + 1)[0].1,
            expected
        );
        // 保存位置キー(56 バイト)の拒否は、対応する同一性キーにも効く。
        let _ = node.set_denied_objects(vec![target_key.clone()], Vec::new(), now + 2);
        for k in [&target_key, &identity] {
            assert_eq!(
                node.reaction_counts(std::slice::from_ref(k), now + 2)[0].1,
                0
            );
        }
        let _ = node.set_denied_objects(Vec::new(), Vec::new(), now + 3);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&identity), now + 3)[0].1,
            expected
        );
        // 直接の隔離(全ミラーが隔離中)も同一性の照会で 0。
        node.objects.restore_quarantine(4, &target_key, true);
        node.objects.restore_quarantine(4, &mirror_key, true);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&identity), now + 4)[0].1,
            0
        );
        node.objects.restore_quarantine(4, &target_key, false);
        node.objects.restore_quarantine(4, &mirror_key, false);
        assert_eq!(
            node.reaction_counts(std::slice::from_ref(&identity), now + 4)[0].1,
            expected
        );
    }

    #[test]
    fn deletion_marker_preserves_post_id_denial_and_marker_key_denial() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let post_id = [0x61; 32];
        let (key, post_bytes) = signed_post_for(&acc, 7, post_id, now);
        node.put_object(4, &key, 1, post_bytes, exp, now, true)
            .unwrap();
        let (tomb_key, tomb) = deletion_post(&acc, 8, post_ref_for(&acc, 8, post_id));
        node.reactions.apply(&tomb_key, &tomb);
        // post_id 拒否で隔離 → 著者の削除の印へ置き換えても隔離は維持され、配信しない。
        let _ = node.set_denied_objects(Vec::new(), vec![post_id], now);
        assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
        node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now + 1, true)
            .unwrap();
        let stored = node.objects.stored_raw(4, &key).unwrap();
        assert_eq!(stored.version, 2);
        assert_eq!(stored.object, DELETED_MARKER.to_vec());
        assert!(stored.quarantined);
        assert!(node.objects.get(4, &key, now + 1).is_none());
        assert!(node
            .list_objects(4, &key[..32], None, now + 1, 64)
            .is_empty());
        assert!(node.is_denied_object(4, &key, 2, DELETED_MARKER));
        // 拒否解除で配信へ戻る。
        let _ = node.set_denied_objects(Vec::new(), Vec::new(), now + 2);
        assert!(!node.objects.stored_raw(4, &key).unwrap().quarantined);
        assert_eq!(
            node.objects.get(4, &key, now + 2),
            Some((2, DELETED_MARKER.to_vec()))
        );
        // 既に削除の印になっているキーも post_id 拒否で隔離される(記憶を使う)。
        let _ = node.set_denied_objects(Vec::new(), vec![post_id], now + 3);
        assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
        assert!(node.objects.get(4, &key, now + 3).is_none());
        assert!(node
            .list_objects(4, &key[..32], None, now + 3, 64)
            .is_empty());
        // キー接頭辞で削除の印のキー自体を拒否しても配信しない。
        let _ = node.set_denied_objects(Vec::new(), Vec::new(), now + 4);
        let _ = node.set_denied_objects(vec![key.clone()], Vec::new(), now + 5);
        assert!(node.objects.stored_raw(4, &key).unwrap().quarantined);
        assert!(node.objects.get(4, &key, now + 5).is_none());
        assert!(node
            .list_objects(4, &key[..32], None, now + 5, 64)
            .is_empty());
    }

    #[test]
    fn purge_all_expired_cleans_used_challenges_of_unaccessed_mailbox() {
        let mut node = MailboxNode::new();
        let master = [7u8; 32];
        let mbox = b"unaccessed".to_vec();
        let caps = Caps {
            read: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Read)
                .unwrap(),
            ack: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Ack)
                .unwrap(),
            delete: *mailbox::derive_capability(&master, b"node-1", &mbox, MailboxOp::Delete)
                .unwrap(),
        };
        node.register(&mbox, caps, None, 1000).unwrap();
        for _ in 0..32 {
            let (ch, exp) = node.issue_challenge(1000);
            let p = prove_for(&master, &mbox, ProofRequest::Read, &ch, exp);
            node.fetch(&mbox, &ch, exp, &p, 1000).unwrap();
        }
        assert_eq!(node.mailboxes[&mbox].used_challenges.len(), 32);
        // 以後このメールボックスには触れずに全体掃除だけを走らせる。
        let t = 1000 + CHALLENGE_TTL_SECS + 1;
        node.purge_expired_now(t);
        assert!(node.mailboxes[&mbox].used_challenges.is_empty());
        assert_eq!(node.mailboxes[&mbox].used_challenges.capacity(), 0);
    }

    #[test]
    fn post_identity_cache_uses_key_revision_and_survives_metadata_changes() {
        let mut node = MailboxNode::new();
        let now = 1000;
        let exp = 100_000;
        let acc = kamelio_core::account::Account::create(now).unwrap().account;
        let (key, bytes_a) = signed_post_for(&acc, 7, [0x11; 32], now);
        let (_, bytes_b) = signed_post_for(&acc, 7, [0x22; 32], now);
        node.put_object(4, &key, 1, bytes_a, exp, now, true)
            .unwrap();
        let base = node.post_identity_cache.decodes;
        // 初回のデコードでキャッシュに載る(改訂番号つき)。
        assert_eq!(
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        );
        assert_eq!(node.post_identity_cache.decodes, base + 1);
        for _ in 0..3 {
            assert_eq!(
                node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true),
                Err(DeliveryError::ProofInvalid)
            );
        }
        // 無関係なオブジェクトの書き込み・隔離の切り替えではキャッシュを失わない。
        node.objects
            .put(1, &[0x77; 32], 1, b"unrelated".to_vec(), exp, now)
            .unwrap();
        node.objects.restore_quarantine(4, &key, true);
        node.objects.restore_quarantine(4, &key, false);
        assert_eq!(
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        );
        assert_eq!(node.post_identity_cache.decodes, base + 1);
        // 版の更新(restore_meta)と直接の restore(同版・別内容)では改訂番号が進み
        // キャッシュミスになって新しい同一性を読む。
        node.objects.restore_meta(4, &key, 2, exp);
        assert_eq!(
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        );
        assert_eq!(node.post_identity_cache.decodes, base + 2);
        node.objects
            .restore(4, &key, 2, bytes_b, exp, now, now);
        assert_eq!(
            node.put_object(4, &key, 2, DELETED_MARKER.to_vec(), exp, now, true),
            Err(DeliveryError::ProofInvalid)
        );
        assert_eq!(node.post_identity_cache.decodes, base + 3);
    }

}

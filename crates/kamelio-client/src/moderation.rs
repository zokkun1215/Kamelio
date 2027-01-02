//! 分散モデレーション(docs/spec/moderation.md)のクライアント側ロジック。
//!
//! ノードは署名済みオブジェクトの配管に留め、集計・表示判定はこのモジュールの
//! 純粋ロジックで行う。UI・エンジンに依存しない。

use crate::client::{Client, ClientError, ClientResult};
use crate::social::kinds;
use kamelio_core::hybrid::key_id_of_bytes;
use kamelio_core::keys::AccountId;
use kamelio_core::objects::{
    check_version, is_known_mod_category, DeviceList, ModFlag, ModList, ModTarget, ModTargetKind,
    SignedObject, SignedPayload, MOD_CATEGORY_CSAM, MOD_CATEGORY_HARASSMENT, MOD_CATEGORY_ILLEGAL,
    MOD_CATEGORY_NCII, MOD_CATEGORY_RETRACT, MOD_CATEGORY_SENSITIVE, MOD_CATEGORY_SPAM,
    MOD_FLAG_MAX_COMMENT_CHARS, MOD_LIST_MAX_TARGETS_PER_VERSION,
};
use kamelio_crypto::hash::sha256;
use kamelio_net::client::NodeClient;
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Write};

/// アカウント対象フラグで投稿を折りたたむ閾値(信頼集合内の件数)。
pub const ACCOUNT_FLAG_FOLD_THRESHOLD: usize = 2;
/// 投稿対象フラグで折りたたむ閾値。仕様では 1 件以上。
pub const POST_FLAG_FOLD_THRESHOLD: usize = 1;
/// アカウントあたり取得・保持する ModFlag の上限(docs/spec/moderation.md)。
pub const MAX_MOD_FLAGS_PER_ACCOUNT: usize = 4096;
/// ModFlag オブジェクトキーの長さ(account 32 || envelope hash 32)。
pub const MOD_FLAG_KEY_LEN: usize = 64;
/// ModFlag エンベロープの異常な肥大化を除く上限。正当なものは署名込みでも数 KiB。
pub const MAX_MOD_FLAG_OBJECT_BYTES: usize = 8 * 1024;
/// プロトコル上アカウントあたり保持しうる総バイト数の上限。
/// 1 回の同期ではなく、フラグを実際に保管・更新する経路の上限。
pub const MAX_FETCH_MOD_FLAG_BYTES: usize = 32 * 1024 * 1024;
/// 1 回の同期で 1 アカウントについて取得・デコード・署名検証する ModFlag の上限。
/// プロトコルの保持上限(MAX_MOD_FLAGS_PER_ACCOUNT)とは分け、不正オブジェクトの
/// 連打で同期の CPU を食われないようにする。
pub const MAX_MOD_FLAG_SYNC_OBJECTS_PER_ACCOUNT: usize = 128;
/// 1 回の同期ラウンド全体で取得・デコード・署名検証する ModFlag の上限。
pub const MAX_MOD_FLAG_SYNC_OBJECTS_PER_ROUND: usize = 256;
/// 1 回の同期で 1 アカウントについて受け取る ModFlag 関連バイト数の上限。
/// 一覧・オブジェクト取得の応答フレーム(長さヘッダ込み)を実ワイヤ長で計上する。
pub const MAX_MOD_FLAG_SYNC_BYTES_PER_ACCOUNT: usize = 1024 * 1024;
/// 1 回の同期ラウンド全体で受け取る ModFlag 関連バイト数の上限。
pub const MAX_MOD_FLAG_SYNC_BYTES_PER_ROUND: usize = 2 * 1024 * 1024;
/// 一覧応答 1 ページとして処理するエントリ数の上限。正直なノードの上限と同じ
/// 512 件。これを超える応答は不正なノードのものとして打ち切る。
pub const MAX_MOD_FLAG_LIST_PAGE_ENTRIES: usize = 512;
/// 4096 件までのページングに必要な 512 件ページ 8 枚 + 余裕。
/// 新しい鍵を含むページに対する上限。
const MAX_MOD_FLAG_LIST_PAGES: usize = 16;
/// 既に検証済み・不正確定の鍵だけを含むページを読み飛ばすための別枠の上限。
/// 大量のデコイで一覧の先頭が埋められても、少数ページの制限で恒久的に
/// 本物のフラグの手前で止まらないようにする。バイト予算と合わせて有界。
const MAX_MOD_FLAG_SKIPPED_SCAN_PAGES: usize = 64;

/// ModFlag 同期の硬い予算。件数は不正・検証失敗を含む取得試行に対して消費し、
/// バイト数は一覧・オブジェクト取得で受信したフレーム(成功・エラー・decode 不能を
/// 問わない、長さヘッダ込みの実ワイヤ長)に対して消費する。
/// 予算が尽きたらそのアカウント/ラウンドの同期を打ち切る(エラーではなく部分結果)。
#[derive(Clone, Debug)]
pub struct ModFlagFetchBudget {
    pub(crate) objects_left: usize,
    pub(crate) bytes_left: usize,
}

impl ModFlagFetchBudget {
    pub fn new(objects: usize, bytes: usize) -> Self {
        Self {
            objects_left: objects,
            bytes_left: bytes,
        }
    }

    /// 1 アカウント分の既定予算。
    pub fn for_account() -> Self {
        Self::new(
            MAX_MOD_FLAG_SYNC_OBJECTS_PER_ACCOUNT,
            MAX_MOD_FLAG_SYNC_BYTES_PER_ACCOUNT,
        )
    }

    /// 同期ラウンド全体の既定予算。
    pub fn for_round() -> Self {
        Self::new(
            MAX_MOD_FLAG_SYNC_OBJECTS_PER_ROUND,
            MAX_MOD_FLAG_SYNC_BYTES_PER_ROUND,
        )
    }

    /// これ以上新しい鍵を追っても意味がないか。
    pub fn exhausted(&self) -> bool {
        self.objects_left == 0 || self.bytes_left == 0
    }
}

/// 表示判定に使う、アカウント/投稿/PDQ ハッシュの対象集合。
///
/// 自分のブロック集合にも ModList の現在状態にも使える形。未知の kind は
/// 入れない(将来版で意味が変わっても、この版では無効エントリとして落とす)。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModerationTargets {
    pub accounts: BTreeSet<AccountId>,
    pub posts: BTreeSet<[u8; 32]>,
    pub pdq_hashes: BTreeSet<[u8; 32]>,
}

impl ModerationTargets {
    /// 既知の対象なら挿入する。未知 kind は無効エントリとして落とす。
    pub fn insert_target(&mut self, target: &ModTarget) -> bool {
        match target.kind {
            ModTargetKind::Account => self.accounts.insert(target.id),
            ModTargetKind::Post => self.posts.insert(target.id),
            ModTargetKind::Pdq => self.pdq_hashes.insert(target.id),
            ModTargetKind::Unknown(_) => false,
        }
    }

    /// ModList 1 版分の add/del を適用する(del 優先)。
    /// 版系列への適用は公開せず、後から再 add されても del が勝つ
    /// `apply_mod_list_versions` を使う。
    fn apply_version(&mut self, list: &ModList) {
        for target in &list.add {
            self.insert_target(target);
        }
        for target in &list.del {
            match target.kind {
                ModTargetKind::Account => {
                    self.accounts.remove(&target.id);
                }
                ModTargetKind::Post => {
                    self.posts.remove(&target.id);
                }
                ModTargetKind::Pdq => {
                    self.pdq_hashes.remove(&target.id);
                }
                ModTargetKind::Unknown(_) => {}
            }
        }
    }

    /// 累積表現の ModList 1 件から現在状態を作る(del 優先)。
    /// 版ごとの差分系列を持つ場合は `apply_mod_list_versions` を使うこと。
    pub fn from_mod_list(list: &ModList) -> Self {
        let mut out = Self::default();
        out.apply_version(list);
        out
    }

    pub fn contains_account(&self, account: &AccountId) -> bool {
        self.accounts.contains(account)
    }

    pub fn contains_post(&self, post_id: &[u8; 32]) -> bool {
        self.posts.contains(post_id)
    }

    pub fn contains_pdq(&self, hash: &[u8; 32]) -> bool {
        self.pdq_hashes.contains(hash)
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.posts.is_empty() && self.pdq_hashes.is_empty()
    }
}

/// ModList の版系列を最初から再生し、現在の対象集合を返す純粋ロジック。
///
/// `versions` は取得・受理した順に渡す。戻りが古い版への巻き戻しなら
/// `VersionRollback`、同じ版で内容が違えば `VersionConflict` を返す。
/// ネットワーク上は最新版だけが残る版つきオブジェクトだが、v1 の wire 表現は
/// add/del を累積集合として運ぶため、最新版 1 件だけを渡しても同じ現在状態になる。
pub fn apply_mod_list_versions<'a, I>(
    versions: I,
) -> kamelio_core::error::CoreResult<ModerationTargets>
where
    I: IntoIterator<Item = &'a ModList>,
{
    let mut current: Option<(u64, [u8; 32])> = None;
    let mut added = ModerationTargets::default();
    let mut deleted = ModerationTargets::default();
    for list in versions {
        let body = list.encode_body()?;
        let bytes = kamelio_cbor::encode(&body)?;
        let hash = sha256(&bytes);
        check_version(current, list.seq, hash)?;
        current = Some((list.seq, hash));
        // v1 の wire は「一度 del した対象を再 add しない」運用で累積する。
        // 現状態は全版の add 集合から全版の del 集合を引いたもので、
        // 後の版で同じ target を再 add しても del が勝つ(仕様の del 優先)。
        for target in &list.add {
            added.insert_target(target);
        }
        for target in &list.del {
            deleted.insert_target(target);
        }
    }
    let mut out = ModerationTargets::default();
    for account in &added.accounts {
        if !deleted.accounts.contains(account) {
            out.accounts.insert(*account);
        }
    }
    for post in &added.posts {
        if !deleted.posts.contains(post) {
            out.posts.insert(*post);
        }
    }
    for pdq in &added.pdq_hashes {
        if !deleted.pdq_hashes.contains(pdq) {
            out.pdq_hashes.insert(*pdq);
        }
    }
    Ok(out)
}

/// 表示判定の結果。優先度順に最初に当たったものだけを返す。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModerationDecision {
    /// 自分のブロック、または購読中 ModList の現在状態に一致した。
    Hidden,
    /// 折りたたんで表示する。
    Fold(ModerationFold),
    /// そのまま表示する。
    Show,
}

/// 折りたたみの理由と UI への表示材料。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModerationFold {
    /// 投稿者が付けた CW。値は cw テキスト。
    ContentWarning(String),
    /// この投稿へのフラグ。`sensitive_only` のときは category 3 のみ。
    PostFlags {
        count: usize,
        categories: Vec<u64>,
        sensitive_only: bool,
    },
    /// 投稿者アカウントへのフラグが閾値に達した。
    AccountFlags { count: usize, categories: Vec<u64> },
}

fn severe_category(category: u64) -> bool {
    matches!(
        category,
        MOD_CATEGORY_SPAM
            | MOD_CATEGORY_ILLEGAL
            | MOD_CATEGORY_HARASSMENT
            | MOD_CATEGORY_CSAM
            | MOD_CATEGORY_NCII
    )
}

/// 表示判定に渡す、署名者アカウントが確定した ModFlag。
/// 同じアカウントが同じ対象へ重複して付けたフラグは 1 件として数える。
#[derive(Clone)]
pub struct AuthoredModFlag {
    pub author: AccountId,
    pub flag: ModFlag,
}

/// センシティブ(category 3)のみのフラグが付いた投稿の表示方針。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensitiveMode {
    Fold,
    Show,
    Hide,
}

/// 利用者ごとのローカル表示ポリシー。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModerationPolicy {
    pub post_flag_threshold: usize,
    pub account_flag_threshold: usize,
    pub sensitive_mode: SensitiveMode,
}

impl Default for ModerationPolicy {
    fn default() -> Self {
        Self {
            post_flag_threshold: POST_FLAG_FOLD_THRESHOLD,
            account_flag_threshold: ACCOUNT_FLAG_FOLD_THRESHOLD,
            sensitive_mode: SensitiveMode::Fold,
        }
    }
}

/// 投稿 1 件の表示判定。入力のフラグは呼び出し側が信頼集合(直接フォロー)で
/// 絞り、署名検証を済ませたものだけを渡すこと。
///
/// 優先度: 自分のブロック → 購読 ModList → cw → 投稿フラグ →
/// アカウントフラグ → 素通し。category 5 と未知 category/kind は集計しない。
/// 件数はフラグの個数ではなく署名者アカウントの人数で数える。
/// 同じ (署名者, 対象) に `MOD_CATEGORY_RETRACT` がある場合、その撤回時刻以下の
/// フラグは無効(取り消し済み)として集計から除外する。
pub fn apply_moderation(
    post_id: &[u8; 32],
    author: &AccountId,
    own_blocks: &ModerationTargets,
    subscribed_lists: &[ModerationTargets],
    cw: Option<&str>,
    trusted_flags: &[AuthoredModFlag],
) -> ModerationDecision {
    apply_moderation_with_policy(
        post_id,
        author,
        own_blocks,
        subscribed_lists,
        cw,
        trusted_flags,
        &ModerationPolicy::default(),
    )
}

/// 利用者ポリシー(`ModerationPolicy`)付きで投稿 1 件の表示を判定する。
pub fn apply_moderation_with_policy(
    post_id: &[u8; 32],
    author: &AccountId,
    own_blocks: &ModerationTargets,
    subscribed_lists: &[ModerationTargets],
    cw: Option<&str>,
    trusted_flags: &[AuthoredModFlag],
    policy: &ModerationPolicy,
) -> ModerationDecision {
    if own_blocks.contains_account(author) || own_blocks.contains_post(post_id) {
        return ModerationDecision::Hidden;
    }
    if subscribed_lists
        .iter()
        .any(|targets| targets.contains_account(author) || targets.contains_post(post_id))
    {
        return ModerationDecision::Hidden;
    }
    if let Some(text) = cw {
        if !text.is_empty() {
            return ModerationDecision::Fold(ModerationFold::ContentWarning(text.to_string()));
        }
    }

    // (署名者, 対象種別, 対象 ID) ごとの最新の撤回時刻を求める。
    // 同じ秒にフラグと撤回が並んだ場合は撤回を優先(created_at <= retract_at を除外)。
    let mut retracted_at: std::collections::HashMap<(AccountId, u8, [u8; 32]), u64> =
        std::collections::HashMap::new();
    for authored in trusted_flags {
        let flag = &authored.flag;
        if flag.category != MOD_CATEGORY_RETRACT {
            continue;
        }
        let kind_tag = match flag.target_kind {
            ModTargetKind::Post if flag.target == *post_id => 1u8,
            ModTargetKind::Account if flag.target == *author => 2u8,
            _ => continue,
        };
        let key = (authored.author, kind_tag, flag.target);
        let entry = retracted_at.entry(key).or_insert(0);
        if flag.created_at > *entry {
            *entry = flag.created_at;
        }
    }

    let mut post_severe_authors = BTreeSet::new();
    let mut post_severe_categories = BTreeSet::new();
    let mut post_sensitive_authors = BTreeSet::new();
    let mut account_severe_authors = BTreeSet::new();
    let mut account_severe_categories = BTreeSet::new();
    for authored in trusted_flags {
        let flag = &authored.flag;
        let kind_tag = match flag.target_kind {
            ModTargetKind::Post if flag.target == *post_id => 1u8,
            ModTargetKind::Account if flag.target == *author => 2u8,
            _ => continue,
        };
        if let Some(&cut) = retracted_at.get(&(authored.author, kind_tag, flag.target)) {
            if flag.created_at <= cut {
                continue;
            }
        }
        if severe_category(flag.category) {
            if kind_tag == 1 {
                post_severe_authors.insert(authored.author);
                post_severe_categories.insert(flag.category);
            } else {
                account_severe_authors.insert(authored.author);
                account_severe_categories.insert(flag.category);
            }
        } else if flag.category == MOD_CATEGORY_SENSITIVE && kind_tag == 1 {
            post_sensitive_authors.insert(authored.author);
        }
    }
    let post_severe = post_severe_authors.len();
    let post_sensitive = post_sensitive_authors.len();
    let account_severe = account_severe_authors.len();
    let post_th = policy.post_flag_threshold.max(1);
    let account_th = policy.account_flag_threshold.max(1);

    if post_severe >= post_th {
        return ModerationDecision::Fold(ModerationFold::PostFlags {
            count: post_severe,
            categories: post_severe_categories.into_iter().collect(),
            sensitive_only: false,
        });
    }
    if post_sensitive > 0 {
        match policy.sensitive_mode {
            SensitiveMode::Hide => return ModerationDecision::Hidden,
            SensitiveMode::Fold => {
                return ModerationDecision::Fold(ModerationFold::PostFlags {
                    count: post_sensitive,
                    categories: vec![MOD_CATEGORY_SENSITIVE],
                    sensitive_only: true,
                });
            }
            SensitiveMode::Show => {}
        }
    }
    if account_severe >= account_th {
        return ModerationDecision::Fold(ModerationFold::AccountFlags {
            count: account_severe,
            categories: account_severe_categories.into_iter().collect(),
        });
    }
    ModerationDecision::Show
}

impl Client {
    /// 自分の ModList の最新状態(永続化されている編集累積)。
    pub fn own_mod_list(&self) -> &ModList {
        &self.own_mod_list
    }

    /// 自分の ModList の現在の対象集合。
    pub fn own_mod_list_targets(&self) -> ModerationTargets {
        ModerationTargets::from_mod_list(&self.own_mod_list)
    }

    pub(crate) fn restore_own_mod_list(&mut self, list: ModList) {
        self.own_mod_list = list;
    }

    /// ノードから取得した自分の最新 ModList(ルート鍵署名検証済み)を取り込む(複数端末同期用)。
    /// 手元の seq より新しい場合だけ採用し、true を返す。
    pub fn adopt_own_mod_list(&mut self, list: ModList) -> bool {
        if list.seq <= self.own_mod_list.seq {
            return false;
        }
        self.own_mod_list = list;
        true
    }

    fn sign_and_commit_own_mod_list(&mut self, next: ModList) -> ClientResult<Vec<u8>> {
        let signed = SignedObject::sign(next.clone(), self.account().root().signing_key())
            .map_err(ClientError::Core)?;
        let envelope = signed.encode_envelope().map_err(ClientError::Core)?;
        self.own_mod_list = next;
        Ok(envelope)
    }

    /// 自分の ModList に add/del を積み、seq を進めて署名済みエンベロープを作る。
    ///
    /// 変更がなければ `None`。このメソッドはクライアント状態を前進させるため、
    /// 返したエンベロープを `distribute_mod_list` で put する前に、必ず
    /// `export_state` → Vault 永続化を完了させること(§15.7)。del は過去の add の
    /// 取り消しで、判定上は常に del が勝つ。v1 では del 済み対象の再 add は
    /// 効かないため、入力エラーとして拒否する。
    pub fn prepare_mod_list_update(
        &mut self,
        add: &[ModTarget],
        del: &[ModTarget],
        now: u64,
    ) -> ClientResult<Option<Vec<u8>>> {
        let mut next = self.own_mod_list.clone();
        let mut changed = false;
        for target in add {
            if !target.is_known() {
                return Err(ClientError::InvalidModerationInput(
                    "unknown mod target kind",
                ));
            }
            if next.del.contains(target) {
                return Err(ClientError::InvalidModerationInput(
                    "deleted mod target cannot be re-added",
                ));
            }
            if !next.add.contains(target) {
                next.add.push(target.clone());
                changed = true;
            }
        }
        for target in del {
            if !target.is_known() {
                return Err(ClientError::InvalidModerationInput(
                    "unknown mod target kind",
                ));
            }
            // del は過去の add の取り消し。add の無い対象に del を積んでも
            // 現状態は変わらないので、容量を消費するだけの無効操作は積まない。
            if next.add.contains(target) && !next.del.contains(target) {
                next.del.push(target.clone());
                changed = true;
            }
        }
        if !changed {
            return Ok(None);
        }
        if next.target_count() > MOD_LIST_MAX_TARGETS_PER_VERSION {
            return Err(ClientError::InvalidModerationInput(
                "mod list target capacity",
            ));
        }
        next.seq = next
            .seq
            .checked_add(1)
            .ok_or(ClientError::InvalidModerationInput("mod list seq overflow"))?;
        next.updated_at = now;
        self.sign_and_commit_own_mod_list(next).map(Some)
    }

    /// 内容を変えずに seq だけ進めた新版を作る(TTL 更新用)。
    /// 返したエンベロープを put する前に Vault 永続化を済ませること。
    pub fn prepare_mod_list_renewal(&mut self, now: u64) -> ClientResult<Vec<u8>> {
        let mut next = self.own_mod_list.clone();
        next.seq = next
            .seq
            .checked_add(1)
            .ok_or(ClientError::InvalidModerationInput("mod list seq overflow"))?;
        next.updated_at = now;
        self.sign_and_commit_own_mod_list(next)
    }

    /// 署名済み ModList をノードに put する。呼び出し前に Vault 永続化を済ませること。
    pub fn distribute_mod_list<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        object: &[u8],
        seq: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        client
            .put_object(kinds::MOD_LIST, account, seq, object, expires_at)
            .map_err(|_| ClientError::Network)
    }

    /// ModFlag を端末鍵で署名し、配布用エンベロープを返す。
    ///
    /// フラグは投稿と同じく端末の公開発言とし、ルート鍵の用途を増やさない。
    /// 不変オブジェクトでクライアントの連鎖状態は進まないが、公開記録をアプリ
    /// データに残す場合は投稿と同じく永続化してから配布すること。
    pub fn publish_mod_flag(
        &self,
        target: &ModTarget,
        category: u64,
        comment: &str,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        if !matches!(target.kind, ModTargetKind::Account | ModTargetKind::Post) {
            return Err(ClientError::InvalidModerationInput(
                "unsupported mod flag target kind",
            ));
        }
        if !is_known_mod_category(category) {
            return Err(ClientError::InvalidModerationInput("unknown mod category"));
        }
        if comment.chars().count() > MOD_FLAG_MAX_COMMENT_CHARS {
            return Err(ClientError::InvalidModerationInput(
                "mod flag comment capacity",
            ));
        }
        let flag = ModFlag {
            target_kind: target.kind.clone(),
            target: target.id,
            category,
            created_at: now,
            comment: comment.to_string(),
        };
        let signed = SignedObject::sign(flag, self.account().device().signing_key())
            .map_err(ClientError::Core)?;
        signed.encode_envelope().map_err(ClientError::Core)
    }

    /// 他アカウントの ModList を取得し、ルート鍵で署名検証する(ゲート未適用)。
    /// 戻り値は (payload, 元エンベロープの SHA-256)。
    pub fn fetch_mod_list_with_root_raw<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<(ModList, [u8; 32])>> {
        let Some((_ver, bytes)) = client
            .get_object(kinds::MOD_LIST, account)
            .map_err(|_| ClientError::Network)?
        else {
            return Ok(None);
        };
        let signed: SignedObject<ModList> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        // body には account を持たない。署名者 key_id がアカウント ID と一致することが
        // 帰属の根拠になる(ルート鍵ローテーション後は現行仕様の対象外)。
        if signed.signer != *account {
            return Err(ClientError::Verification);
        }
        let hash = sha256(&bytes);
        Ok(Some((signed.payload, hash)))
    }

    /// 取得・署名検証済みの ModList を §17 の巻き戻しゲートに通す。
    pub fn accept_mod_list_gate(
        &mut self,
        account: &AccountId,
        version: u64,
        hash: [u8; 32],
    ) -> ClientResult<()> {
        self.gate
            .check_and_accept(kinds::MOD_LIST, account, version, hash)
            .map_err(ClientError::Core)
    }

    /// 他アカウントの ModList を取得・検証し、巻き戻しゲートに通す。
    pub fn fetch_mod_list_gated<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<ModList>> {
        let Some((list, hash)) = Self::fetch_mod_list_with_root_raw(client, account, root_vk)?
        else {
            return Ok(None);
        };
        self.accept_mod_list_gate(account, list.seq, hash)?;
        Ok(Some(list))
    }

    /// アカウント ID だけから ModList を取得・検証する(発見用ルート鍵経由)。
    pub fn fetch_mod_list_by_account<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<Option<ModList>> {
        let Some(root_vk) = Self::fetch_root_key(client, account)? else {
            return Ok(None);
        };
        self.fetch_mod_list_gated(client, account, &root_vk)
    }
}

/// ModFlag のオブジェクトキー: account(32) || SHA-256(envelope)(32)。
/// 内容アドレスなので、同じフラグの再公開は同じキーになり重複しない。
pub fn mod_flag_key(account: &AccountId, envelope: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(MOD_FLAG_KEY_LEN);
    key.extend_from_slice(account);
    key.extend_from_slice(&sha256(envelope));
    key
}

/// 署名済み ModFlag をノードに put する。version は不変オブジェクトなので 1。
pub fn distribute_mod_flag<S: Read + Write>(
    client: &mut NodeClient<S>,
    account: &AccountId,
    object: &[u8],
    expires_at: u64,
) -> ClientResult<()> {
    let key = mod_flag_key(account, object);
    client
        .put_object(kinds::MOD_FLAG, &key, 1, object, expires_at)
        .map_err(|_| ClientError::Network)
}

/// ModFlag の端末検証が失敗した理由。
///
/// `InvalidObject` はオブジェクトのバイト列から一意に決まる失敗(署名が
/// その signer の鍵に対して不正など)で、内容アドレスの鍵ごと negative cache
/// してよいもの。`DeviceListContext` は現在の端末リスト・時刻に依存する失敗
/// (端末がリストに無い・まだ有効でないなど)で、端末リストの更新後に
/// 再検証しなければならないもの。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModFlagVerifyError {
    InvalidObject,
    DeviceListContext,
}

impl std::fmt::Display for ModFlagVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ModFlagVerifyError {}

/// ModFlag の署名が `account` の有効な端末鍵によるものか検証する。
/// フラグ本体は作者・端末を持たないため、帰属はエンベロープの signer と
/// 端末リストの検証鍵の key_id の一致で閉じる。
pub fn verify_mod_flag_with_device_list(
    obj: &SignedObject<ModFlag>,
    account: &AccountId,
    list: &DeviceList,
    now: u64,
) -> Result<kamelio_core::keys::DeviceId, ModFlagVerifyError> {
    if list.account != *account {
        return Err(ModFlagVerifyError::DeviceListContext);
    }
    let Some(entry) = list
        .devices
        .iter()
        .find(|d| key_id_of_bytes(&d.verify_key) == obj.signer)
    else {
        return Err(ModFlagVerifyError::DeviceListContext);
    };
    list.device_valid(&entry.device_id, now)
        .map_err(|_| ModFlagVerifyError::DeviceListContext)?;
    let vk = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&entry.verify_key)
        .map_err(|_| ModFlagVerifyError::DeviceListContext)?;
    if kamelio_core::keys::device_id_of(&vk) != entry.device_id {
        return Err(ModFlagVerifyError::DeviceListContext);
    }
    // signer の key_id に対応する検証鍵は端末リストの更新で変わらない。
    // その鍵に対する署名の不正は、この内容アドレスのオブジェクトが恒久的に
    // 不正であることを意味する。
    obj.verify(&vk)
        .map_err(|_| ModFlagVerifyError::InvalidObject)?;
    Ok(entry.device_id)
}

/// 2 つの予算(アカウント・ラウンド全体)から同じバイト数を原子的に引く。
fn take_budget_bytes(
    account_budget: &mut ModFlagFetchBudget,
    round_budget: &mut ModFlagFetchBudget,
    bytes: usize,
) -> bool {
    // 受信済みのバイトは、一方の予算を超えて取得を打ち切る場合でも両方に計上する。
    // 超えた側だけを 0 にし他方を減らさないと、アカウント境界/ラウンド境界のどちらかで
    // 同じバイトを二度使えてしまう。
    let fits = bytes <= account_budget.bytes_left && bytes <= round_budget.bytes_left;
    account_budget.bytes_left -= bytes.min(account_budget.bytes_left);
    round_budget.bytes_left -= bytes.min(round_budget.bytes_left);
    fits
}

/// 2 つの予算(アカウント・ラウンド全体)から 1 件分を原子的に引く。
fn take_budget_object(
    account_budget: &mut ModFlagFetchBudget,
    round_budget: &mut ModFlagFetchBudget,
) -> bool {
    if account_budget.objects_left == 0 || round_budget.objects_left == 0 {
        return false;
    }
    account_budget.objects_left -= 1;
    round_budget.objects_left -= 1;
    true
}

/// ModFlag の生オブジェクトを列挙・取得する。返り値は (key, version, object_bytes)。
/// キーが account に属すること・内容ハッシュと一致すること・サイズ上限だけはここで絞る。
/// 署名検証は `verify_mod_flag_with_device_list` で別途行う。
///
/// この薄い API はプロトコルの保持上限まで取る。タイムライン同期のように
/// 1 ラウンドの CPU/帯域を抑える必要がある経路は
/// `fetch_mod_flag_objects_limited` を使うこと。
#[allow(clippy::type_complexity)]
pub fn fetch_mod_flag_objects<S: Read + Write>(
    client: &mut NodeClient<S>,
    account: &AccountId,
) -> ClientResult<Vec<(Vec<u8>, u64, Vec<u8>)>> {
    let mut account_budget =
        ModFlagFetchBudget::new(MAX_MOD_FLAGS_PER_ACCOUNT, MAX_FETCH_MOD_FLAG_BYTES);
    let mut round_budget =
        ModFlagFetchBudget::new(MAX_MOD_FLAGS_PER_ACCOUNT, MAX_FETCH_MOD_FLAG_BYTES);
    let skip_keys = HashSet::new();
    fetch_mod_flag_objects_limited(
        client,
        account,
        &skip_keys,
        &mut account_budget,
        &mut round_budget,
    )
}

/// 予算つき ModFlag 取得の結果。`objects` は内容アドレスと形式の検査に通った
/// 生オブジェクト。`invalid_object_keys` は内容アドレスに対応する正規の bytes が
/// 決定論的に不正な鍵(誰が返しても同じなので恒久 negative cache できる)。
/// `invalid_node_keys` はハッシュ不一致など、この応答を返したノード固有の不正な鍵
/// (同じノードへの再取得は止めるが、他のノードは正しい bytes を持ちうる)。
#[derive(Clone, Debug, Default)]
#[allow(clippy::type_complexity)]
pub struct ModFlagFetchReport {
    pub objects: Vec<(Vec<u8>, u64, Vec<u8>)>,
    pub invalid_object_keys: Vec<Vec<u8>>,
    pub invalid_node_keys: Vec<Vec<u8>>,
    /// 残り予算を超える応答フレームを本文まで読まずに切断した。
    /// 接続は応答境界へ再同期できないので、呼び出し側は再利用しないこと。
    pub transport_broken: bool,
    /// 次回の一覧を再開する位置(この値以上の鍵から列挙する)。
    /// `None` は一覧を末尾まで走査できた(または先頭からやり直すべき)ことを表す。
    /// 予算切れ・ページ上限・未取得鍵で中断したときだけ `Some` になる。
    /// 呼び出し側はノード×著者ごとに保持し、`None` で破棄する。
    pub next_start: Option<Vec<u8>>,
}

/// 予算つきの ModFlag 取得。`skip_keys` は既に検証済みで保持している鍵と、
/// この端末で不正と確定した鍵(negative cache)を渡し、再取得・再検証を避ける。
///
/// 件数予算は一覧で追いかける鍵を確定した時点で消費する。その後の取得失敗・
/// CBOR デコード失敗・署名検証失敗でも枠は戻さない。これは仕様上の件数制限ではなく、
/// 1 回の同期で使ってよい CPU/帯域の硬い予算である。バイト予算には応答フレームを
/// 実ワイヤ長で計上し、不正で捨てるオブジェクトやエラー応答・decode 不能な応答も含める。
#[allow(clippy::type_complexity)]
pub fn fetch_mod_flag_objects_limited<S: Read + Write>(
    client: &mut NodeClient<S>,
    account: &AccountId,
    skip_keys: &HashSet<Vec<u8>>,
    account_budget: &mut ModFlagFetchBudget,
    round_budget: &mut ModFlagFetchBudget,
) -> ClientResult<Vec<(Vec<u8>, u64, Vec<u8>)>> {
    fetch_mod_flag_objects_limited_report(client, account, skip_keys, account_budget, round_budget)
        .map(|report| report.objects)
}

/// `fetch_mod_flag_objects_limited` と同じ取得を行い、捨てた不正オブジェクトを
/// 恒久(内容由来)とノード固有に分けて報告する。
#[allow(clippy::type_complexity)]
pub fn fetch_mod_flag_objects_limited_report<S: Read + Write>(
    client: &mut NodeClient<S>,
    account: &AccountId,
    skip_keys: &HashSet<Vec<u8>>,
    account_budget: &mut ModFlagFetchBudget,
    round_budget: &mut ModFlagFetchBudget,
) -> ClientResult<ModFlagFetchReport> {
    fetch_mod_flag_objects_limited_report_from(
        client,
        account,
        None,
        skip_keys,
        account_budget,
        round_budget,
    )
}

/// 固定長 64 バイトの鍵 `key` の直後から列挙を再開するための `start`。
/// inclusive な `start` に `key` ではなく `key || 0x00` を渡すと、鍵空間では
/// `key` 以上の鍵のうち `key` 自身を飛ばして後ろだけが返る。
fn advance_after_key(key: &[u8]) -> Vec<u8> {
    let mut next = Vec::with_capacity(key.len() + 1);
    next.extend_from_slice(key);
    next.push(0);
    next
}

/// `fetch_mod_flag_objects_limited_report` と同じ取得を、一覧の再開位置
/// `start_at`(inclusive)から行う。返り値の `next_start` は次回の再開位置で、
/// 一覧を末尾まで走査できたときは `None`(先頭からやり直す)。
///
/// 既に検証済み/不正確定の鍵だけを含むページは新しい鍵のページ上限とは別の
/// 予算(`MAX_MOD_FLAG_SKIPPED_SCAN_PAGES`)で読み飛ばし、大量のデコイが一覧の
/// 先頭を占めても本物のフラグの手前で恒久的に止まらないようにする。
/// 一覧・取得の実ワイヤ長は従来どおりアカウント/ラウンドのバイト予算へ計上し、
/// 予算切れで中断した位置は `next_start` に残す(呼び出し側が保持して再開する)。
#[allow(clippy::type_complexity)]
pub fn fetch_mod_flag_objects_limited_report_from<S: Read + Write>(
    client: &mut NodeClient<S>,
    account: &AccountId,
    start_at: Option<&[u8]>,
    skip_keys: &HashSet<Vec<u8>>,
    account_budget: &mut ModFlagFetchBudget,
    round_budget: &mut ModFlagFetchBudget,
) -> ClientResult<ModFlagFetchReport> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    let mut start: Option<Vec<u8>> = start_at.map(|s| s.to_vec());
    // 一覧を次回どこから再開するか。None は末尾到達(先頭からやり直す)。
    let mut resume: Option<Vec<u8>> = start.clone();
    let mut stop = false;
    let mut transport_broken = false;
    let mut new_key_pages = 0usize;
    let mut skipped_pages = 0usize;
    let max_loop_pages = MAX_MOD_FLAG_LIST_PAGES + MAX_MOD_FLAG_SKIPPED_SCAN_PAGES;
    for _ in 0..max_loop_pages {
        if stop
            || keys.len() >= MAX_MOD_FLAGS_PER_ACCOUNT
            || account_budget.exhausted()
            || round_budget.exhausted()
            || new_key_pages >= MAX_MOD_FLAG_LIST_PAGES
            || skipped_pages >= MAX_MOD_FLAG_SKIPPED_SCAN_PAGES
        {
            break;
        }
        let max_wire_bytes = account_budget.bytes_left.min(round_budget.bytes_left);
        let measured = client.list_objects_from_metered(
            kinds::MOD_FLAG,
            account,
            start.as_deref(),
            max_wire_bytes,
        );
        // 成功・空ページ・プロトコルエラー・decode 不能を問わず、受信した
        // フレームはここで計上する。予算超過で切断した場合も残量まで進む。
        take_budget_bytes(account_budget, round_budget, measured.wire_bytes);
        if measured.over_budget {
            transport_broken = true;
            break;
        }
        let page = measured.result.map_err(|_| ClientError::Network)?;
        if page.is_empty() {
            // 末尾まで到達した。次回は先頭からやり直して新着も拾う。
            resume = None;
            break;
        }
        let overlong_page = page.len() > MAX_MOD_FLAG_LIST_PAGE_ENTRIES;
        let mut progressed = false;
        let mut last_valid: Option<Vec<u8>> = None;
        let mut page_has_new = false;
        let mut page_stop_key: Option<Vec<u8>> = None;
        for (index, (key, _ver)) in page.into_iter().enumerate() {
            // 正直なノードの 1 ページは 512 件まで。それより長い応答は、
            // 超過分を読まずにこのノードへのページングを打ち切る
            // (応答フレーム全体は既に予算へ計上済み)。
            if index >= MAX_MOD_FLAG_LIST_PAGE_ENTRIES {
                continue;
            }
            // start は inclusive。古いノードが start を無視して先頭から返した場合は
            // 既知の手前側を落とし、進展がなければページングを打ち切る。
            if start
                .as_ref()
                .is_some_and(|s| key.as_slice() < s.as_slice())
                || key.len() != MOD_FLAG_KEY_LEN
                || !key.starts_with(account)
                || !seen.insert(key.clone())
            {
                continue;
            }
            // 取得しない既知/不正鍵でもページは前へ進む。
            progressed = true;
            last_valid = Some(key.clone());
            if skip_keys.contains(&key) {
                continue;
            }
            if !take_budget_object(account_budget, round_budget) {
                stop = true;
                // この鍵は取得していないので、次回はこの鍵から再開する。
                page_stop_key = Some(key);
                break;
            }
            keys.push(key.clone());
            page_has_new = true;
            if keys.len() >= MAX_MOD_FLAGS_PER_ACCOUNT {
                stop = true;
                page_stop_key = Some(advance_after_key(&key));
                break;
            }
        }
        if !progressed {
            // 古いノードが start を無視して既知の手前だけを返したか、
            // 有効な鍵が無いページ。先頭からやり直す。
            resume = None;
            break;
        }
        if page_has_new {
            new_key_pages += 1;
        } else {
            skipped_pages += 1;
        }
        if stop {
            if let Some(key) = page_stop_key {
                resume = Some(key);
            }
            break;
        }
        if overlong_page {
            // 位置は進めず、このノードへのページングを打ち切る。
            break;
        }
        let next_boundary = last_valid.map(|key| advance_after_key(&key));
        resume = next_boundary.clone();
        start = next_boundary;
        if new_key_pages >= MAX_MOD_FLAG_LIST_PAGES
            || skipped_pages >= MAX_MOD_FLAG_SKIPPED_SCAN_PAGES
        {
            break;
        }
    }

    let mut out = Vec::new();
    let mut invalid_object_keys = HashSet::new();
    let mut invalid_node_keys = HashSet::new();
    let mut fetched = HashSet::new();
    let mut first_unfetched: Option<Vec<u8>> = None;
    let mut fetching = true;
    for chunk in keys.chunks(kamelio_net::protocol::MAX_BATCH_KEYS) {
        if !fetching || account_budget.exhausted() || round_budget.exhausted() {
            if first_unfetched.is_none() {
                first_unfetched = chunk.first().cloned();
            }
            break;
        }
        let mut chunk_handled: HashSet<Vec<u8>> = HashSet::new();
        let max_wire_bytes = account_budget.bytes_left.min(round_budget.bytes_left);
        let measured = client.get_objects_metered(kinds::MOD_FLAG, chunk, max_wire_bytes);
        take_budget_bytes(account_budget, round_budget, measured.wire_bytes);
        if measured.over_budget {
            transport_broken = true;
            if first_unfetched.is_none() {
                first_unfetched = chunk.first().cloned();
            }
            break;
        }
        let items = match measured.result {
            Ok(items) => items,
            Err(kamelio_net::client::NetError::NodeError(_)) => {
                // バッチを知らない古いノードでは 1 件ずつ取る。
                let mut single = Vec::new();
                for key in chunk {
                    if account_budget.exhausted() || round_budget.exhausted() {
                        fetching = false;
                        break;
                    }
                    let max_wire_bytes = account_budget.bytes_left.min(round_budget.bytes_left);
                    let measured = client.get_object_metered(kinds::MOD_FLAG, key, max_wire_bytes);
                    take_budget_bytes(account_budget, round_budget, measured.wire_bytes);
                    if measured.over_budget {
                        transport_broken = true;
                        fetching = false;
                        break;
                    }
                    match measured.result {
                        Ok(Some((version, object))) => {
                            single.push((key.clone(), version, object))
                        }
                        Ok(None) => {
                            // ノードが明示的に「無い」と答えた鍵は処理済みとする。
                            chunk_handled.insert(key.clone());
                        }
                        Err(_) => return Err(ClientError::Network),
                    }
                }
                single
            }
            Err(_) => return Err(ClientError::Network),
        };
        let requested: HashSet<&Vec<u8>> = chunk.iter().collect();
        for (key, version, object) in items {
            if !requested.contains(&key)
                || key.len() != MOD_FLAG_KEY_LEN
                || !key.starts_with(account)
            {
                // 未要求・形状不正のキーは後で一致する問い合わせが無いので
                // ノード別の負キャッシュに積まない(応答に任意長のキーを並べて
                // 呼び出し側のキャッシュを膨らませない)。
                continue;
            }
            chunk_handled.insert(key.clone());
            // 内容アドレスに合わない bytes は、そのノードの応答が不正なだけで、
            // 別のノードは正しい bytes を持ちうる。恒久の negative cache にはしない。
            if key.get(32..) != Some(&sha256(&object)[..]) {
                invalid_node_keys.insert(key);
                continue;
            }
            // ハッシュが合う bytes は誰が返しても同じ内容アドレスの正規オブジェクト。
            // サイズ・CBOR 形式に合わなければ恒久的に不正。
            if object.len() > MAX_MOD_FLAG_OBJECT_BYTES
                || SignedObject::<ModFlag>::decode_envelope(&object).is_err()
            {
                invalid_object_keys.insert(key);
                continue;
            }
            // version は内容ハッシュに入らないノード応答のメタデータ。正直なノードは
            // version != 1 の ModFlag put を拒否するので、正しい bytes に違う版を付ける
            // 応答はこのノード固有の不正であり、恒久の negative cache にはしない。
            if version != 1 {
                invalid_node_keys.insert(key);
                continue;
            }
            if !fetched.insert(key.clone()) {
                continue;
            }
            out.push((key, version, object));
        }
        // 応答が返らなかった鍵(バッチ応答の予算省略・取得途中の予算切れ)は
        // 取得済みとして扱わず、次回の再開位置をその鍵まで戻す。
        if first_unfetched.is_none() {
            if let Some(missing) = chunk.iter().find(|k| !chunk_handled.contains(*k)) {
                first_unfetched = Some(missing.clone());
            }
        }
    }
    let next_start = match (resume, first_unfetched) {
        (Some(a), Some(b)) => Some(if a <= b { a } else { b }),
        (a, b) => a.or(b),
    };
    Ok(ModFlagFetchReport {
        objects: out,
        invalid_object_keys: invalid_object_keys.into_iter().collect(),
        invalid_node_keys: invalid_node_keys.into_iter().collect(),
        transport_broken,
        next_start,
    })
}

/// 署名検証済みの ModFlag。
#[derive(Clone)]
pub struct VerifiedModFlag {
    /// フラグを公開したアカウント(キーの前半と同じ)。
    pub author: AccountId,
    pub key: Vec<u8>,
    pub object: SignedObject<ModFlag>,
}

impl Client {
    /// フォロー中アカウントの ModFlag を端末リストで検証して取得する。
    /// created_at の新しい順、アカウントあたり `MAX_MOD_FLAGS_PER_ACCOUNT` 件まで。
    pub fn fetch_verified_mod_flags<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
        now: u64,
        account_budget: &mut ModFlagFetchBudget,
        round_budget: &mut ModFlagFetchBudget,
    ) -> ClientResult<Vec<VerifiedModFlag>> {
        let Some(list) = self.fetch_device_list_gated(client, account, root_vk)? else {
            return Ok(Vec::new());
        };
        let skip_keys = HashSet::new();
        let raw = fetch_mod_flag_objects_limited(
            client,
            account,
            &skip_keys,
            account_budget,
            round_budget,
        )?;
        let mut out = Vec::new();
        for (key, _version, bytes) in raw {
            let Ok(obj) = SignedObject::<ModFlag>::decode_envelope(&bytes) else {
                continue;
            };
            if verify_mod_flag_with_device_list(&obj, account, &list, now).is_ok() {
                out.push(VerifiedModFlag {
                    author: *account,
                    key,
                    object: obj,
                });
            }
        }
        out.sort_by(|a, b| {
            b.object
                .payload
                .created_at
                .cmp(&a.object.payload.created_at)
                .then_with(|| a.key.cmp(&b.key))
        });
        out.truncate(MAX_MOD_FLAGS_PER_ACCOUNT);
        Ok(out)
    }
}

/// タイムライン同期でアカウントごとに取る公開オブジェクト。
#[derive(Default)]
pub struct AccountTimelineObjects {
    pub posts: Vec<(Vec<u8>, u64, Vec<u8>)>,
    pub mod_flags: Vec<(Vec<u8>, u64, Vec<u8>)>,
}

impl Client {
    /// フォロー中全アカウントの公開投稿と ModFlag を同じ同期単位で取得する。
    ///
    /// 投稿と同じく生オブジェクトを返す。署名・連鎖検証と ModFlag の端末検証は
    /// 呼び出し側で行う。エンジン側の高度なバッチ同期へ組み込むまでは、この
    /// API がクライアント層の最小限の同期経路になる。
    pub fn fetch_timeline_with_moderation<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        round_budget: &mut ModFlagFetchBudget,
    ) -> Vec<(AccountId, AccountTimelineObjects)> {
        let mut out = Vec::new();
        for account in &self.follows.accounts {
            let posts = Self::fetch_post_objects(client, account).unwrap_or_default();
            let mut account_budget = ModFlagFetchBudget::for_account();
            let skip_keys = HashSet::new();
            let mod_flags = fetch_mod_flag_objects_limited(
                client,
                account,
                &skip_keys,
                &mut account_budget,
                round_budget,
            )
            .unwrap_or_default();
            if !posts.is_empty() || !mod_flags.is_empty() {
                out.push((*account, AccountTimelineObjects { posts, mod_flags }));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::account::Account;
    use kamelio_core::objects::{MOD_CATEGORY_OTHER, MOD_LIST_MAX_TARGETS_PER_VERSION};

    fn target_account(n: u8) -> ModTarget {
        ModTarget::account([n; 32])
    }

    fn target_post(n: u8) -> ModTarget {
        ModTarget::post([n; 32])
    }

    fn flag_by(
        author: [u8; 32],
        kind: ModTargetKind,
        target: [u8; 32],
        category: u64,
    ) -> AuthoredModFlag {
        AuthoredModFlag {
            author,
            flag: ModFlag {
                target_kind: kind,
                target,
                category,
                created_at: 1000,
                comment: String::new(),
            },
        }
    }

    fn flag(kind: ModTargetKind, target: [u8; 32], category: u64) -> AuthoredModFlag {
        flag_by([8; 32], kind, target, category)
    }

    #[test]
    fn cumulative_application_del_wins_and_unknown_dropped() {
        let mut v1 = ModList::empty();
        v1.seq = 1;
        v1.add = vec![target_account(1), target_post(2)];
        let mut v2 = ModList::empty();
        v2.seq = 2;
        v2.del = vec![target_account(1)];
        v2.add = vec![ModTarget {
            kind: ModTargetKind::Unknown("future".into()),
            id: [9; 32],
        }];
        let state = apply_mod_list_versions([&v1, &v2]).unwrap();
        assert!(!state.contains_account(&[1; 32]));
        assert!(state.contains_post(&[2; 32]));
        assert_eq!(state.accounts.len() + state.posts.len(), 1);

        // 一度 del に入った対象は、後の版で add に再び現れても del が勝つ。
        let mut v3 = ModList::empty();
        v3.seq = 3;
        v3.add = vec![target_account(1)];
        let state = apply_mod_list_versions([&v1, &v2, &v3]).unwrap();
        assert!(!state.contains_account(&[1; 32]));
    }

    #[test]
    fn version_rollback_and_conflict_rejected() {
        let mut v1 = ModList::empty();
        v1.seq = 1;
        let mut v2 = ModList::empty();
        v2.seq = 2;
        assert!(matches!(
            apply_mod_list_versions([&v2, &v1]),
            Err(kamelio_core::error::CoreError::VersionRollback { .. })
        ));
        let mut conflict = v1.clone();
        conflict.add.push(target_account(9));
        assert!(matches!(
            apply_mod_list_versions([&v1, &conflict]),
            Err(kamelio_core::error::CoreError::VersionConflict(1))
        ));
        assert!(apply_mod_list_versions([&v1, &v1]).is_ok());
    }

    #[test]
    fn moderation_decision_priority_and_thresholds() {
        let author = [1; 32];
        let post = [2; 32];
        let mut blocks = ModerationTargets::default();
        blocks.accounts.insert(author);
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], Some("cw"), &[]),
            ModerationDecision::Hidden
        );

        let blocks = ModerationTargets::default();
        let mut list = ModerationTargets::default();
        list.posts.insert(post);
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[list], Some("cw"), &[]),
            ModerationDecision::Hidden
        );

        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], Some("注意"), &[]),
            ModerationDecision::Fold(ModerationFold::ContentWarning("注意".into()))
        );

        let severe = flag(ModTargetKind::Post, post, MOD_CATEGORY_SPAM);
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &[severe]),
            ModerationDecision::Fold(ModerationFold::PostFlags {
                count: 1,
                categories: vec![MOD_CATEGORY_SPAM],
                sensitive_only: false,
            })
        );

        // 緊急の違法コンテンツ(児童の性的虐待・搾取/同意のない性的画像)も
        // 投稿フラグ 1 件から折りたたむ。
        for urgent_category in [MOD_CATEGORY_CSAM, MOD_CATEGORY_NCII] {
            let urgent = flag(ModTargetKind::Post, post, urgent_category);
            assert_eq!(
                apply_moderation(&post, &author, &blocks, &[], None, &[urgent]),
                ModerationDecision::Fold(ModerationFold::PostFlags {
                    count: 1,
                    categories: vec![urgent_category],
                    sensitive_only: false,
                })
            );
        }

        let sensitive = flag(ModTargetKind::Post, post, MOD_CATEGORY_SENSITIVE);
        assert_eq!(
            apply_moderation(
                &post,
                &author,
                &blocks,
                &[],
                None,
                std::slice::from_ref(&sensitive)
            ),
            ModerationDecision::Fold(ModerationFold::PostFlags {
                count: 1,
                categories: vec![MOD_CATEGORY_SENSITIVE],
                sensitive_only: true,
            })
        );

        // cw はフラグより先、投稿フラグはアカウントフラグより先。
        assert_eq!(
            apply_moderation(
                &post,
                &author,
                &blocks,
                &[],
                Some("注意"),
                std::slice::from_ref(&sensitive)
            ),
            ModerationDecision::Fold(ModerationFold::ContentWarning("注意".into()))
        );
        let account_flags = [
            flag(ModTargetKind::Account, author, MOD_CATEGORY_SPAM),
            flag_by(
                [9; 32],
                ModTargetKind::Account,
                author,
                MOD_CATEGORY_ILLEGAL,
            ),
        ];
        let post_and_account = [
            flag(ModTargetKind::Post, post, MOD_CATEGORY_SPAM),
            flag(ModTargetKind::Account, author, MOD_CATEGORY_ILLEGAL),
            flag(ModTargetKind::Account, author, MOD_CATEGORY_HARASSMENT),
        ];
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &post_and_account),
            ModerationDecision::Fold(ModerationFold::PostFlags {
                count: 1,
                categories: vec![MOD_CATEGORY_SPAM],
                sensitive_only: false,
            })
        );
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &account_flags),
            ModerationDecision::Fold(ModerationFold::AccountFlags {
                count: 2,
                categories: vec![MOD_CATEGORY_SPAM, MOD_CATEGORY_ILLEGAL],
            })
        );

        // 未知の kind/category と、アカウント対象の category 3 は集計しない。
        let invalid = [
            flag(
                ModTargetKind::Unknown("future".into()),
                post,
                MOD_CATEGORY_SPAM,
            ),
            flag(ModTargetKind::Post, post, 99),
            flag(ModTargetKind::Account, author, MOD_CATEGORY_SENSITIVE),
        ];
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &invalid),
            ModerationDecision::Show
        );

        let other = flag(ModTargetKind::Post, post, MOD_CATEGORY_OTHER);
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &[other]),
            ModerationDecision::Show
        );

        let one = flag(ModTargetKind::Account, author, MOD_CATEGORY_HARASSMENT);
        assert_eq!(
            apply_moderation(
                &post,
                &author,
                &blocks,
                &[],
                None,
                std::slice::from_ref(&one)
            ),
            ModerationDecision::Show
        );
        // 同じ署名者の重複フラグは 1 人分。閾値は別の署名者がそろったときだけ。
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &[one.clone(), one]),
            ModerationDecision::Show
        );
        let two = flag_by(
            [9; 32],
            ModTargetKind::Account,
            author,
            MOD_CATEGORY_HARASSMENT,
        );
        assert_eq!(
            apply_moderation(
                &post,
                &author,
                &blocks,
                &[],
                None,
                &[
                    flag(ModTargetKind::Account, author, MOD_CATEGORY_HARASSMENT),
                    two
                ]
            ),
            ModerationDecision::Fold(ModerationFold::AccountFlags {
                count: 2,
                categories: vec![MOD_CATEGORY_HARASSMENT],
            })
        );
    }

    #[test]
    fn own_mod_list_update_bounds_and_snapshot() {
        let created = Account::create(1000).unwrap();
        let entropy = created.recovery_phrase.to_entropy().unwrap();
        let mut client = Client::new(created.account, 1, 1);
        let target = target_account(7);
        let env = client
            .prepare_mod_list_update(std::slice::from_ref(&target), &[], 1100)
            .unwrap()
            .unwrap();
        assert_eq!(client.own_mod_list().seq, 1);
        let signed = SignedObject::<ModList>::decode_envelope(&env).unwrap();
        signed
            .verify(&client.account().root().verifying_key())
            .unwrap();
        assert_eq!(signed.payload.add, vec![target.clone()]);

        // 取り消しは del に積み、del 済みの再 add は v1 では拒否。
        client
            .prepare_mod_list_update(&[], std::slice::from_ref(&target), 1200)
            .unwrap();
        assert!(matches!(
            client.prepare_mod_list_update(std::slice::from_ref(&target), &[], 1300),
            Err(ClientError::InvalidModerationInput(_))
        ));
        assert!(client.own_mod_list_targets().is_empty());

        // TTL 更新は内容を変えずに版だけ進める。
        client.prepare_mod_list_renewal(1250).unwrap();
        assert_eq!(client.own_mod_list().seq, 3);
        assert!(client.own_mod_list_targets().is_empty());

        let snapshot = client.export_state(&entropy).unwrap();
        let (restored, _) = Client::import_state(&snapshot).unwrap();
        assert_eq!(restored.own_mod_list().seq, 3);
        assert!(restored.own_mod_list_targets().is_empty());

        // PDQ 知覚ハッシュ(32 バイト)の add / del / 再生も同様に機能する。
        let pdq_target = ModTarget::pdq([0xabu8; 32]);
        client
            .prepare_mod_list_update(std::slice::from_ref(&pdq_target), &[], 1350)
            .unwrap()
            .unwrap();
        assert!(client.own_mod_list_targets().contains_pdq(&[0xabu8; 32]));
        let replayed = apply_mod_list_versions([client.own_mod_list()]).unwrap();
        assert!(replayed.contains_pdq(&[0xabu8; 32]));
        client
            .prepare_mod_list_update(&[], std::slice::from_ref(&pdq_target), 1400)
            .unwrap()
            .unwrap();
        assert!(!client.own_mod_list_targets().contains_pdq(&[0xabu8; 32]));

        // ModFlag は account / post のみ許可し、pdq は拒否する。
        assert!(matches!(
            client.publish_mod_flag(&pdq_target, MOD_CATEGORY_SPAM, "", 1450),
            Err(ClientError::InvalidModerationInput(_))
        ));

        let mut full = ModList::empty();
        full.add = (0..MOD_LIST_MAX_TARGETS_PER_VERSION)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&(i as u32).to_be_bytes());
                ModTarget::account(id)
            })
            .collect();
        assert!(full.encode_body().is_ok());
        full.del.push(target);
        assert!(full.encode_body().is_err());
    }

    #[test]
    fn publish_post_with_cw_marks_signed_post() {
        let created = Account::create(1000).unwrap();
        let mut client = Client::new(created.account, 1, 1);
        let env = client
            .publish_post_with_refs_and_cw("body", "public", Vec::new(), Some("閲覧注意"), 1400)
            .unwrap();
        let obj = SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(&env).unwrap();
        obj.verify(&client.account().device().verifying_key())
            .unwrap();
        assert_eq!(obj.payload.cw.as_deref(), Some("閲覧注意"));
    }

    #[test]
    fn mod_flag_publish_and_verify_with_device_list() {
        let created = Account::create(1000).unwrap();
        let client = Client::new(created.account, 1, 1);
        let account = client.account().account_id();
        let target = target_post(4);
        let env = client
            .publish_mod_flag(&target, MOD_CATEGORY_SPAM, "spam", 1500)
            .unwrap();
        let key = mod_flag_key(&account, &env);
        assert_eq!(key.len(), MOD_FLAG_KEY_LEN);
        assert_eq!(&key[..32], &account[..]);
        let obj = SignedObject::<ModFlag>::decode_envelope(&env).unwrap();
        let list = client.account().initial_device_list(1000, 14 * 86400);
        verify_mod_flag_with_device_list(&obj, &account, &list, 1500).unwrap();
        assert_eq!(obj.payload.category, MOD_CATEGORY_SPAM);
    }

    #[test]
    fn mod_flag_accepts_urgent_categories_and_rejects_unknown() {
        let created = Account::create(1000).unwrap();
        let client = Client::new(created.account, 1, 1);
        for category in [MOD_CATEGORY_CSAM, MOD_CATEGORY_NCII] {
            let env = client
                .publish_mod_flag(&target_post(4), category, "", 1500)
                .unwrap();
            let obj = SignedObject::<ModFlag>::decode_envelope(&env).unwrap();
            assert_eq!(obj.payload.category, category);
        }
        assert!(matches!(
            client.publish_mod_flag(&target_post(4), 8, "", 1500),
            Err(ClientError::InvalidModerationInput(_))
        ));
    }
    #[test]
    fn mod_flag_verify_error_distinguishes_object_from_device_list_context() {
        let created = Account::create(1000).unwrap();
        let client = Client::new(created.account, 1, 1);
        let account = client.account().account_id();
        let env = client
            .publish_mod_flag(&target_post(6), MOD_CATEGORY_SPAM, "spam", 1500)
            .unwrap();
        let obj = SignedObject::<ModFlag>::decode_envelope(&env).unwrap();
        let list = client.account().initial_device_list(1000, 14 * 86400);
        verify_mod_flag_with_device_list(&obj, &account, &list, 1500).unwrap();

        // 現行リストに署名端末が無い失敗は、端末リスト更新で変わりうる文脈依存。
        let mut missing = list.clone();
        missing.devices.clear();
        assert_eq!(
            verify_mod_flag_with_device_list(&obj, &account, &missing, 1500),
            Err(ModFlagVerifyError::DeviceListContext)
        );

        // signer の鍵に対する署名の不正は内容から一意に決まり、negative cache できる。
        let mut tampered = obj;
        tampered.payload.comment.push('!');
        assert_eq!(
            verify_mod_flag_with_device_list(&tampered, &account, &list, 1500),
            Err(ModFlagVerifyError::InvalidObject)
        );
    }

    #[test]
    fn byte_budget_overrun_is_charged_to_both_scopes() {
        let mut account = ModFlagFetchBudget::new(1, 10);
        let mut round = ModFlagFetchBudget::new(1, 20);
        assert!(!take_budget_bytes(&mut account, &mut round, 15));
        assert_eq!(account.bytes_left, 0);
        assert_eq!(round.bytes_left, 5);

        let mut account = ModFlagFetchBudget::new(1, 20);
        let mut round = ModFlagFetchBudget::new(1, 10);
        assert!(!take_budget_bytes(&mut account, &mut round, 15));
        assert_eq!(account.bytes_left, 5);
        assert_eq!(round.bytes_left, 0);
    }

    /// 予め組み立てた応答フレームを返すだけのインメモリストリーム。
    /// 実 TCP を使わずに、ワイヤ長の計上だけを正確に確かめる。
    struct ScriptedStream {
        read: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl std::io::Read for ScriptedStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read.read(buf)
        }
    }

    impl std::io::Write for ScriptedStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn scripted_client(payloads: &[Vec<u8>]) -> NodeClient<ScriptedStream> {
        let mut wire = Vec::new();
        for payload in payloads {
            let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
            wire.extend_from_slice(&len);
            wire.extend_from_slice(payload);
        }
        NodeClient::over_stream(ScriptedStream {
            read: std::io::Cursor::new(wire),
            written: Vec::new(),
        })
    }

    fn cbor_payload(entries: Vec<(&str, kamelio_cbor::Value)>) -> Vec<u8> {
        kamelio_cbor::encode(&kamelio_cbor::Value::map(entries)).unwrap()
    }

    fn empty_keys_payload() -> Vec<u8> {
        cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            ("keys", kamelio_cbor::Value::Array(Vec::new())),
        ])
    }

    fn key_entry(key: &[u8], version: u64) -> kamelio_cbor::Value {
        kamelio_cbor::Value::map(vec![
            ("key", kamelio_cbor::Value::bytes(key.to_vec())),
            ("ver", kamelio_cbor::Value::Uint(version)),
        ])
    }

    #[test]
    fn wire_budget_counts_unknown_key_padding_and_empty_pages() {
        // canonical CBOR として正当な未知キーのパディングは、semantic な
        // 見積もりには現れない。空の keys ページでも実フレーム長を計上する。
        let payload = cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            ("keys", kamelio_cbor::Value::Array(Vec::new())),
            ("pad", kamelio_cbor::Value::bytes(vec![0u8; 2048])),
        ]);
        let wire_len = payload.len() + 4;
        let mut client = scripted_client(&[payload]);
        let account_id = [9u8; 32];
        let mut account = ModFlagFetchBudget::new(4, wire_len + 7);
        let mut round = ModFlagFetchBudget::new(4, wire_len + 7);
        let report = fetch_mod_flag_objects_limited_report(
            &mut client,
            &account_id,
            &HashSet::new(),
            &mut account,
            &mut round,
        )
        .unwrap();
        assert!(report.objects.is_empty());
        assert!(!report.transport_broken);
        assert_eq!(account.bytes_left, 7);
        assert_eq!(round.bytes_left, 7);
    }

    #[test]
    fn wire_budget_counts_list_and_batch_padding() {
        // 一覧・空の次ページ・オブジェクト batch の 3 フレームすべてを、
        // 未知キーのパディング込みの実ワイヤ長で計上する。
        let account_id = [8u8; 32];
        let object = b"not a modflag envelope".to_vec();
        let key = mod_flag_key(&account_id, &object);
        let list = cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            ("keys", kamelio_cbor::Value::Array(vec![key_entry(&key, 1)])),
            ("pad", kamelio_cbor::Value::bytes(vec![1u8; 511])),
        ]);
        let empty = empty_keys_payload();
        let item = kamelio_cbor::Value::map(vec![
            ("key", kamelio_cbor::Value::bytes(key.clone())),
            ("ver", kamelio_cbor::Value::Uint(1)),
            ("object", kamelio_cbor::Value::bytes(object.clone())),
        ]);
        let batch = cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            ("items", kamelio_cbor::Value::Array(vec![item])),
            ("pad", kamelio_cbor::Value::bytes(vec![2u8; 1023])),
        ]);
        let total_wire = list.len() + empty.len() + batch.len() + 12;
        let mut client = scripted_client(&[list, empty, batch]);
        let mut account = ModFlagFetchBudget::new(8, total_wire + 9);
        let mut round = ModFlagFetchBudget::new(8, total_wire + 9);
        let report = fetch_mod_flag_objects_limited_report(
            &mut client,
            &account_id,
            &HashSet::new(),
            &mut account,
            &mut round,
        )
        .unwrap();
        assert_eq!(report.invalid_object_keys, vec![key]);
        assert_eq!(account.bytes_left, 9);
        assert_eq!(round.bytes_left, 9);
    }

    #[test]
    fn wire_budget_counts_protocol_error_and_decode_failure() {
        // 巨大な error 文字列(NodeError)と、CBOR として decode 不能な応答も、
        // 読み切ったフレームの実長だけ予算を進める。
        let error_payload = cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(0)),
            ("err", kamelio_cbor::Value::text("x".repeat(4096))),
        ]);
        for payload in [error_payload, vec![0xff, 0xff, 0xff, 0xff]] {
            let wire_len = payload.len() + 4;
            let mut client = scripted_client(&[payload]);
            let account_id = [7u8; 32];
            let mut account = ModFlagFetchBudget::new(4, wire_len + 3);
            let mut round = ModFlagFetchBudget::new(4, wire_len + 3);
            assert!(fetch_mod_flag_objects_limited_report(
                &mut client,
                &account_id,
                &HashSet::new(),
                &mut account,
                &mut round,
            )
            .is_err());
            assert_eq!(account.bytes_left, 3);
            assert_eq!(round.bytes_left, 3);
        }
    }

    #[test]
    fn over_budget_frame_is_not_read_and_charges_remaining_budget() {
        // 宣言長が残り予算を超える応答は本文を読まずに切り、残量まで計上する。
        let payload = cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            ("keys", kamelio_cbor::Value::Array(Vec::new())),
            ("pad", kamelio_cbor::Value::bytes(vec![0u8; 4096])),
        ]);
        assert!(payload.len() + 4 > 64);
        let mut client = scripted_client(&[payload]);
        let account_id = [6u8; 32];
        let mut account = ModFlagFetchBudget::new(4, 64);
        let mut round = ModFlagFetchBudget::new(4, 64);
        let report = fetch_mod_flag_objects_limited_report(
            &mut client,
            &account_id,
            &HashSet::new(),
            &mut account,
            &mut round,
        )
        .unwrap();
        assert!(report.transport_broken);
        assert_eq!(account.bytes_left, 0);
        assert_eq!(round.bytes_left, 0);
        let stream = client.into_stream();
        assert!(!stream.written.is_empty());
        assert_eq!(stream.read.position(), 4);
    }

    fn list_page_payload(keys: &[Vec<u8>]) -> Vec<u8> {
        cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            (
                "keys",
                kamelio_cbor::Value::Array(
                    keys.iter().map(|k| key_entry(k, 1)).collect(),
                ),
            ),
        ])
    }

    fn batch_payload(items: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        cbor_payload(vec![
            ("ok", kamelio_cbor::Value::Uint(1)),
            (
                "items",
                kamelio_cbor::Value::Array(
                    items
                        .iter()
                        .map(|(key, object)| {
                            kamelio_cbor::Value::map(vec![
                                ("key", kamelio_cbor::Value::bytes(key.clone())),
                                ("ver", kamelio_cbor::Value::Uint(1)),
                                ("object", kamelio_cbor::Value::bytes(object.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    fn decoy_key(account: &[u8; 32], index: u32) -> Vec<u8> {
        let mut key = account.to_vec();
        let mut suffix = [0u8; 32];
        suffix[..4].copy_from_slice(&index.to_be_bytes());
        key.extend_from_slice(&suffix);
        key
    }

    fn real_flag_after_prefix() -> ([u8; 32], Vec<u8>, Vec<u8>) {
        let account_obj = Account::create(1500).unwrap();
        let alice = Client::new(account_obj.account, 1, 1);
        let account = alice.account().account_id();
        let target = ModTarget::post([0x7au8; 32]);
        for nonce in 0u64..100_000 {
            let object = alice
                .publish_mod_flag(
                    &target,
                    MOD_CATEGORY_SPAM,
                    &format!("real-{nonce}"),
                    1500 + nonce,
                )
                .unwrap();
            let key = mod_flag_key(&account, &object);
            // デコイの接尾辞(先頭 4 バイトが小さな連番)より確実に後ろに来る。
            if key.get(32).is_some_and(|b| *b >= 0x40) {
                return (account, key, object);
            }
        }
        panic!("could not find a suitable real key prefix");
    }

    /// 一覧の先頭 16 ページ(8192 件)を既知/不正鍵だけで埋めても、
    /// 別枠のスキップ走査予算でページ 17 の本物の鍵まで到達する。
    #[test]
    fn skipped_decoy_flood_does_not_hide_flag_beyond_page_limit() {
        let (account, real_key, real_object) = real_flag_after_prefix();
        let mut skip_keys = HashSet::new();
        let mut payloads = Vec::new();
        let mut next = 0u32;
        for _ in 0..16 {
            let mut page = Vec::new();
            for _ in 0..MAX_MOD_FLAG_LIST_PAGE_ENTRIES {
                let key = decoy_key(&account, next);
                next += 1;
                skip_keys.insert(key.clone());
                page.push(key);
            }
            payloads.push(list_page_payload(&page));
        }
        payloads.push(list_page_payload(std::slice::from_ref(&real_key)));
        payloads.push(empty_keys_payload());
        payloads.push(batch_payload(&[(real_key.clone(), real_object.clone())]));
        let mut client = scripted_client(&payloads);
        let mut account_budget = ModFlagFetchBudget::for_account();
        let mut round_budget = ModFlagFetchBudget::for_round();
        let report = fetch_mod_flag_objects_limited_report(
            &mut client,
            &account,
            &skip_keys,
            &mut account_budget,
            &mut round_budget,
        )
        .unwrap();
        assert!(!report.transport_broken);
        assert_eq!(report.objects.len(), 1);
        assert_eq!(report.objects[0].0, real_key);
        assert!(report.invalid_object_keys.is_empty());
        assert!(report.invalid_node_keys.is_empty());
    }

    /// スキップ走査のページ上限を超えるデコイ列でも、返された next_start から
    /// 次の呼び出しを再開して本物の鍵に到達できる(進捗がカーソルに残る)。
    #[test]
    fn mod_flag_continuation_cursor_resumes_beyond_scan_budget() {
        let (account, real_key, real_object) = real_flag_after_prefix();
        let mut skip_keys = HashSet::new();
        let mut payloads = Vec::new();
        // 1 ページ 1 件の既知鍵を 65 ページ(スキップ走査上限 64 を超える)。
        for index in 0..=(MAX_MOD_FLAG_SKIPPED_SCAN_PAGES as u32) {
            let key = decoy_key(&account, index);
            skip_keys.insert(key.clone());
            payloads.push(list_page_payload(std::slice::from_ref(&key)));
        }
        payloads.push(list_page_payload(std::slice::from_ref(&real_key)));
        payloads.push(empty_keys_payload());
        payloads.push(batch_payload(&[(real_key.clone(), real_object.clone())]));

        let mut client = scripted_client(&payloads);
        let mut account_budget = ModFlagFetchBudget::for_account();
        let mut round_budget = ModFlagFetchBudget::for_round();
        let first = fetch_mod_flag_objects_limited_report_from(
            &mut client,
            &account,
            None,
            &skip_keys,
            &mut account_budget,
            &mut round_budget,
        )
        .unwrap();
        assert!(first.objects.is_empty());
        let cursor = first
            .next_start
            .expect("hit scan page limit without advancing continuation cursor");
        // 64 ページ目の鍵の直後から再開する。
        assert_eq!(cursor, advance_after_key(&decoy_key(&account, 63)));

        let second = fetch_mod_flag_objects_limited_report_from(
            &mut client,
            &account,
            Some(&cursor),
            &skip_keys,
            &mut account_budget,
            &mut round_budget,
        )
        .unwrap();
        assert_eq!(second.objects.len(), 1);
        assert_eq!(second.objects[0].0, real_key);
        assert!(second.next_start.is_none());
    }

    #[test]
    fn retraction_cancels_prior_flag_and_policy_controls_thresholds_and_sensitive() {
        let post_id = [1u8; 32];
        let author = [2u8; 32];
        let f1 = [3u8; 32];
        let empty = ModerationTargets::default();

        // フラグ → 同時刻の撤回で取り消される。
        let flags = vec![
            AuthoredModFlag {
                author: f1,
                flag: ModFlag {
                    target_kind: ModTargetKind::Post,
                    target: post_id,
                    category: MOD_CATEGORY_SPAM,
                    created_at: 1000,
                    comment: String::new(),
                },
            },
            AuthoredModFlag {
                author: f1,
                flag: ModFlag {
                    target_kind: ModTargetKind::Post,
                    target: post_id,
                    category: MOD_CATEGORY_RETRACT,
                    created_at: 1000,
                    comment: String::new(),
                },
            },
        ];
        assert_eq!(
            apply_moderation(&post_id, &author, &empty, &[], None, &flags),
            ModerationDecision::Show
        );

        // 撤回後に再度フラグを付ければ再び有効になる。
        let mut reflagged = flags;
        reflagged.push(AuthoredModFlag {
            author: f1,
            flag: ModFlag {
                target_kind: ModTargetKind::Post,
                target: post_id,
                category: MOD_CATEGORY_SENSITIVE,
                created_at: 1001,
                comment: String::new(),
            },
        });
        assert_eq!(
            apply_moderation_with_policy(
                &post_id,
                &author,
                &empty,
                &[],
                None,
                &reflagged,
                &ModerationPolicy {
                    sensitive_mode: SensitiveMode::Show,
                    ..ModerationPolicy::default()
                },
            ),
            ModerationDecision::Show
        );
        assert_eq!(
            apply_moderation_with_policy(
                &post_id,
                &author,
                &empty,
                &[],
                None,
                &reflagged,
                &ModerationPolicy {
                    sensitive_mode: SensitiveMode::Hide,
                    ..ModerationPolicy::default()
                },
            ),
            ModerationDecision::Hidden
        );

        // アカウントフラグのしきい値がポリシーに従う。
        let acc_flags = vec![AuthoredModFlag {
            author: f1,
            flag: ModFlag {
                target_kind: ModTargetKind::Account,
                target: author,
                category: MOD_CATEGORY_HARASSMENT,
                created_at: 1000,
                comment: String::new(),
            },
        }];
        assert_eq!(
            apply_moderation_with_policy(
                &post_id,
                &author,
                &empty,
                &[],
                None,
                &acc_flags,
                &ModerationPolicy {
                    account_flag_threshold: 2,
                    ..ModerationPolicy::default()
                },
            ),
            ModerationDecision::Show
        );
        assert!(matches!(
            apply_moderation_with_policy(
                &post_id,
                &author,
                &empty,
                &[],
                None,
                &acc_flags,
                &ModerationPolicy {
                    account_flag_threshold: 1,
                    ..ModerationPolicy::default()
                },
            ),
            ModerationDecision::Fold(ModerationFold::AccountFlags { count: 1, .. })
        ));
    }
}

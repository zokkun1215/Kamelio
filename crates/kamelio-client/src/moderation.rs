//! 分散モデレーション(docs/spec/moderation.md)のクライアント側ロジック。
//!
//! ノードは署名済みオブジェクトの配管に留め、集計・表示判定はこのモジュールの
//! 純粋ロジックで行う。UI・エンジンに依存しない。

use crate::client::{Client, ClientError, ClientResult};
use crate::social::kinds;
use kamelio_core::hybrid::key_id_of_bytes;
use kamelio_core::keys::AccountId;
use kamelio_core::objects::{
    check_version, DeviceList, ModFlag, ModList, ModTarget, ModTargetKind, SignedObject,
    SignedPayload, MOD_CATEGORY_HARASSMENT, MOD_CATEGORY_ILLEGAL, MOD_CATEGORY_OTHER,
    MOD_CATEGORY_SENSITIVE, MOD_CATEGORY_SPAM, MOD_FLAG_MAX_COMMENT_CHARS,
    MOD_LIST_MAX_TARGETS_PER_VERSION,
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
/// 1 アカウント分の ModFlag 取得で保持する総バイト数の上限。
pub const MAX_FETCH_MOD_FLAG_BYTES: usize = 32 * 1024 * 1024;
/// 4096 件までのページングに必要な 512 件ページ 8 枚 + 余裕。
const MAX_MOD_FLAG_LIST_PAGES: usize = 16;

/// 表示判定に使う、アカウント/投稿の対象集合。
///
/// 自分のブロック集合にも ModList の現在状態にも使える形。未知の kind は
/// 入れない(将来版で意味が変わっても、この版では無効エントリとして落とす)。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModerationTargets {
    pub accounts: BTreeSet<AccountId>,
    pub posts: BTreeSet<[u8; 32]>,
}

impl ModerationTargets {
    /// 既知の対象なら挿入する。未知 kind は無効エントリとして落とす。
    pub fn insert_target(&mut self, target: &ModTarget) -> bool {
        match target.kind {
            ModTargetKind::Account => self.accounts.insert(target.id),
            ModTargetKind::Post => self.posts.insert(target.id),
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

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.posts.is_empty()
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
        MOD_CATEGORY_SPAM | MOD_CATEGORY_ILLEGAL | MOD_CATEGORY_HARASSMENT
    )
}

/// 投稿 1 件の表示判定。入力のフラグは呼び出し側が信頼集合(直接フォロー)で
/// 絞り、署名検証を済ませたものだけを渡すこと。
///
/// 優先度: 自分のブロック → 購読 ModList → cw → 投稿フラグ →
/// アカウントフラグ → 素通し。category 5 と未知 category/kind は集計しない。
pub fn apply_moderation(
    post_id: &[u8; 32],
    author: &AccountId,
    own_blocks: &ModerationTargets,
    subscribed_lists: &[ModerationTargets],
    cw: Option<&str>,
    trusted_flags: &[ModFlag],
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

    let mut post_severe = 0usize;
    let mut post_severe_categories = BTreeSet::new();
    let mut post_sensitive = 0usize;
    let mut account_severe = 0usize;
    let mut account_severe_categories = BTreeSet::new();
    for flag in trusted_flags {
        if severe_category(flag.category) {
            match flag.target_kind {
                ModTargetKind::Post if flag.target == *post_id => {
                    post_severe = post_severe.saturating_add(1);
                    post_severe_categories.insert(flag.category);
                }
                ModTargetKind::Account if flag.target == *author => {
                    account_severe = account_severe.saturating_add(1);
                    account_severe_categories.insert(flag.category);
                }
                _ => {}
            }
        } else if flag.category == MOD_CATEGORY_SENSITIVE
            && flag.target_kind == ModTargetKind::Post
            && flag.target == *post_id
        {
            post_sensitive = post_sensitive.saturating_add(1);
        }
    }

    if post_severe >= POST_FLAG_FOLD_THRESHOLD {
        return ModerationDecision::Fold(ModerationFold::PostFlags {
            count: post_severe,
            categories: post_severe_categories.into_iter().collect(),
            sensitive_only: false,
        });
    }
    if post_sensitive > 0 {
        return ModerationDecision::Fold(ModerationFold::PostFlags {
            count: post_sensitive,
            categories: vec![MOD_CATEGORY_SENSITIVE],
            sensitive_only: true,
        });
    }
    if account_severe >= ACCOUNT_FLAG_FOLD_THRESHOLD {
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
        if !target.is_known() {
            return Err(ClientError::InvalidModerationInput(
                "unknown mod target kind",
            ));
        }
        if !(MOD_CATEGORY_SPAM..=MOD_CATEGORY_OTHER).contains(&category) {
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

/// ModFlag の署名が `account` の有効な端末鍵によるものか検証する。
/// フラグ本体は作者・端末を持たないため、帰属はエンベロープの signer と
/// 端末リストの検証鍵の key_id の一致で閉じる。
pub fn verify_mod_flag_with_device_list(
    obj: &SignedObject<ModFlag>,
    account: &AccountId,
    list: &DeviceList,
    now: u64,
) -> ClientResult<()> {
    if list.account != *account {
        return Err(ClientError::Verification);
    }
    let Some(entry) = list
        .devices
        .iter()
        .find(|d| key_id_of_bytes(&d.verify_key) == obj.signer)
    else {
        return Err(ClientError::Verification);
    };
    list.device_valid(&entry.device_id, now)
        .map_err(ClientError::Core)?;
    let vk = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&entry.verify_key)
        .map_err(ClientError::Core)?;
    if kamelio_core::keys::device_id_of(&vk) != entry.device_id {
        return Err(ClientError::Verification);
    }
    obj.verify(&vk).map_err(ClientError::Core)
}

/// ModFlag の生オブジェクトを列挙・取得する。返り値は (key, version, object_bytes)。
/// キーが account に属すること・内容ハッシュと一致すること・サイズ上限だけはここで絞る。
/// 署名検証は `verify_mod_flag_with_device_list` で別途行う。
#[allow(clippy::type_complexity)]
pub fn fetch_mod_flag_objects<S: Read + Write>(
    client: &mut NodeClient<S>,
    account: &AccountId,
) -> ClientResult<Vec<(Vec<u8>, u64, Vec<u8>)>> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    let mut start: Option<Vec<u8>> = None;
    for _ in 0..MAX_MOD_FLAG_LIST_PAGES {
        if keys.len() >= MAX_MOD_FLAGS_PER_ACCOUNT {
            break;
        }
        let page = client
            .list_objects_from(kinds::MOD_FLAG, account, start.as_deref())
            .map_err(|_| ClientError::Network)?;
        if page.is_empty() {
            break;
        }
        let mut progressed = false;
        let mut last = start.clone();
        for (key, _ver) in page {
            last = Some(key.clone());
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
            progressed = true;
            keys.push(key);
            if keys.len() >= MAX_MOD_FLAGS_PER_ACCOUNT {
                break;
            }
        }
        if !progressed {
            break;
        }
        start = last;
    }

    let mut out = Vec::new();
    let mut fetched = HashSet::new();
    let mut total_bytes = 0usize;
    for chunk in keys.chunks(kamelio_net::protocol::MAX_BATCH_KEYS) {
        let items = match client.get_objects(kinds::MOD_FLAG, chunk) {
            Ok(items) => items,
            Err(kamelio_net::client::NetError::NodeError(_)) => {
                // バッチを知らない古いノードでは 1 件ずつ取る。
                let mut single = Vec::new();
                for key in chunk {
                    if let Some((version, object)) = client
                        .get_object(kinds::MOD_FLAG, key)
                        .map_err(|_| ClientError::Network)?
                    {
                        single.push((key.clone(), version, object));
                    }
                }
                single
            }
            Err(_) => return Err(ClientError::Network),
        };
        let requested: HashSet<&Vec<u8>> = chunk.iter().collect();
        for (key, version, object) in items {
            // 不正で捨てるオブジェクトも、既に受信したバイト数としては計上する。
            // 計上しないと、oversized のごみを無制限に逐次取得させられる。
            let next_total = total_bytes.saturating_add(object.len());
            if next_total > MAX_FETCH_MOD_FLAG_BYTES {
                return Ok(out);
            }
            total_bytes = next_total;
            if version != 1
                || !requested.contains(&key)
                || key.len() != MOD_FLAG_KEY_LEN
                || !key.starts_with(account)
                || object.len() > MAX_MOD_FLAG_OBJECT_BYTES
                || key.get(32..) != Some(&sha256(&object)[..])
                || !fetched.insert(key.clone())
            {
                continue;
            }
            out.push((key, version, object));
        }
    }
    Ok(out)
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
    ) -> ClientResult<Vec<VerifiedModFlag>> {
        let Some(list) = self.fetch_device_list_gated(client, account, root_vk)? else {
            return Ok(Vec::new());
        };
        let raw = fetch_mod_flag_objects(client, account)?;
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
    ) -> Vec<(AccountId, AccountTimelineObjects)> {
        let mut out = Vec::new();
        for account in &self.follows.accounts {
            let posts = Self::fetch_post_objects(client, account).unwrap_or_default();
            let mod_flags = fetch_mod_flag_objects(client, account).unwrap_or_default();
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
    use kamelio_core::objects::MOD_LIST_MAX_TARGETS_PER_VERSION;

    fn target_account(n: u8) -> ModTarget {
        ModTarget::account([n; 32])
    }

    fn target_post(n: u8) -> ModTarget {
        ModTarget::post([n; 32])
    }

    fn flag(kind: ModTargetKind, target: [u8; 32], category: u64) -> ModFlag {
        ModFlag {
            target_kind: kind,
            target,
            category,
            created_at: 1000,
            comment: String::new(),
        }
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
            flag(ModTargetKind::Account, author, MOD_CATEGORY_ILLEGAL),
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
        assert_eq!(
            apply_moderation(&post, &author, &blocks, &[], None, &[one.clone(), one]),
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
}

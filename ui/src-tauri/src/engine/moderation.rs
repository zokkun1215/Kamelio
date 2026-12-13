// 分散モデレーションのエンジン統合(docs/spec/moderation.md)。
//
// ノードは判断しない配管に留め、購読・検証済みフラグ・表示判定は利用者の
// クライアントが行う。自分の ModList の公開は §15.7(状態前進 → Vault 永続化 → put)
// と世代境界の規律に従う。

use super::*;
use kamelio_client::moderation::{
    apply_mod_list_versions, apply_moderation_with_policy, AuthoredModFlag, ModerationDecision,
    ModerationFold, ModerationPolicy, ModerationTargets, SensitiveMode,
};
use kamelio_core::objects::{
    ModFlag, ModTarget, ModTargetKind, MOD_CATEGORY_RETRACT, MOD_FLAG_MAX_COMMENT_CHARS,
};
use serde::Serialize;

/// UI に返す折りたたみ判定。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ModerationInfo {
    /// "cw" / "post_flags" / "account_flags"。
    pub kind: String,
    /// CW の本文(フラグ由来なら None)。
    pub text: Option<String>,
    pub count: usize,
    pub categories: Vec<u64>,
    pub sensitive_only: bool,
}

/// ModList の対象 1 件。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ModTargetInfo {
    pub kind: String,
    pub id: String,
    /// アカウント対象の場合の表示名(連絡先・キャッシュから解決。不明・投稿対象なら空)。
    pub name: String,
}

/// 自分の ModList の表示用状態。
#[derive(Serialize, Clone)]
pub struct OwnModListInfo {
    pub seq: u64,
    pub targets: Vec<ModTargetInfo>,
    pub published_seq: u64,
    pub pending_publish: bool,
}

/// 購読先の表示用状態。
#[derive(Serialize, Clone)]
pub struct ModListSubscriptionInfo {
    pub account: String,
    pub name: String,
    pub seq: u64,
    pub target_count: usize,
    pub targets: Vec<ModTargetInfo>,
}

/// ローカルの表示ポリシー設定。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ModerationPolicyInfo {
    pub account_threshold: u8,
    pub sensitive_mode: String,
    pub image_safety_enabled: bool,
    pub image_nsfw_enabled: bool,
    pub image_nsfl_enabled: bool,
    pub pdq_enabled: bool,
    pub pdq_threshold: u8,
}

/// 自分が発行した有効なフラグ 1 件。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct OwnModFlagInfo {
    pub target_kind: String,
    pub target_hex: String,
    pub target_name: String,
    pub category: u64,
    pub created_at: u64,
}

fn target_from_input(kind: &str, id_hex: &str) -> Result<ModTarget, String> {
    let id_hex = id_hex.trim().to_ascii_lowercase();
    let id = hex_to_32(&id_hex).ok_or("bad target id")?;
    match kind {
        "account" => Ok(ModTarget::account(id)),
        "post" => Ok(ModTarget::post(id)),
        "pdq" => Ok(ModTarget::pdq(id)),
        _ => Err("bad target kind".into()),
    }
}

fn flag_target_from_input(kind: &str, id_hex: &str) -> Result<ModTarget, String> {
    let id_hex = id_hex.trim().to_ascii_lowercase();
    let id = hex_to_32(&id_hex).ok_or("bad target id")?;
    match kind {
        "account" => Ok(ModTarget::account(id)),
        "post" => Ok(ModTarget::post(id)),
        _ => Err("bad target kind".into()),
    }
}

fn target_info_resolved(d: &AppData, self_hex: &str, t: &ModTarget) -> Option<ModTargetInfo> {
    if !t.is_known() {
        return None;
    }
    let id = hex_encode(&t.id);
    let name = if t.kind == ModTargetKind::Account {
        let n = social::identity_of(d, &id, self_hex).0;
        if n.starts_with(&id[..8]) {
            String::new()
        } else {
            n
        }
    } else {
        String::new()
    };
    Some(ModTargetInfo {
        kind: t.kind.as_str().to_string(),
        id,
        name,
    })
}

fn insert_stored_target(out: &mut ModerationTargets, kind: &str, id_hex: &str) {
    let Some(id) = hex_to_32(id_hex) else { return };
    match kind {
        "account" => {
            out.accounts.insert(id);
        }
        "post" => {
            out.posts.insert(id);
        }
        "pdq" => {
            out.pdq_hashes.insert(id);
        }
        _ => {}
    }
}

fn stored_list_targets(l: &StoredModListState) -> ModerationTargets {
    let mut out = ModerationTargets::default();
    for (kind, id) in &l.targets {
        insert_stored_target(&mut out, kind, id);
    }
    out
}

fn own_block_targets(d: &AppData) -> ModerationTargets {
    let mut out = ModerationTargets::default();
    for a in &d.blocked {
        if let Some(id) = hex_to_account(a) {
            out.accounts.insert(id);
        }
    }
    out
}

fn subscribed_targets(d: &AppData) -> Vec<ModerationTargets> {
    d.mod_list_states
        .iter()
        .filter(|l| d.mod_list_subscriptions.contains(&l.account_hex))
        .map(stored_list_targets)
        .collect()
}

fn stored_as_flag(f: &StoredModFlag) -> Option<ModFlag> {
    let target = hex_to_32(&f.target_hex)?;
    let kind = match f.target_kind.as_str() {
        "account" => ModTargetKind::Account,
        "post" => ModTargetKind::Post,
        _ => return None,
    };
    Some(ModFlag {
        target_kind: kind,
        target,
        category: f.category,
        created_at: f.created_at,
        comment: String::new(),
    })
}

/// 信頼集合(直接フォロー)に絞った、検証済みフラグ(撤回を含む)。
/// 著者ごとの重複排除・撤回(MOD_CATEGORY_RETRACT)判定は `apply_moderation_with_policy` が行う。
fn trusted_flags(d: &AppData) -> Vec<AuthoredModFlag> {
    let trusted: std::collections::HashSet<&str> = d
        .contacts
        .iter()
        .filter(|c| c.follow)
        .map(|c| c.account_hex.as_str())
        .collect();
    d.mod_flags
        .iter()
        .filter(|f| trusted.contains(f.author_hex.as_str()))
        .filter_map(|stored| {
            let flag = stored_as_flag(stored)?;
            let author = hex_to_account(&stored.author_hex)?;
            Some(AuthoredModFlag { author, flag })
        })
        .collect()
}

fn policy_of(d: &AppData) -> ModerationPolicy {
    let sensitive_mode = match d.mod_sensitive_mode.as_str() {
        "show" => SensitiveMode::Show,
        "hide" => SensitiveMode::Hide,
        _ => SensitiveMode::Fold,
    };
    ModerationPolicy {
        post_flag_threshold: kamelio_client::moderation::POST_FLAG_FOLD_THRESHOLD,
        account_flag_threshold: (d.mod_flag_threshold.clamp(1, 10)) as usize,
        sensitive_mode,
    }
}

/// 投稿 1 件の表示判定。判定はキャッシュではなく表示時に再計算する。
pub(crate) fn decision_for_post(d: &AppData, p: &CachedPost) -> ModerationDecision {
    let Some(post_id) = hex_to_32(&p.id) else {
        return ModerationDecision::Show;
    };
    let Some(author) = hex_to_account(&p.author_hex) else {
        return ModerationDecision::Show;
    };
    let blocks = own_block_targets(d);
    let lists = subscribed_targets(d);
    let flags = trusted_flags(d);
    let policy = policy_of(d);
    apply_moderation_with_policy(
        &post_id,
        &author,
        &blocks,
        &lists,
        p.cw.as_deref(),
        &flags,
        &policy,
    )
}

fn moderation_info(decision: ModerationDecision) -> Option<ModerationInfo> {
    match decision {
        ModerationDecision::Fold(ModerationFold::ContentWarning(text)) => Some(ModerationInfo {
            kind: "cw".into(),
            text: Some(text),
            count: 0,
            categories: Vec::new(),
            sensitive_only: false,
        }),
        ModerationDecision::Fold(ModerationFold::PostFlags {
            count,
            categories,
            sensitive_only,
        }) => Some(ModerationInfo {
            kind: "post_flags".into(),
            text: None,
            count,
            categories,
            sensitive_only,
        }),
        ModerationDecision::Fold(ModerationFold::AccountFlags { count, categories }) => {
            Some(ModerationInfo {
                kind: "account_flags".into(),
                text: None,
                count,
                categories,
                sensitive_only: false,
            })
        }
        _ => None,
    }
}

/// モデレーション適用済みの PostInfo。Hidden なら None。
pub(crate) fn visible_post_info(
    d: &AppData,
    p: &CachedPost,
    self_hex: &str,
    agg: &social::Agg,
) -> Option<PostInfo> {
    match decision_for_post(d, p) {
        ModerationDecision::Hidden => None,
        decision => {
            let mut info = social::post_info(d, p, self_hex, agg);
            info.moderation = moderation_info(decision);
            Some(info)
        }
    }
}

/// 自分の ModList の現状態。
#[tauri::command(async)]
pub fn get_own_mod_list(state: tauri::State<AppState>) -> Result<OwnModListInfo, String> {
    let (list, self_hex) = with_client(&state, |c| {
        Ok((c.own_mod_list().clone(), hex_encode(&c.account().account_id())))
    })?;
    let targets = ModerationTargets::from_mod_list(&list);
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut items: Vec<ModTargetInfo> = targets
        .accounts
        .iter()
        .filter_map(|id| target_info_resolved(&d, &self_hex, &ModTarget::account(*id)))
        .chain(
            targets
                .posts
                .iter()
                .filter_map(|id| target_info_resolved(&d, &self_hex, &ModTarget::post(*id))),
        )
        .chain(
            targets
                .pdq_hashes
                .iter()
                .filter_map(|id| target_info_resolved(&d, &self_hex, &ModTarget::pdq(*id))),
        )
        .collect();
    items.sort_by(|a, b| {
        mod_target_kind_rank(&a.kind)
            .cmp(&mod_target_kind_rank(&b.kind))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(OwnModListInfo {
        seq: list.seq,
        targets: items,
        published_seq: d.mod_list_published_seq,
        pending_publish: d.mod_list_pending_publish,
    })
}

/// ノード上の自分の最新 ModList(ルート鍵署名検証済み)を取得し、手元より新しければ取り込む(複数端末同期)。
pub(crate) fn sync_own_mod_list(state: &AppState) -> Result<bool, String> {
    let own = own_node_addrs(state);
    let (gen, nodes, account, root_vk, local_seq) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let (account, root_vk, local_seq) = with_same_client(state, gen, |c| {
            Ok((
                c.account().account_id(),
                c.account().root().verifying_key(),
                c.own_mod_list().seq,
            ))
        })?;
        (gen, effective_nodes(&d, &own), account, root_vk, local_seq)
    };
    if nodes.is_empty() {
        return Ok(false);
    }
    let mut best: Option<kamelio_core::objects::ModList> = None;
    for addr in &nodes {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let Ok(mut conn) = connect_node(state, addr) else { continue };
        let Ok(Some((list, _hash))) =
            Client::fetch_mod_list_with_root_raw(&mut conn, &account, &root_vk)
        else {
            continue;
        };
        if list.seq > local_seq && best.as_ref().is_none_or(|b| list.seq > b.seq) {
            best = Some(list);
        }
    }
    let Some(newer) = best else {
        return Ok(false);
    };
    let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(social::ACCOUNT_SWITCHED.into());
    }
    let seq = newer.seq;
    let adopted = with_same_client(state, gen, |c| Ok(c.adopt_own_mod_list(newer)))?;
    if adopted {
        with_app_data(state, |d| {
            d.mod_list_published_seq = d.mod_list_published_seq.max(seq);
            d.mod_list_pending_publish = false;
        })?;
        crate::persist_vault_locked(state)?;
    }
    Ok(adopted)
}

/// 公開用に確定した自分の ModList を各ノードへ置く。最初の put の前に世代を再確認する。
fn distribute_mod_list_object(
    state: &AppState,
    gen: u64,
    account: AccountId,
    object: &[u8],
    seq: u64,
    nodes: &[String],
) -> usize {
    let expires = now() + 30 * 86400;
    let mut stored = 0usize;
    for addr in nodes {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            break;
        }
        if stored == 0 && ensure_generation_current(state, gen).is_err() {
            break;
        }
        let Ok(mut conn) = connect_node(state, addr) else {
            continue;
        };
        if Client::distribute_mod_list(&mut conn, &account, object, seq, expires).is_ok() {
            stored += 1;
        }
    }
    stored
}

/// 1 ノード以上への公開が完了したことを記録する。
///
/// 公開はバックグラウンドで走るため、古い版の公開が新版の編集後に完了しうる。
/// その完了で新版の未公開状態を消してはいけない。`seq` が現在の自分の版以上の
/// ときだけ pending を下ろし、最終公開成功時刻を更新する。古い版の完了でも
/// `published_seq` は最高値として記録してよいが、公開追従の時刻には使わない。
pub(crate) fn note_mod_list_published(state: &AppState, gen: u64, seq: u64) {
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        // persist_lock の内側で現行版を読む。こうしないと、読んだ後に新版が
        // 確定し、その pending を古い公開の完了で消す競合が残る。
        let own_seq = with_client(state, |c| Ok(c.own_mod_list().seq)).unwrap_or(0);
        if with_app_data(state, |d| {
            d.mod_list_published_seq = d.mod_list_published_seq.max(seq);
            if seq >= own_seq {
                d.mod_list_pending_publish = false;
                d.last_mod_list_refresh = now();
            }
        })
        .is_ok()
        {
            let _ = crate::persist_vault_locked(state);
        }
    }
}

/// 自分の ModList へ add/del を積む。状態前進と Vault 永続化を先に確定し、
/// 公開はバックグラウンドで行う(失敗しても定期再公開が引き継ぐ)。
fn update_own_mod_list(
    state: &AppState,
    add: Vec<ModTarget>,
    del: Vec<ModTarget>,
    app: Option<&tauri::AppHandle>,
) -> Result<bool, String> {
    let own = own_node_addrs(state);
    let (gen, nodes, object, account, seq) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let now = now();
        let (object, account, seq) = with_same_client(state, gen, |c| {
            let Some(object) = c
                .prepare_mod_list_update(&add, &del, now)
                .map_err(|_| "invalid mod list update".to_string())?
            else {
                return Ok((None, c.account().account_id(), c.own_mod_list().seq));
            };
            Ok((Some(object), c.account().account_id(), c.own_mod_list().seq))
        })?;
        let Some(object) = object else {
            return Ok(false);
        };
        with_app_data(state, |d| d.mod_list_pending_publish = true)?;
        crate::persist_vault_locked(state)?;
        (gen, nodes, object, account, seq)
    };
    let distribute = std::sync::Arc::new(move |state: &AppState| {
        let stored = distribute_mod_list_object(state, gen, account, &object, seq, &nodes);
        if stored > 0 {
            note_mod_list_published(state, gen, seq);
        }
    });
    if let Some(app) = app {
        let app = app.clone();
        let spawn_distribute = std::sync::Arc::clone(&distribute);
        let spawned = crate::platform::spawn("kamelio-modlist-publish", move || {
            use tauri::Manager;
            let state = app.state::<AppState>();
            spawn_distribute(&state);
        });
        if !spawned {
            distribute(state);
        }
    } else {
        distribute(state);
    }
    Ok(true)
}

#[tauri::command(async)]
pub fn mod_list_add_target(
    kind: String,
    id_hex: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<bool, String> {
    let target = target_from_input(&kind, &id_hex)?;
    // 他端末が先に自分の ModList を更新している場合に備え、編集前に最新を取り込む。
    let _ = sync_own_mod_list(&state);
    update_own_mod_list(&state, vec![target], Vec::new(), Some(&app))
}

/// 複数対象を 1 回の版更新でまとめて追加する(画像添付の PDQ 一括登録用)。
/// 単発追加を繰り返すと版と配布が件数分増えるため。
#[tauri::command(async)]
pub fn mod_list_add_targets(
    targets: Vec<(String, String)>,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<bool, String> {
    let mut parsed = Vec::with_capacity(targets.len());
    for (kind, id_hex) in &targets {
        parsed.push(target_from_input(kind, id_hex)?);
    }
    if parsed.is_empty() {
        return Ok(false);
    }
    let _ = sync_own_mod_list(&state);
    update_own_mod_list(&state, parsed, Vec::new(), Some(&app))
}

#[tauri::command(async)]
pub fn mod_list_remove_target(
    kind: String,
    id_hex: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<bool, String> {
    let target = target_from_input(&kind, &id_hex)?;
    let _ = sync_own_mod_list(&state);
    update_own_mod_list(&state, Vec::new(), vec![target], Some(&app))
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn mod_list_update_core(
    state: &AppState,
    add: Vec<ModTarget>,
    del: Vec<ModTarget>,
) -> Result<bool, String> {
    update_own_mod_list(state, add, del, None)
}

/// 自分の ModList を TTL 更新のため新版として再公開する。
/// 変更が未公開でも、現状態全体を載せた新版なのでそれで公開を追いつかせる。
pub(crate) fn refresh_own_mod_list(state: &AppState) -> Result<(), String> {
    let own = own_node_addrs(state);
    let (gen, nodes, object, account, seq) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let (object, account, seq) = with_same_client(state, gen, |c| {
            let object = c
                .prepare_mod_list_renewal(now())
                .map_err(|_| "mod list renewal failed".to_string())?;
            Ok((object, c.account().account_id(), c.own_mod_list().seq))
        })?;
        with_app_data(state, |d| d.mod_list_pending_publish = true)?;
        crate::persist_vault_locked(state)?;
        (gen, nodes, object, account, seq)
    };
    let stored = distribute_mod_list_object(state, gen, account, &object, seq, &nodes);
    if stored == 0 {
        return Err("mod list publish failed".into());
    }
    note_mod_list_published(state, gen, seq);
    Ok(())
}

/// ModFlag を発行する。クライアント状態は進まないが、公開操作なので
/// エンベロープ作成 → Vault 永続化 → ネットワーク送信の順序を守る。
fn publish_flag_impl(
    state: &AppState,
    target: ModTarget,
    category: u64,
    comment: &str,
) -> Result<(), String> {
    publish_flag_impl_with_hook(state, target, category, comment, || {})
}

fn publish_flag_impl_with_hook(
    state: &AppState,
    target: ModTarget,
    category: u64,
    comment: &str,
    before_network: impl FnOnce(),
) -> Result<(), String> {
    if comment.chars().count() > MOD_FLAG_MAX_COMMENT_CHARS {
        return Err("mod flag comment capacity".into());
    }
    let own = own_node_addrs(state);
    let now = now();
    let (gen, nodes, object, account) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let (object, account, device_hex) = with_same_client(state, gen, |c| {
            let object = c
                .publish_mod_flag(&target, category, comment, now)
                .map_err(|_| "invalid mod flag".to_string())?;
            Ok((
                object,
                c.account().account_id(),
                hex_encode(&c.account().device().device_id()),
            ))
        })?;
        let flag_key = hex_encode(&[&account[..], &kamelio_crypto::hash::sha256(&object)[..]].concat());
        let target_kind_s = target.kind.as_str().to_string();
        let target_hex_s = hex_encode(&target.id);
        let author_hex_s = hex_encode(&account);
        with_app_data(state, |d| {
            d.own_mod_flags
                .retain(|f| !(f.target_kind == target_kind_s && f.target_hex == target_hex_s));
            if category != MOD_CATEGORY_RETRACT {
                d.own_mod_flags.push(StoredModFlag {
                    key: flag_key,
                    author_hex: author_hex_s,
                    device_hex,
                    target_kind: target_kind_s,
                    target_hex: target_hex_s,
                    category,
                    created_at: now,
                });
                if d.own_mod_flags.len() > 256 {
                    let drop = d.own_mod_flags.len() - 256;
                    d.own_mod_flags.drain(..drop);
                }
            }
        })?;
        // 不変オブジェクトで連鎖状態は進まないが、公開操作の順序は §15.7 に合わせる。
        crate::persist_vault_locked(state)?;
        (gen, nodes, object, account)
    };
    before_network();
    ensure_generation_current(state, gen)?;
    let expires = now + 30 * 86400;
    let mut stored = 0usize;
    for addr in &nodes {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let Ok(mut conn) = connect_node(state, addr) else {
            continue;
        };
        if kamelio_client::moderation::distribute_mod_flag(&mut conn, &account, &object, expires)
            .is_ok()
        {
            stored += 1;
        }
    }
    if stored == 0 {
        return Err("mod flag publish failed".into());
    }
    Ok(())
}

#[tauri::command(async)]
pub fn publish_mod_flag_cmd(
    target_kind: String,
    target_hex: String,
    category: u64,
    comment: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let target = flag_target_from_input(&target_kind, &target_hex)?;
    publish_flag_impl(&state, target, category, comment.trim())
}

/// 自分が付けたフラグを取り消す(MOD_CATEGORY_RETRACT を発行し、手元の一覧からも外す)。
#[tauri::command(async)]
pub fn retract_mod_flag(
    target_kind: String,
    target_hex: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let target = flag_target_from_input(&target_kind, &target_hex)?;
    publish_flag_impl(&state, target, MOD_CATEGORY_RETRACT, "")
}

/// 自分が付けた有効なフラグの一覧(新しい順)。
#[tauri::command(async)]
pub fn list_own_mod_flags(state: tauri::State<AppState>) -> Vec<OwnModFlagInfo> {
    let Ok(self_hex) = with_client(&state, |c| Ok(hex_encode(&c.account().account_id()))) else {
        return Vec::new();
    };
    let Ok(d) = state.app_data.lock() else { return Vec::new() };
    let mut out: Vec<OwnModFlagInfo> = d
        .own_mod_flags
        .iter()
        .map(|f| {
            let target_name = if f.target_kind == "account" {
                let n = social::identity_of(&d, &f.target_hex, &self_hex).0;
                if n.starts_with(&f.target_hex[..8.min(f.target_hex.len())]) {
                    String::new()
                } else {
                    n
                }
            } else {
                String::new()
            };
            OwnModFlagInfo {
                target_kind: f.target_kind.clone(),
                target_hex: f.target_hex.clone(),
                target_name,
                category: f.category,
                created_at: f.created_at,
            }
        })
        .collect();
    out.sort_by_key(|x| std::cmp::Reverse(x.created_at));
    out
}

/// ローカルの表示ポリシーを取得する。
#[tauri::command(async)]
pub fn get_moderation_policy(state: tauri::State<AppState>) -> ModerationPolicyInfo {
    state
        .app_data
        .lock()
        .map(|d| ModerationPolicyInfo {
            account_threshold: d.mod_flag_threshold.clamp(1, 10),
            sensitive_mode: d.mod_sensitive_mode.clone(),
            image_safety_enabled: d.mod_image_safety_enabled,
            image_nsfw_enabled: d.mod_image_nsfw_enabled,
            image_nsfl_enabled: d.mod_image_nsfl_enabled,
            pdq_enabled: d.mod_pdq_enabled,
            pdq_threshold: d.mod_pdq_threshold.min(64),
        })
        .unwrap_or(ModerationPolicyInfo {
            account_threshold: kamelio_client::moderation::ACCOUNT_FLAG_FOLD_THRESHOLD as u8,
            sensitive_mode: "fold".into(),
            image_safety_enabled: true,
            image_nsfw_enabled: true,
            image_nsfl_enabled: true,
            pdq_enabled: true,
            pdq_threshold: 31,
        })
}

/// ローカルの表示ポリシーを保存する。
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn set_moderation_policy(
    account_threshold: u8,
    sensitive_mode: String,
    image_safety_enabled: Option<bool>,
    image_nsfw_enabled: Option<bool>,
    image_nsfl_enabled: Option<bool>,
    pdq_enabled: Option<bool>,
    pdq_threshold: Option<u8>,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let th = account_threshold.clamp(1, 10);
    let mode = match sensitive_mode.trim() {
        "show" => "show".to_string(),
        "hide" => "hide".to_string(),
        "fold" => "fold".to_string(),
        _ => return Err("表示方針の指定が正しくありません".into()),
    };
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    with_app_data(&state, |d| {
        d.mod_flag_threshold = th;
        d.mod_sensitive_mode = mode;
        if let Some(v) = image_safety_enabled {
            d.mod_image_safety_enabled = v;
        }
        if let Some(v) = image_nsfw_enabled {
            d.mod_image_nsfw_enabled = v;
        }
        if let Some(v) = image_nsfl_enabled {
            d.mod_image_nsfl_enabled = v;
        }
        if let Some(v) = pdq_enabled {
            d.mod_pdq_enabled = v;
        }
        if let Some(v) = pdq_threshold {
            d.mod_pdq_threshold = v.min(64);
        }
    })?;
    crate::persist_vault_locked(&state)
}

pub(crate) fn mod_target_kind_rank(kind: &str) -> u8 {
    match kind {
        "account" => 0,
        "post" => 1,
        "pdq" => 2,
        _ => 3,
    }
}

/// 購読中 ModList の保持件数を全体上限内に収める。
/// 1〜2 件の巨大な PDQ リストが他の購読先を 0 件に追い出さないよう、
/// 小さいリストをそのまま残した上で大きいリストに均等配分する(water-filling)。
/// 各リスト内は account → post → pdq の優先順で並べる。
pub(crate) fn enforce_mod_list_states_budget(states: &mut Vec<StoredModListState>) {
    states.truncate(MAX_MOD_SUBSCRIPTIONS);
    if states.is_empty() {
        return;
    }
    for l in states.iter_mut() {
        l.targets
            .sort_by(|a, b| mod_target_kind_rank(&a.0).cmp(&mod_target_kind_rank(&b.0)).then_with(|| a.1.cmp(&b.1)));
    }
    let total: usize = states.iter().map(|l| l.targets.len()).sum();
    if total <= MAX_STORED_MOD_LIST_TARGETS_TOTAL {
        return;
    }
    let mut lens: Vec<usize> = states.iter().map(|l| l.targets.len()).collect();
    lens.sort_unstable();
    let mut remaining = MAX_STORED_MOD_LIST_TARGETS_TOTAL;
    let mut cap = MAX_STORED_MOD_LIST_TARGETS_TOTAL;
    for (idx, &len) in lens.iter().enumerate() {
        let left = lens.len() - idx;
        let share = remaining / left;
        if len <= share {
            remaining = remaining.saturating_sub(len);
        } else {
            cap = share;
            break;
        }
    }
    for l in states.iter_mut() {
        if l.targets.len() > cap {
            l.targets.truncate(cap);
        }
    }
}

pub(crate) fn list_blocked_pdq_hashes_core(state: &AppState) -> Vec<String> {
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let mut set = std::collections::BTreeSet::<String>::new();
    if let Ok(list) = with_same_client(state, gen, |c| Ok(c.own_mod_list().clone())) {
        let own_targets = ModerationTargets::from_mod_list(&list);
        for hash in &own_targets.pdq_hashes {
            set.insert(hex_encode(hash));
        }
    }
    if let Ok(d) = state.app_data.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Vec::new();
        }
        for l in &d.mod_list_states {
            if !d.mod_list_subscriptions.contains(&l.account_hex) {
                continue;
            }
            for (kind, id) in &l.targets {
                if kind == "pdq" && hex_to_32(id).is_some() {
                    set.insert(id.to_ascii_lowercase());
                }
            }
        }
    }
    set.into_iter().collect()
}

/// 自分の ModList と購読中の ModList に含まれる PDQ 知覚ハッシュ(64 桁 hex)の和集合を返す。
#[tauri::command(async)]
pub fn list_blocked_pdq_hashes(state: tauri::State<AppState>) -> Vec<String> {
    list_blocked_pdq_hashes_core(&state)
}

/// 自分の ModList と購読中の ModList を今すぐ同期する。
#[tauri::command(async)]
pub fn sync_mod_lists_now(state: tauri::State<AppState>) -> Result<bool, String> {
    let own_changed = sync_own_mod_list(&state).unwrap_or(false);
    let sub_changed = sync_subscribed_mod_lists(&state)?;
    apply_embedded_node_deny(&state);
    Ok(own_changed || sub_changed)
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn publish_mod_flag_core(
    state: &AppState,
    target: ModTarget,
    category: u64,
    comment: &str,
) -> Result<(), String> {
    publish_flag_impl(state, target, category, comment)
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn publish_mod_flag_core_with_hook(
    state: &AppState,
    target: ModTarget,
    category: u64,
    comment: &str,
    before_network: impl FnOnce(),
) -> Result<(), String> {
    publish_flag_impl_with_hook(state, target, category, comment, before_network)
}

/// 購読中 ModList の現状態の和集合を、ホスティング中の埋め込みノードの
/// deny リストに反映する。account はオブジェクトキー接頭辞、post は
/// 署名済み投稿の post_id という別名空間で解釈する(post_id は投稿者が
/// 選べる値なので、アカウント ID の接頭辞と混ぜない)。
#[cfg(not(kamelio_web))]
pub(crate) fn apply_embedded_node_deny(state: &AppState) {
    let enabled = state.app_data.lock().map(|d| d.node_hosting).unwrap_or(false);
    if !enabled {
        return;
    }
    let Some(server) = state
        .hosting_server
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(std::sync::Arc::clone))
    else {
        return;
    };
    let mut accounts = std::collections::BTreeSet::<Vec<u8>>::new();
    let mut posts = std::collections::BTreeSet::<[u8; 32]>::new();
    if let Ok(d) = state.app_data.lock() {
        for l in &d.mod_list_states {
            if !d.mod_list_subscriptions.contains(&l.account_hex) {
                continue;
            }
            for (kind, id) in &l.targets {
                if let Some(bytes) = hex_decode(id) {
                    if kind == "account" {
                        accounts.insert(bytes);
                    } else if kind == "post" {
                        if let Ok(id) = <[u8; 32]>::try_from(bytes.as_slice()) {
                            posts.insert(id);
                        }
                    }
                }
            }
        }
    }
    let prefixes: Vec<Vec<u8>> = accounts.into_iter().collect();
    let post_ids: Vec<[u8; 32]> = posts.into_iter().collect();
    let node = server.node();
    // ノードごとに起動後 1 回は差分がなくても reconcile する。クラッシュで解除の
    // 追記だけが失われると、ジャーナル上は隔離のままだがメモリ上の拒否ルールは
    // 空に見え、差分なし最適化で永久に配信へ戻らないため。
    let server_id = std::sync::Arc::as_ptr(&server) as usize;
    let force_reconcile = state
        .embedded_node_deny_reconciled
        .lock()
        .map(|done| !done.contains(&server_id))
        .unwrap_or(false);
    let mut restored = Vec::new();
    let mut applied = false;
    if let Ok(mut n) = node.lock() {
        let current_posts: std::collections::BTreeSet<[u8; 32]> = n.denied_post_ids().copied().collect();
        let wanted_posts: std::collections::BTreeSet<[u8; 32]> = post_ids.iter().copied().collect();
        // 通常は差分があるときだけ置き直す(del は購読状態から外れるので自然に解除される)。
        if force_reconcile || n.denied_prefixes() != prefixes.as_slice() || current_posts != wanted_posts {
            restored = n.set_denied_objects(prefixes, post_ids, now());
            applied = true;
        }
    }
    if applied {
        if let Ok(mut done) = state.embedded_node_deny_reconciled.lock() {
            done.insert(server_id);
        }
    }
    // 署名検証はノードのロックの外で行い、件数はヘルパー側で区切る。
    if !restored.is_empty() {
        kamelio_net::reindex_restored_posts(&node, &restored);
    }
}

#[cfg(kamelio_web)]
pub(crate) fn apply_embedded_node_deny(_state: &AppState) {}

/// 購読を追加する。
#[tauri::command(async)]
pub fn subscribe_mod_list(
    account_hex: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let account_hex = account_hex.trim().to_ascii_lowercase();
    hex_to_account(&account_hex).ok_or("bad account")?;
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let added = with_app_data(&state, |d| {
            if d.mod_list_subscriptions.contains(&account_hex) {
                return Ok(false);
            }
            if d.mod_list_subscriptions.len() >= MAX_MOD_SUBSCRIPTIONS {
                return Err("mod list subscription capacity".to_string());
            }
            d.mod_list_subscriptions.push(account_hex.clone());
            Ok(true)
        })??;
        if !added {
            return Ok(());
        }
        crate::persist_vault_locked(&state)?;
    }
    // 追加直後に同期を試す(結果はバックグラウンドで反映される)。
    let app = app.clone();
    crate::platform::spawn("kamelio-modlist-sync", move || {
        use tauri::Manager;
        let state = app.state::<AppState>();
        let _ = sync_subscribed_mod_lists(&state);
    });
    Ok(())
}

#[tauri::command(async)]
pub fn unsubscribe_mod_list(account_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let account_hex = account_hex.trim().to_ascii_lowercase();
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let changed = with_app_data(&state, |d| {
        let before = d.mod_list_subscriptions.len() + d.mod_list_states.len();
        d.mod_list_subscriptions.retain(|a| a != &account_hex);
        d.mod_list_states.retain(|l| l.account_hex != account_hex);
        before != d.mod_list_subscriptions.len() + d.mod_list_states.len()
    })?;
    if changed {
        crate::persist_vault_locked(&state)?;
        apply_embedded_node_deny(&state);
    }
    Ok(())
}

#[tauri::command(async)]
pub fn list_mod_list_subscriptions(state: tauri::State<AppState>) -> Vec<ModListSubscriptionInfo> {
    let Ok(self_hex) = with_client(&state, |c| Ok(hex_encode(&c.account().account_id()))) else {
        return Vec::new();
    };
    let Ok(d) = state.app_data.lock() else { return Vec::new() };
    d.mod_list_subscriptions
        .iter()
        .map(|a| {
            let l = d.mod_list_states.iter().find(|x| &x.account_hex == a);
            let targets = l
                .map(|x| {
                    x.targets
                        .iter()
                        .take(64)
                        .map(|(k, id)| {
                            let name = if k == "account" {
                                let n = social::identity_of(&d, id, &self_hex).0;
                                if n.starts_with(&id[..8.min(id.len())]) {
                                    String::new()
                                } else {
                                    n
                                }
                            } else {
                                String::new()
                            };
                            ModTargetInfo {
                                kind: k.clone(),
                                id: id.clone(),
                                name,
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            ModListSubscriptionInfo {
                account: a.clone(),
                name: social::identity_of(&d, a, &self_hex).0,
                seq: l.map(|x| x.seq).unwrap_or(0),
                target_count: l.map(|x| x.targets.len()).unwrap_or(0),
                targets,
            }
        })
        .collect()
}

/// 購読先の ModList を取得・検証し、現状態を Vault に反映する。
/// v1 は各版に累積操作が載るので、検証済みの最新版 1 件から現状態を再構成できる。
pub(crate) fn sync_subscribed_mod_lists(state: &AppState) -> Result<bool, String> {
    let own = own_node_addrs(state);
    let (gen, nodes, subs) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        (gen, search_nodes(&d, &own), d.mod_list_subscriptions.clone())
    };
    if subs.is_empty() {
        return Ok(false);
    }
    let mut accepted: Vec<(String, u64, ModerationTargets)> = Vec::new();
    for sub in &subs {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(social::ACCOUNT_SWITCHED.into());
        }
        let Some(account) = hex_to_account(sub) else { continue };
        // すべての応答から最も新しい版を選ぶ。最初に応答したノードの古い版で
        // 止めると、巻き戻しゲートが同じ版を受理し続けて新しい版へ追いつけない。
        let mut best: Option<(kamelio_core::objects::ModList, [u8; 32])> = None;
        let mut conflict = false;
        for addr in &nodes {
            let Ok(mut conn) = connect_node(state, addr) else { continue };
            let Some(root) = cached_root_key(state, &mut conn, &account).ok().flatten() else {
                continue;
            };
            let Ok(Some((list, hash))) =
                Client::fetch_mod_list_with_root_raw(&mut conn, &account, &root)
            else {
                continue;
            };
            match &best {
                None => best = Some((list, hash)),
                Some((cur, cur_hash)) if list.seq > cur.seq => best = Some((list, hash)),
                Some((cur, cur_hash)) if list.seq == cur.seq && hash != *cur_hash => conflict = true,
                _ => {}
            }
        }
        if conflict {
            continue;
        }
        if let Some((list, hash)) = best {
            // 巻き戻しゲートはクライアントのロック下で。受理したものだけを採用する。
            if with_same_client(state, gen, |c| {
                c.accept_mod_list_gate(&account, list.seq, hash)
                    .map_err(|_| "gate".to_string())
            })
            .is_err()
            {
                continue;
            }
            if let Ok(targets) = apply_mod_list_versions([&list]) {
                accepted.push((sub.clone(), list.seq, targets));
            }
        }
    }
    if accepted.is_empty() {
        return Ok(false);
    }
    // ネットワーク待ちの後なので、世代を確認してから書く。巻き戻しゲートは
    // クライアントスナップショットに入るので、表示用の現状態に差が無くても
    // (TTL 更新などで)受理した版は必ず Vault へ残す。
    let had_accepted = !accepted.is_empty();
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(state, gen)?;
    let changed = with_app_data(state, |d| {
        let before = d.mod_list_states.clone();
        for (account_hex, seq, targets) in accepted {
            // ネットワーク待ちの間に購読解除されたものは書き戻さない
            // (解除済みの状態を in-flight 同期が復活させない)。
            if !d.mod_list_subscriptions.contains(&account_hex) {
                continue;
            }
            let mut flat: Vec<(String, String)> = targets
                .accounts
                .iter()
                .map(|id| ("account".to_string(), hex_encode(id)))
                .chain(
                    targets
                        .posts
                        .iter()
                        .map(|id| ("post".to_string(), hex_encode(id))),
                )
                .chain(
                    targets
                        .pdq_hashes
                        .iter()
                        .map(|id| ("pdq".to_string(), hex_encode(id))),
                )
                .collect();
            flat.sort_by(|a, b| {
                mod_target_kind_rank(&a.0)
                    .cmp(&mod_target_kind_rank(&b.0))
                    .then_with(|| a.1.cmp(&b.1))
            });
            let pos = d.mod_list_states.iter().position(|x| x.account_hex == account_hex);
            let next = StoredModListState { account_hex, seq, targets: flat };
            match pos {
                Some(i) => d.mod_list_states[i] = next,
                None => d.mod_list_states.push(next),
            }
        }
        enforce_mod_list_states_budget(&mut d.mod_list_states);
        d.mod_list_states != before
    })?;
    if had_accepted {
        crate::persist_vault_locked(state)?;
    }
    if changed {
        apply_embedded_node_deny(state);
    }
    Ok(changed)
}

/// 定期同期での購読 ModList の間引き付き更新。初回・購読追加直後は間隔を待たない。
pub(crate) fn sync_subscribed_mod_lists_maybe(state: &AppState) {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = now();
    if now.saturating_sub(LAST.load(std::sync::atomic::Ordering::Relaxed)) < 600 {
        return;
    }
    let has_subs = state
        .app_data
        .lock()
        .map(|d| !d.mod_list_subscriptions.is_empty())
        .unwrap_or(false);
    if !has_subs {
        return;
    }
    LAST.store(now, std::sync::atomic::Ordering::Relaxed);
    let _ = sync_subscribed_mod_lists(state);
}


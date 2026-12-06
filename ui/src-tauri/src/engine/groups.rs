// グループのメンバー管理(一覧・除去・退出)。
//
// 名簿を変えられるのは作成者だけ(kamelio-group v1)。作成者がメンバーを外すと
// エポックが進み、残りのメンバーには新しい名簿と作成者の新しいシードを、外した
// メンバーには名簿だけを送る(受け取った側は自分が外れたことを知り、状態を捨てる)。
// 作成者でないメンバーの退出は、作成者への通知(E2EE の DM に載せた制御情報)と
// 手元の状態の破棄で行う。通知を受けた作成者は、そのメンバーを名簿から外す。
// 作成者が抜けるとメンバー管理ができなくなるので、作成者の退出はグループの解散として扱う。

use super::*;

/// 自分のシードの配布を保留にする(招待・名簿の更新を受けたとき)。
/// 既に保留中なら、成功回数と試行時刻を戻して最初から配り直す。
pub(crate) fn mark_seed_pending(d: &mut AppData, group_hex: &str, now: u64) {
    match d
        .pending_seed_groups
        .iter_mut()
        .find(|p| p.group_hex == group_hex)
    {
        Some(p) => {
            p.rounds = 0;
            p.last_attempt = 0;
            p.started = now;
        }
        None => d.pending_seed_groups.push(PendingSeedDist {
            group_hex: group_hex.to_string(),
            rounds: 0,
            last_attempt: 0,
            started: now,
        }),
    }
}

#[derive(Serialize)]
pub struct MemberInfo {
    pub account: String,
    pub name: String,
    pub avatar: String,
    pub devices: usize,
    pub is_self: bool,
}

#[tauri::command]
pub fn group_members(
    group_hex: String,
    state: tauri::State<AppState>,
) -> Result<Vec<MemberInfo>, String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let (self_hex, members) = with_client(&state, |c| {
        Ok((hex_encode(&c.account().account_id()), c.group_members(&gid)))
    })?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut out: Vec<MemberInfo> = Vec::new();
    for m in &members {
        let hex = hex_encode(&m.account);
        if let Some(x) = out.iter_mut().find(|x| x.account == hex) {
            x.devices += 1;
            continue;
        }
        let (name, avatar, _) = social::identity_of(&d, &hex, &self_hex);
        out.push(MemberInfo {
            is_self: hex == self_hex,
            account: hex,
            name,
            avatar,
            devices: 1,
        });
    }
    Ok(out)
}

/// 作成者として、アカウントの全端末を名簿から外して配り直す。
pub(crate) fn remove_member_core(
    state: &AppState,
    gid: &[u8; 32],
    account: &AccountId,
) -> Result<(), String> {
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
    // 1. 名簿から外す(まだネットワークには出さない)。
    let remaining: Vec<AccountId> = with_client(state, |c| {
        if !c.is_group_creator(gid) {
            return Err("グループの作成者だけがメンバーを外せます".to_string());
        }
        let mine = c.account().account_id();
        if *account == mine {
            return Err("自分自身は外せません".to_string());
        }
        let targets: Vec<[u8; 16]> = c
            .group_members(gid)
            .iter()
            .filter(|m| m.account == *account)
            .map(|m| m.device)
            .collect();
        if targets.is_empty() {
            return Err("メンバーではありません".to_string());
        }
        for dev in &targets {
            c.group_remove_member(gid, account, dev)
                .map_err(|_| "remove member failed".to_string())?;
        }
        let mut rest: Vec<AccountId> = c
            .group_members(gid)
            .iter()
            .map(|m| m.account)
            .filter(|a| *a != mine)
            .collect();
        rest.sort();
        rest.dedup();
        Ok(rest)
    })?;
    // 2. 残りのメンバーには新しい名簿とシード、外したメンバーには名簿だけを送る。
    let mut jobs: Vec<PeerJob> = Vec::new();
    for acc in &remaining {
        if let Ok(found) = discover_peer_devices(state, &nodes, acc, now) {
            jobs.extend(found);
        }
    }
    let removed_jobs = discover_peer_devices(state, &nodes, account, now).unwrap_or_default();
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    with_client(state, |c| {
        bind_job_session_vks(c, &jobs);
        bind_job_session_vks(c, &removed_jobs);
        for job in &jobs {
            let blob = c
                .send_group_distribution(&job.peer, gid, false, now)
                .map_err(|_| "distribution failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        for job in &removed_jobs {
            let blob = c
                .send_group_distribution(&job.peer, gid, true, now)
                .map_err(|_| "distribution failed".to_string())?;
            prepared.push((job.dests.clone(), blob));
        }
        Ok(())
    })?;
    // 3. 名簿とセッションの状態を永続化してから配送する。
    persist_vault(state)?;
    let expires = now + 30 * 86400;
    for (dests, blob) in &prepared {
        deposit_to_dests(state, dests, blob, expires);
    }
    Ok(())
}

/// メンバーを外す(作成者のみ)。
#[tauri::command(async)]
pub fn remove_group_member(
    group_hex: String,
    account_hex: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let account = hex_to_account(account_hex.trim()).ok_or("invalid account id")?;
    remove_member_core(&state, &gid, &account)
}

/// グループから抜ける。作成者なら全員を外して解散する。
#[tauri::command(async)]
pub fn leave_group(group_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let ghex = hex_encode(&gid);
    let own = own_node_addrs(&state);
    let nodes = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")
        .map(|d| effective_nodes(&d, &own))?;
    let now = now();
    let (creator, others) = with_client(&state, |c| {
        let mine = c.account().account_id();
        let mut others: Vec<AccountId> = c
            .group_members(&gid)
            .iter()
            .map(|m| m.account)
            .filter(|a| *a != mine)
            .collect();
        others.sort();
        others.dedup();
        Ok((c.is_group_creator(&gid), others))
    })?;
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    if !nodes.is_empty() && !others.is_empty() {
        let mut jobs: Vec<PeerJob> = Vec::new();
        for acc in &others {
            if let Ok(found) = discover_peer_devices(&state, &nodes, acc, now) {
                jobs.extend(found);
            }
        }
        with_client(&state, |c| {
            bind_job_session_vks(c, &jobs);
            if creator {
                // 解散: 全員を名簿から外し、外れたことを伝える(名簿だけの配布)。
                for m in c.group_members(&gid) {
                    if m.account != c.account().account_id() {
                        let _ = c.group_remove_member(&gid, &m.account, &m.device);
                    }
                }
                for job in &jobs {
                    if let Ok(blob) = c.send_group_distribution(&job.peer, &gid, true, now) {
                        prepared.push((job.dests.clone(), blob));
                    }
                }
            } else {
                // 退出の通知(作成者だけが名簿から外せる。他のメンバーは無視する)。
                let meta = social::AppMeta {
                    group_leave: Some(ghex.clone()),
                    ..Default::default()
                }
                .encode();
                for job in &jobs {
                    if let Ok(blob) = c.send_text_with_app(&job.peer, "", meta.clone(), now) {
                        prepared.push((job.dests.clone(), blob));
                    }
                }
            }
            Ok(())
        })?;
    }
    // 手元の状態を捨てる(墓標を残すので、古い配布が遅れて届いても再参加しない)。
    with_client(&state, |c| {
        c.leave_group(&gid);
        Ok(())
    })?;
    with_app_data(&state, |d| {
        d.group_messages.retain(|m| m.group_hex != ghex);
        d.pending_seed_groups.retain(|p| p.group_hex != ghex);
    })?;
    persist_vault(&state)?;
    let expires = now + 30 * 86400;
    for (dests, blob) in &prepared {
        deposit_to_dests(&state, dests, blob, expires);
    }
    Ok(())
}

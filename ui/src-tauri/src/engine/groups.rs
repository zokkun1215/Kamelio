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

#[tauri::command(async)]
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
    remove_member_core_impl(state, gid, account, || {})
}

pub(crate) fn remove_member_core_impl(
    state: &AppState,
    gid: &[u8; 32],
    account: &AccountId,
    before_critical: impl FnOnce(),
) -> Result<(), String> {
    let own = own_node_addrs(state);
    // 世代・接続先・解除状態・現在の名簿を同じ persist_lock の下で確定する。
    let (gen, nodes, roster_before, recipients, target_devices, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = send_gate_locked(state, &own)?;
        let route = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| NetRoute::from_data(&d))?;
        let (roster, recipients, targets) = with_same_client(state, gen, |c| {
            if !c.is_group_creator(gid) {
                return Err("グループの作成者だけがメンバーを外せます".to_string());
            }
            let mine = c.account().account_id();
            if *account == mine {
                return Err("自分自身は外せません".to_string());
            }
            let members = c.group_members(gid);
            let targets: Vec<[u8; 16]> = members
                .iter()
                .filter(|m| m.account == *account)
                .map(|m| m.device)
                .collect();
            if targets.is_empty() {
                return Err("メンバーではありません".to_string());
            }
            let mut roster: Vec<(AccountId, [u8; 16])> =
                members.iter().map(|m| (m.account, m.device)).collect();
            roster.sort();
            let target_set: std::collections::HashSet<[u8; 16]> = targets.iter().copied().collect();
            let mut recipients: Vec<AccountId> = members
                .iter()
                .filter(|m| {
                    m.account != mine
                        && !(m.account == *account && target_set.contains(&m.device))
                })
                .map(|m| m.account)
                .collect();
            recipients.sort();
            recipients.dedup();
            Ok((roster, recipients, targets))
        })?;
        (gen, nodes, roster, recipients, targets, route)
    };
    let now = now();

    // 1. 残るメンバーと外すメンバーの発見を、名簿変更より先に全部行う。
    //    発見できない端末があっても pending 配布で追いかけるため、
    //    名簿変更と配布生成は atomic に進める。
    // 発見できない端末があっても悲観的 pending の再配布で追いかける。
    // 残るメンバーの発見失敗はクリア判定に使う(届いていないのに保留を外さない)。
    let mut jobs: Vec<PeerJob> = Vec::new();
    let mut member_incomplete = false;
    for acc in &recipients {
        match discover_peer_devices(state, &nodes, acc, now, route) {
            Ok(found) => jobs.extend(found),
            Err(_) => member_incomplete = true,
        }
    }
    let removed_jobs = discover_peer_devices(state, &nodes, account, now, route).unwrap_or_default();

    // 2. 世代確認・名簿変更・配布暗号化・水位整理・pending 記録・永続化を
    //    1 つの critical section で完了する。
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    // メンバー向けの配布物の数(prepared の先頭)。除去通知(後ろ)は再配布の対象外なので、
    // その配送失敗は保留のクリア判定に入れない。
    let mut member_blobs = 0usize;
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        send_gate_locked(state, &own)?;
        before_critical();
        let remaining: Vec<AccountId> = with_same_client(state, gen, |c| {
            if !c.is_group_creator(gid) {
                return Err("グループの作成者だけがメンバーを外せます".to_string());
            }
            let mut current: Vec<(AccountId, [u8; 16])> = c
                .group_members(gid)
                .iter()
                .map(|m| (m.account, m.device))
                .collect();
            current.sort();
            if current != roster_before {
                return Err("グループの名簿が変更されました。もう一度試してください".to_string());
            }
            for dev in &target_devices {
                c.group_remove_member(gid, account, dev)
                    .map_err(|_| "remove member failed".to_string())?;
            }
            bind_job_session_vks(c, &jobs);
            bind_job_session_vks(c, &removed_jobs);
            // 暗号化に失敗した端末の分は pending の再配布で追いかける。
            for job in &jobs {
                match c.send_group_distribution(&job.peer, gid, false, now) {
                    Ok(blob) => {
                        prepared.push((job.dests.clone(), blob));
                        member_blobs += 1;
                    }
                    Err(_) => member_incomplete = true,
                }
            }
            for job in &removed_jobs {
                if let Ok(blob) = c.send_group_distribution(&job.peer, gid, true, now) {
                    prepared.push((job.dests.clone(), blob));
                }
            }
            let mine = c.account().account_id();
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
        // 既読水位は新しい名簿全体に揃える(外した相手だけでなく、
        // 過去の不整合で残った非メンバーの分も落とす)。
        let roster_hex: Vec<String> = remaining.iter().map(|a| hex_encode(a)).collect();
        let group_hex = hex_encode(gid);
        with_app_data(state, |d| {
            prune_group_read_to_roster(d, &group_hex, &roster_hex);
            // 配布の成否に関わらず、ここで必ず保留を立てる(悲観的)。永続化と配布の
            // 間でクラッシュすると pending の記録が無いまま伝播が永続的に失われた。
            // 全部届いたら後で外す。再配布は現在の名簿(= 除去済み)に対して行われるので
            // 重ねて配っても正しい。
            mark_seed_pending(d, &group_hex, now);
        })?;
        crate::persist_vault_locked(state)?;
    }

    // 3. 永続化後に配送する。全部届いたら保留を外す(届かない端末があれば残り、
    //    ポーリングの再配布に引き継がれる)。
    ensure_generation_current(state, gen)?;
    let expires = now + 30 * 86400;
    for (i, (dests, blob)) in prepared.iter().enumerate() {
        // 届かなかった端末分は保留のまま再配布に回す。除去通知(prepared の後ろ)は
        // 再配布されないので、そちらの失敗はクリア判定に入れない。
        if deposit_to_dests(state, dests, blob, expires, route) == 0 && i < member_blobs {
            member_incomplete = true;
        }
    }
    if !member_incomplete {
        let group_hex = hex_encode(gid);
        if let Ok(_persist) = state.persist_lock.lock() {
            if ensure_generation_locked(state, gen).is_ok() {
                let _ = with_app_data(state, |d| {
                    d.pending_seed_groups.retain(|p| p.group_hex != group_hex);
                })
                .and_then(|_| crate::persist_vault_locked(state));
            }
        }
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
    leave_group_core(&state, &group_hex)
}

/// 退出の本体(招待の拒否からも呼ぶ)。
pub(crate) fn leave_group_core(state: &AppState, group_hex: &str) -> Result<(), String> {
    leave_group_core_with(state, group_hex, true)
}

/// 退出の本体。`notify_network` が false のときは通信を一切行わず手元だけで破棄する
/// (未検証の偽招待を拒否するときに、名簿に並んだ無関係な相手へ接続・セッション確立しないため)。
fn leave_group_core_with(
    state: &AppState,
    group_hex: &str,
    notify_network: bool,
) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let ghex = hex_encode(&gid);
    let own = own_node_addrs(state);
    // 通信を伴う退出は送信ゲート(解除端末・接続先)を最初に確定する。
    // 手元だけの破棄(偽招待の拒否)は送信しないためゲートを要求しない。
    let (gen, nodes, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let nodes = if notify_network {
            send_gate_locked(state, &own)?
        } else {
            state
                .app_data
                .lock()
                .map_err(|_| "lock poisoned")
                .map(|d| effective_nodes(&d, &own))?
        };
        let route = state
            .app_data
            .lock()
            .map_err(|_| "lock poisoned")
            .map(|d| NetRoute::from_data(&d))?;
        (gen, nodes, route)
    };
    let now = now();
    let (is_creator, notify_targets) = with_same_client(state, gen, |c| {
        let mine = c.account().account_id();
        let is_creator = c.is_group_creator(&gid);
        let targets: Vec<AccountId> = if !notify_network {
            Vec::new()
        } else if is_creator {
            // 作成者の退出は解散: 自分以外の全メンバーに名簿更新(追放)を送る。
            let mut others: Vec<AccountId> = c
                .group_members(&gid)
                .iter()
                .map(|m| m.account)
                .filter(|a| *a != mine)
                .collect();
            others.sort();
            others.dedup();
            others
        } else {
            // 非作成者の退出は作成者だけに通知する(名簿を変更できるのは作成者のみ)。
            c.group_creator(&gid)
                .filter(|a| *a != mine)
                .into_iter()
                .collect()
        };
        Ok((is_creator, targets))
    })?;
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
    let jobs: Vec<PeerJob> = if !nodes.is_empty() && !notify_targets.is_empty() {
        let mut js = Vec::new();
        for acc in &notify_targets {
            if let Ok(found) = discover_peer_devices(state, &nodes, acc, now, route) {
                js.extend(found);
            }
        }
        js
    } else {
        Vec::new()
    };
    // 作成者の解散は残る全メンバーへ名簿更新を届けて初めて成立する。誰の端末も
    // 見つからないまま手元だけ破棄すると、他のメンバーに作成者が残ったグループが
    // 取り残されるので、通信が戻ってからやり直せるよう中断する。
    if notify_network && is_creator && !notify_targets.is_empty() && jobs.is_empty() {
        return Err("メンバーの端末を発見できませんでした。通信が戻ってからやり直してください".into());
    }
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if notify_network {
            // 発見中に端末が解除されていたら通知を暗号化しない。
            send_gate_locked(state, &own)?;
        }
        with_same_client(state, gen, |c| {
            if !jobs.is_empty() {
                bind_job_session_vks(c, &jobs);
            }
            if is_creator {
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
            } else if !jobs.is_empty() {
                // 退出の通知(作成者だけへ送る)。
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
            // 手元の状態を捨てる(墓標を残すので、古い配布が遅れて届いても再参加しない)。
            c.leave_group(&gid);
            Ok(())
        })?;
        with_app_data(state, |d| {
            d.group_messages.retain(|m| m.group_hex != ghex);
            d.group_read.retain(|(g, _)| *g != ghex);
            d.pending_seed_groups.retain(|p| p.group_hex != ghex);
            d.pending_group_invites.retain(|p| p.group_hex != ghex);
        })?;
        crate::persist_vault_locked(state)?;
    }
    if notify_network {
        ensure_generation_current(state, gen)?;
    }
    let expires = now + 30 * 86400;
    for (dests, blob) in &prepared {
        deposit_to_dests(state, dests, blob, expires, route);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 招待の承認・拒否
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct GroupInviteInfo {
    pub group_hex: String,
    pub inviter: String,
    pub inviter_name: String,
    pub inviter_avatar: String,
    /// 招待者が確かめ済みか。偽なら UI は成り済ましの可能性を警告する。
    pub verified: bool,
    pub at: u64,
}

/// 承認待ちのグループ招待の一覧。
#[tauri::command(async)]
pub fn list_group_invites(state: tauri::State<AppState>) -> Result<Vec<GroupInviteInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(d.pending_group_invites
        .iter()
        .map(|p| {
            let (name, avatar, _) = social::identity_of(&d, &p.inviter_hex, &self_hex);
            GroupInviteInfo {
                group_hex: p.group_hex.clone(),
                inviter: p.inviter_hex.clone(),
                inviter_name: name,
                inviter_avatar: avatar,
                verified: p.verified,
                at: p.at,
            }
        })
        .collect())
}

/// グループ招待を承認する。自分のシード配布(=参加の意思表示)を始め、
/// グループが一覧に出るようになる。
#[tauri::command(async)]
pub fn accept_group_invite(group_hex: String, state: tauri::State<AppState>) -> Result<(), String> {
    accept_group_invite_core(&state, &group_hex)
}

/// 承認の本体(e2e テストからも呼ぶ)。
pub(crate) fn accept_group_invite_core(state: &AppState, group_hex: &str) -> Result<(), String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let ghex = hex_encode(&gid);
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let is_pending = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")?
        .pending_group_invites
        .iter()
        .any(|p| p.group_hex == ghex);
    if !is_pending {
        return Err("承認待ちの招待ではありません".into());
    }
    // 暗号状態として参加していなければ承認できない(配布がまだ届いていない等)。
    with_client(state, |c| {
        if c.group_members(&gid).is_empty() {
            return Err("招待のデータがまだ届いていません".to_string());
        }
        c.promote_group_invite(&gid);
        Ok(())
    })?;
    let now = now();
    with_app_data(state, |d| {
        d.pending_group_invites.retain(|p| p.group_hex != ghex);
        mark_seed_pending(d, &ghex, now);
    })?;
    crate::persist_vault_locked(state)?;
    Ok(())
}

/// グループ招待を拒否する。退出と同じ片付け(作成者への通知・墓標・履歴の破棄)を行う。
/// 通知を受けた作成者が名簿から外せば、以後のメッセージは読めなくなる。
#[tauri::command(async)]
pub fn decline_group_invite(
    group_hex: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    // 承認待ちにあることが前提(一覧に出ている参加済みのものは退出で扱う)。
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let ghex = hex_encode(&gid);
    let verified = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")?
        .pending_group_invites
        .iter()
        .find(|p| p.group_hex == ghex)
        .map(|p| p.verified);
    let Some(verified) = verified else {
        return Err("承認待ちの招待ではありません".into());
    };
    // 未検証の招待(成り済ましの可能性)を拒否するときは一切ネットワーク通信を行わない。
    leave_group_core_with(&state, &ghex, verified)
}

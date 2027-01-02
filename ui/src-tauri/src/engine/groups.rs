// グループのメンバー管理(一覧・除去・退出)。
//
// 名簿を変えられるのは作成者だけ(kamelio-group v1)。作成者がメンバーを外すと
// エポックが進み、残りのメンバーには新しい名簿と作成者の新しいシードを、外した
// メンバーには名簿だけを送る(受け取った側は自分が外れたことを知り、状態を捨てる)。
// 作成者でないメンバーの退出は、作成者への通知(E2EE の DM に載せた制御情報)と
// 手元の状態の破棄で行う。通知を受けた作成者は、そのメンバーを名簿から外す。
// 作成者が抜けるとメンバー管理ができなくなるので、作成者の退出はグループの解散として扱う。

use super::*;
use kamelio_client::PromoteGroupOutcome;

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
                let roster_now: Option<Vec<(AccountId, [u8; 16])>> =
                    with_same_client(state, gen, |c| {
                        let mut v: Vec<(AccountId, [u8; 16])> = c
                            .group_members(gid)
                            .iter()
                            .map(|m| (m.account, m.device))
                            .collect();
                        v.sort();
                        Ok(v)
                    })
                    .ok();
                let expected: Vec<(AccountId, [u8; 16])> = roster_before
                    .iter()
                    .filter(|(a, dev)| !(a == account && target_devices.contains(dev)))
                    .copied()
                    .collect();
                if roster_now.as_ref() == Some(&expected) {
                    let _ = with_app_data(state, |d| {
                        d.pending_seed_groups.retain(|p| p.group_hex != group_hex);
                    })
                    .and_then(|_| crate::persist_vault_locked(state));
                }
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
    let (is_creator, notify_targets, roster_before, epoch_before) =
        with_same_client(state, gen, |c| {
            let mine = c.account().account_id();
            let is_creator = c.is_group_creator(&gid);
            let members = c.group_members(&gid);
            let mut roster_before: Vec<(AccountId, [u8; 16])> = members
                .iter()
                .map(|m| (m.account, m.device))
                .collect();
            roster_before.sort();
            let epoch_before = c.group_epoch(&gid);
            let targets: Vec<AccountId> = if !notify_network {
                Vec::new()
            } else if is_creator {
                // 作成者の退出は解散: 自分の別端末も含めた全メンバーに解散配布を送る。
                // (自分の別端末が残ったままだと、後からその端末の配布で復活しないよう
                // 解散の署名を受け取る必要がある。送信元のこの端末自身には送らない。)
                let mut others: Vec<AccountId> = members
                    .iter()
                    .map(|m| m.account)
                    .chain(std::iter::once(mine))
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
            Ok((is_creator, targets, roster_before, epoch_before))
        })?;

    if notify_network && is_creator {
        // 作成者の解散: エポックを 1 進めて名簿を自分だけにした署名済み配布を作る。
        // 受け取った側は全員「自分が名簿から外れた」としてグループを破棄し墓標を残す。
        //
        // 手元の破棄を先に確定させる(メンバーの端末が1台も見つからない・配送が
        // 部分的に失敗する状況で、作成者だけがグループに残り続けるのを防ぐ)。
        // その代わり未達の相手は Vault の `pending_group_dissolves` に残し、
        // ポーリングで同じ署名済み配布を外側だけ新しく暗号化して再送する。
        // 送信元端末の判定用(名簿・エポックの検査後に現在状態で作り直す)。
        let initial_payload = with_same_client(state, gen, |c| {
            c.prepare_group_dissolve(&gid)
                .map_err(|_| "解散通知の組み立てに失敗しました".to_string())
        })?;
        let origin = kamelio_client::DistributionMessage::peek_sender(&initial_payload)
            .ok()
            .map(|(sender, dev, _)| (sender, dev));
        let mut jobs: Vec<PeerJob> = Vec::new();
        let mut undiscovered_accounts: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        if !nodes.is_empty() {
            for acc in &notify_targets {
                match discover_peer_devices(state, &nodes, acc, now, route) {
                    Ok(found) => jobs.extend(found),
                    Err(_) => {
                        undiscovered_accounts.insert(hex_encode(acc));
                    }
                }
            }
        }
        if let Some((sender, dev)) = origin {
            jobs.retain(|j| !(j.peer.account == sender && j.peer.device_id == dev));
        }
        // 自分の別端末が 1 台も発見できなかった場合だけ mine を未達として残す
        // (送信元の端末自身には送らないので、1 端末だけの作成者の mine は残さない)。
        let mut accounts_hex: Vec<String> = undiscovered_accounts.into_iter().collect();
        accounts_hex.sort();
        accounts_hex.dedup();
        let mut devices_hex: Vec<String> = jobs
            .iter()
            .map(|j| dissolve_device_key(&hex_encode(&j.peer.account), &j.peer.device_id))
            .collect();
        devices_hex.sort();
        devices_hex.dedup();
        // (端末キー, 預け先, 暗号文)。同じアカウントの全端末分を個別に試す。
        let prepared: Vec<(String, Vec<Destination>, Vec<u8>)> = {
            let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
            send_gate_locked(state, &own)?;
            let mut payload_now: Vec<u8> = Vec::new();
            let prepared = with_same_client(state, gen, |c| {
                // 発見の間(ネットワーク待ち)に名簿・エポックが変わっていたら、
                // 古い名簿向けの解散配布を作らず退出自体をやり直してもらう。
                let mut current: Vec<(AccountId, [u8; 16])> = c
                    .group_members(&gid)
                    .iter()
                    .map(|m| (m.account, m.device))
                    .collect();
                current.sort();
                if current != roster_before
                    || c.group_epoch(&gid) != epoch_before
                    || !c.is_group_creator(&gid)
                {
                    return Err("グループの名簿が変更されました。もう一度試してください".to_string());
                }
                let payload = c
                    .prepare_group_dissolve(&gid)
                    .map_err(|_| "解散通知の組み立てに失敗しました".to_string())?;
                bind_job_session_vks(c, &jobs);
                let mut prepared = Vec::new();
                for job in &jobs {
                    if let Ok(blob) =
                        c.send_signed_group_control(&job.peer, &payload, now)
                    {
                        let dev_key = dissolve_device_key(
                            &hex_encode(&job.peer.account),
                            &job.peer.device_id,
                        );
                        prepared.push((dev_key, job.dests.clone(), blob));
                    }
                }
                // 手元の状態を先に破棄する(墓標を残すので遅れた古い配布で再参加しない)。
                c.leave_group(&gid);
                payload_now = payload;
                Ok(prepared)
            })?;
            with_app_data(state, |d| {
                d.group_messages.retain(|m| m.group_hex != ghex);
                d.group_read.retain(|(g, _)| *g != ghex);
                d.pending_seed_groups.retain(|p| p.group_hex != ghex);
                d.pending_group_invites.retain(|p| p.group_hex != ghex);
                if !devices_hex.is_empty() || !accounts_hex.is_empty() {
                    d.pending_group_dissolves
                        .retain(|p| p.group_hex != ghex);
                    if d.pending_group_dissolves.len() >= MAX_PENDING_DISSOLVES {
                        let drop_count = d.pending_group_dissolves.len() + 1 - MAX_PENDING_DISSOLVES;
                        d.pending_group_dissolves.drain(..drop_count);
                    }
                    d.pending_group_dissolves.push(PendingGroupDissolve {
                        group_hex: ghex.clone(),
                        payload: payload_now.clone(),
                        accounts: accounts_hex,
                        devices: devices_hex,
                        started: now,
                        last_attempt: now,
                    });
                }
            })?;
            // 送信で進んだ 1 対 1 セッション状態と手元の破棄・未達キューを
            // 配送より先に永続化する(§15.7)。
            crate::persist_vault_locked(state)?;
            prepared
        };

        ensure_generation_current(state, gen)?;
        let expires = now + 30 * 86400;
        let mut delivered_keys: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for (dev_key, dests, blob) in &prepared {
            if deposit_to_dests(state, dests, blob, expires, route) > 0 {
                delivered_keys.insert(dev_key.clone());
            }
        }
        clear_delivered_dissolve(
            state,
            gen,
            &ghex,
            &delivered_keys,
            &Default::default(),
        )?;
        return Ok(());
    }

    let mut jobs: Vec<PeerJob> = Vec::new();
    if notify_network && !nodes.is_empty() && !notify_targets.is_empty() {
        if let Some(creator) = notify_targets.first() {
            if let Ok(found) = discover_peer_devices(state, &nodes, creator, now, route) {
                jobs.extend(found);
            }
        }
    }
    let expires = now + 30 * 86400;
    let mut prepared: Vec<(Vec<Destination>, Vec<u8>)> = Vec::new();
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
            if !is_creator && !jobs.is_empty() {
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
            d.pending_group_dissolves.retain(|p| p.group_hex != ghex);
        })?;
        crate::persist_vault_locked(state)?;
    }
    if notify_network {
        ensure_generation_current(state, gen)?;
    }
    for (dests, blob) in &prepared {
        deposit_to_dests(state, dests, blob, expires, route);
    }
    Ok(())
}

const MAX_PENDING_DISSOLVES: usize = 16;
/// 解散配布の再送を打ち切るまでの期間(7 日)。それ以上届かないメンバーは
/// 次にグループを開いたときでも手元のグループが古いままなので、同じ解散配布が
/// 未達なら届くたびに効く。7 日後は諦める。
const DISSOLVE_RETRY_SECS: u64 = 7 * 86400;
const DISSOLVE_RETRY_INTERVAL: u64 = 15 * 60;

/// `<account_hex>:<device_id_hex>` 形式の未達端末キーを作る。
fn dissolve_device_key(acc_hex: &str, device_id: &[u8; 16]) -> String {
    format!("{acc_hex}:{}", hex_encode(device_id))
}

/// 届いた端末(および全端末に届いたアカウント)を解散再送キューから外す。
/// 未達アカウント・未達端末のどちらも無くなった項目は削除する。
pub(crate) fn clear_delivered_dissolve(
    state: &AppState,
    gen: u64,
    group_hex: &str,
    delivered_keys: &std::collections::HashSet<String>,
    resolved_accounts: &std::collections::HashMap<String, Vec<String>>,
) -> Result<(), String> {
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    ensure_generation_locked(state, gen)?;
    let changed = with_app_data(state, |d| {
        let mut changed = false;
        for p in &mut d.pending_group_dissolves {
            if p.group_hex != group_hex {
                continue;
            }
            let before_devs = p.devices.len();
            p.devices.retain(|k| !delivered_keys.contains(k));
            changed |= p.devices.len() != before_devs;
            for (acc, expected_devs) in resolved_accounts {
                let prefix = format!("{acc}:");
                // 解決できたアカウントは「未発見アカウント」から外し、未達端末の
                // 集合へ現在の発見結果を足す。discover_peer_devices は端末の
                // バンドル取得・版ゲート拒否で一部端末をスキップした部分的な一覧を
                // 返しうるため、既存の未達端末(今回届いていないもの)は消さずに残す。
                // 新しい端末は未達として追加し、届いた端末は先頭の retain で既に外れている。
                let before_accounts = p.accounts.len();
                p.accounts.retain(|a| a != acc);
                changed |= p.accounts.len() != before_accounts;
                let mut before: Vec<String> = p
                    .devices
                    .iter()
                    .filter(|k| k.starts_with(&prefix))
                    .cloned()
                    .collect();
                before.sort();
                before.dedup();
                let mut desired = before.clone();
                for k in expected_devs {
                    if !delivered_keys.contains(k) && !desired.iter().any(|x| x == k) {
                        desired.push(k.clone());
                    }
                }
                desired.sort();
                desired.dedup();
                changed |= before != desired;
                p.devices.retain(|k| !k.starts_with(&prefix));
                p.devices.extend(desired);
            }
        }
        let before_items = d.pending_group_dissolves.len();
        d.pending_group_dissolves
            .retain(|p| !p.accounts.is_empty() || !p.devices.is_empty());
        changed || d.pending_group_dissolves.len() != before_items
    })?;
    if changed {
        crate::persist_vault_locked(state)?;
    }
    Ok(())
}

/// 選択時に進めた `last_attempt` を未試行の項目(現在以降)について元へ戻して永続化する。
/// 呼び出し側は persist_lock を保持していること。
fn restore_pending_dissolve_attempts(state: &AppState, items: &[(String, u64)]) {
    let changed = with_app_data(state, |d| {
        let mut changed = false;
        for (ghex, prev) in items {
            for p in &mut d.pending_group_dissolves {
                if p.group_hex == *ghex && p.last_attempt != *prev {
                    p.last_attempt = *prev;
                    changed = true;
                }
            }
        }
        changed
    })
    .unwrap_or(false);
    if changed {
        let _ = crate::persist_vault_locked(state);
    }
}

/// 招待者の検証(Claim::GroupInviter)が完了した、承認済みの隔離グループを
/// 有効化する。未検証の招待は承認されていても隔離したまま残し、名簿更新・
/// シード配布・送受信を行わない(成り済ましの招待対策)。
///
/// 1 件ずつ独立にコミットする: 有効化に成功したグループはその場で
/// 承認待ちから外してシード配布を予約し、永続化する。後続が容量超過などで
/// 失敗しても成功分は取り消さず、失敗分は承認待ちに残して次の機会に回す
/// (有効化済みなのに保留にも一覧にも出ないグループを作らない)。
pub(crate) fn process_pending_group_invites(state: &AppState) {
    let now = now();
    let Ok(_persist) = state.persist_lock.lock() else {
        return;
    };
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let verified: Vec<PendingGroupInvite> = match state.app_data.lock() {
        Ok(d) => d
            .pending_group_invites
            .iter()
            .filter(|p| p.verified)
            .cloned()
            .collect(),
        Err(_) => return,
    };
    if verified.is_empty() {
        return;
    }
    for invite in verified {
        let ghex = invite.group_hex.clone();
        let Some(gid) = hex_to_32(&ghex) else {
            continue;
        };
        // シード配布の予約は有効化のコミットで初めて付く。前回の永続化失敗で
        // クライアントだけ先に有効化済みの承認グループを見分ける印として使う。
        let seed_pending = state.app_data.lock().is_ok_and(|d| {
            d.pending_seed_groups
                .iter()
                .any(|p| p.group_hex == ghex)
        });
        // 有効化(隔離解除と保留配布の再生)。容量超過などはこのグループだけ
        // 失敗として扱い、保留に残す。利用者が承認していない招待はクライアントの
        // グループが非隔離でも(関連付け済みの相手からの招待など)有効化・保留解除
        // しない。直前の永続化失敗で既に有効化済みの承認グループだけは、隔離が
        // 解けていてシード配布も予約済みなら完了済みとして再コミットする。
        //
        // 隔離中に作成者が自分を外していた場合は再生の結果グループの状態を破棄する
        // (Removed)。その場合は承認待ちとシード予約だけを片付け、シード配布を
        // 始めない。
        let (resolved, still_present, removed) = match with_same_client(state, gen, |c| {
            if c.group_is_quarantine_accepted(&gid) {
                match c
                    .activate_accepted_verified_invite(&gid)
                    .map_err(|_| "activate group invite failed".to_string())?
                {
                    PromoteGroupOutcome::Activated => {
                        let still_present =
                            c.group_ids().contains(&gid) && !c.group_is_quarantined(&gid);
                        Ok((true, still_present, false))
                    }
                    PromoteGroupOutcome::Removed => Ok((true, false, true)),
                    PromoteGroupOutcome::Unchanged => Ok((false, false, false)),
                }
            } else {
                let already_activated = seed_pending
                    && c.group_ids().contains(&gid)
                    && !c.group_is_quarantined(&gid);
                Ok((already_activated, already_activated, false))
            }
        }) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if !resolved {
            continue;
        }
        let commit = with_app_data(state, |d| {
            d.pending_group_invites.retain(|p| p.group_hex != ghex);
            if still_present {
                mark_seed_pending(d, &ghex, now);
            } else if removed {
                d.pending_seed_groups.retain(|p| p.group_hex != ghex);
            }
        })
        .and_then(|_| crate::persist_vault_locked(state));
        if commit.is_err() && still_present {
            // 永続化に失敗したら承認待ちを戻し、次のポーリングで再コミットする
            // (クライアントは有効化済みなので上の already_active 経路で進める)。
            // Removed ではクライアントが既に破棄・墓標化しているため戻さない
            // (再起動で旧 Vault が読み込まれた場合に再度 Removed を検出して片付く)。
            let _ = with_app_data(state, |d| {
                if !d.pending_group_invites.iter().any(|p| p.group_hex == ghex) {
                    d.pending_group_invites.push(invite.clone());
                }
            });
        }
    }
}

/// 解散の未達通知を再送する(ポーリング末尾から呼ぶ)。
/// 手元のグループは既に破棄済みなので、`Client` のグループ状態ではなく
/// 保存しておいた署名済み配布を使う。
pub(crate) fn process_pending_group_dissolves(state: &AppState) {
    // 招待者の検証が済んだ承認済みグループを先に有効化する。
    process_pending_group_invites(state);
    /// (group_hex, 署名済み配布, 未達アカウント, 未達端末キー, 経路, 実効ノード, 前回試行時刻)
    type DueDissolve = (String, Vec<u8>, Vec<String>, Vec<String>, NetRoute, Vec<String>, u64);

    let now = now();
    let Ok((gen, own)) = (|| {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let own = own_node_addrs(state);
        Ok::<_, String>((gen, own))
    })() else {
        return;
    };
    // 試行対象(間隔が空いている・期限内)を最大 4 件選び、last_attempt を先に進めて永続化する。
    let due: Vec<DueDissolve> = {
        let Ok(_persist) = state.persist_lock.lock() else { return };
        if ensure_generation_locked(state, gen).is_err() || send_gate_locked(state, &own).is_err() {
            return;
        }
        let (route, nodes) = match state.app_data.lock() {
            Ok(d) => (NetRoute::from_data(&d), effective_nodes(&d, &own)),
            Err(_) => return,
        };
        let mut picked: Vec<DueDissolve> = Vec::new();
        let mut dirty = false;
        {
            // persist_vault_locked は内部で app_data を再ロックするため、
            // このスコープを抜けて app_data のガードを手放してから呼ぶ。
            if let Ok(mut d) = state.app_data.lock() {
                // 最後に試した時刻が古い順に選ぶ(先頭の 4 件が毎回選ばれて
                // 後続の項目が永遠に送られない飢餓を防ぐ)。
                let mut due_indices: Vec<usize> = d
                    .pending_group_dissolves
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| {
                        now.saturating_sub(p.started) <= DISSOLVE_RETRY_SECS
                            && (p.last_attempt == 0
                                || now.saturating_sub(p.last_attempt) >= DISSOLVE_RETRY_INTERVAL)
                    })
                    .map(|(i, _)| i)
                    .collect();
                due_indices.sort_by_key(|&i| d.pending_group_dissolves[i].last_attempt);
                for i in due_indices.into_iter().take(4) {
                    let p = &mut d.pending_group_dissolves[i];
                    let previous = p.last_attempt;
                    p.last_attempt = now;
                    dirty = true;
                    picked.push((
                        p.group_hex.clone(),
                        p.payload.clone(),
                        p.accounts.clone(),
                        p.devices.clone(),
                        route,
                        nodes.clone(),
                        previous,
                    ));
                }
                // 期限切れの項目を掃除する。
                let before = d.pending_group_dissolves.len();
                d.pending_group_dissolves
                    .retain(|p| now.saturating_sub(p.started) <= DISSOLVE_RETRY_SECS);
                dirty = dirty || d.pending_group_dissolves.len() != before;
            }
        }
        if dirty && crate::persist_vault_locked(state).is_err() {
            return;
        }
        picked
    };

    let expires = now + 30 * 86400;
    // 送信ゲートで中断した場合に last_attempt を戻すための控え(選択時に進めた前の値)。
    let restore_plan: Vec<(String, u64)> = due
        .iter()
        .map(|(ghex, _, _, _, _, _, previous)| (ghex.clone(), *previous))
        .collect();
    for (due_idx, (ghex, payload, accounts, pending_devices, route, nodes, _previous)) in
        due.into_iter().enumerate()
    {
        if ensure_generation_current(state, gen).is_err() {
            return;
        }
        let origin = kamelio_client::DistributionMessage::peek_sender(&payload)
            .ok()
            .map(|(sender, dev, _)| (sender, dev));
        let is_origin = |j: &PeerJob| {
            origin
                .as_ref()
                .is_some_and(|(s, d)| &j.peer.account == s && &j.peer.device_id == d)
        };
        // 未達端末を持つアカウントと未達アカウントの両方を再探索し、現在の端末一覧を
        // 確定する。届いた端末だけ外し、まだ 1 台でも届いていない端末が残るなら
        // アカウント・端末の両方を残して次回再送する。
        let mut probe_accs: std::collections::BTreeSet<String> =
            accounts.iter().cloned().collect();
        for k in &pending_devices {
            if let Some((a, _)) = k.split_once(':') {
                probe_accs.insert(a.to_string());
            }
        }
        let mut jobs: Vec<PeerJob> = Vec::new();
        let mut resolved_accounts: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for a_hex in &probe_accs {
            let Some(acc) = hex_to_account(a_hex) else {
                continue;
            };
            if let Ok(found) = discover_peer_devices(state, &nodes, &acc, now, route) {
                let expected: Vec<String> = found
                    .iter()
                    .filter(|j| !is_origin(j))
                    .map(|j| {
                        dissolve_device_key(&hex_encode(&j.peer.account), &j.peer.device_id)
                    })
                    .collect();
                resolved_accounts.insert(a_hex.clone(), expected);
                for j in found.into_iter().filter(|j| !is_origin(j)) {
                    jobs.push(j);
                }
            }
        }
        let mut all_jobs: Vec<PeerJob> = Vec::new();
        let mut seen_dev: std::collections::HashSet<String> = std::collections::HashSet::new();
        for j in jobs {
            let k = dissolve_device_key(&hex_encode(&j.peer.account), &j.peer.device_id);
            if seen_dev.insert(k) {
                all_jobs.push(j);
            }
        }
        if all_jobs.is_empty() {
            // 探索だけできた分(別端末が増えた・片方の端末だけ残っていた場合など)を反映する。
            let _ = clear_delivered_dissolve(
                state,
                gen,
                &ghex,
                &Default::default(),
                &resolved_accounts,
            );
            continue;
        }
        let encrypted: Vec<(String, Vec<Destination>, Vec<u8>)> = {
            let Ok(_persist) = state.persist_lock.lock() else { return };
            if ensure_generation_locked(state, gen).is_err() {
                return;
            }
            if send_gate_locked(state, &own).is_err() {
                // 送信ゲート(端末失効・有効ノードなし等)で送れなかった現在以降の
                // 項目は、選択時に進めた last_attempt を元へ戻す。送っていない項目を
                // 15 分待たせず、ゲート解除後すぐ再試行できるようにする。
                restore_pending_dissolve_attempts(state, &restore_plan[due_idx..]);
                return;
            }
            let Ok(prepared) = with_same_client(state, gen, |c| {
                bind_job_session_vks(c, &all_jobs);
                let mut out = Vec::new();
                for job in &all_jobs {
                    if let Ok(blob) = c.send_signed_group_control(&job.peer, &payload, now) {
                        let dev_key = dissolve_device_key(
                            &hex_encode(&job.peer.account),
                            &job.peer.device_id,
                        );
                        out.push((dev_key, job.dests.clone(), blob));
                    }
                }
                Ok(out)
            }) else {
                continue;
            };
            if crate::persist_vault_locked(state).is_err() {
                continue;
            }
            prepared
        };
        let mut delivered: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (dev_key, dests, blob) in &encrypted {
            if deposit_to_dests(state, dests, blob, expires, route) > 0 {
                delivered.insert(dev_key.clone());
            }
        }
        let _ = clear_delivered_dissolve(state, gen, &ghex, &delivered, &resolved_accounts);
    }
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
    /// 未検証の招待を利用者が承認済みか(招待者の検証待ち)。
    pub accepted: bool,
    pub at: u64,
}

/// 承認待ちのグループ招待の一覧。
#[tauri::command(async)]
pub fn list_group_invites(state: tauri::State<AppState>) -> Result<Vec<GroupInviteInfo>, String> {
    let self_hex = with_client(&state, |c| Ok(hex_encode(&c.account().account_id())))?;
    let pending: Vec<PendingGroupInvite> = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")?
        .pending_group_invites
        .clone();
    let accepted: std::collections::HashSet<String> = with_client(&state, |c| {
        Ok(pending
            .iter()
            .filter(|p| {
                hex_to_32(&p.group_hex)
                    .is_some_and(|gid| c.group_is_quarantine_accepted(&gid))
            })
            .map(|p| p.group_hex.clone())
            .collect::<std::collections::HashSet<String>>())
    })
    .unwrap_or_default();
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    Ok(pending
        .iter()
        .map(|p| {
            let (name, avatar, _) = social::identity_of(&d, &p.inviter_hex, &self_hex);
            GroupInviteInfo {
                group_hex: p.group_hex.clone(),
                inviter: p.inviter_hex.clone(),
                inviter_name: name,
                inviter_avatar: avatar,
                verified: p.verified,
                accepted: accepted.contains(&p.group_hex),
                at: p.at,
            }
        })
        .collect())
}

/// グループ招待の承認結果。
/// - `joined`: 参加済み(承認待ちから外れ、シード配布が始まる)
/// - `pending_verification`: 承認を記録したが、招待者の本人確認待ちでまだ参加しない
/// - `removed`: 検証の結果、隔離中に作成者が自分を外していたため参加できない
pub(crate) const INVITE_OUTCOME_JOINED: &str = "joined";
pub(crate) const INVITE_OUTCOME_PENDING_VERIFICATION: &str = "pending_verification";
pub(crate) const INVITE_OUTCOME_REMOVED: &str = "removed";

/// グループ招待を承認する。自分のシード配布(=参加の意思表示)を始め、
/// グループが一覧に出るようになる。未検証の招待は承認状態だけを記録し、
/// 招待者の本人確認が完了するまで隔離したまま保留する。
#[tauri::command(async)]
pub fn accept_group_invite(
    group_hex: String,
    state: tauri::State<AppState>,
) -> Result<String, String> {
    accept_group_invite_core(&state, &group_hex)
}

/// 承認の本体(e2e テストからも呼ぶ)。
pub(crate) fn accept_group_invite_core(
    state: &AppState,
    group_hex: &str,
) -> Result<String, String> {
    let gid = hex_to_32(group_hex.trim()).ok_or("invalid group id")?;
    let ghex = hex_encode(&gid);
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    // 招待者のアカウントと端末鍵が端末リストで照合済みか(Claim::GroupInviter)。
    // 未検証なら承認は受け付けるが、検証が済むまで隔離したまま保留する。
    let verified = state
        .app_data
        .lock()
        .map_err(|_| "lock poisoned")?
        .pending_group_invites
        .iter()
        .find(|p| p.group_hex == ghex)
        .map(|p| p.verified)
        .ok_or_else(|| "承認待ちの招待ではありません".to_string())?;
    // 暗号状態として参加していなければ承認できない(配布がまだ届いていない等)。
    let activated_removed = with_client(state, |c| {
        if c.group_members(&gid).is_empty() {
            return Err("招待のデータがまだ届いていません".to_string());
        }
        if !verified {
            c.accept_group_invite_quarantined(&gid)
                .map_err(|_| {
                    "参加できるグループ数の上限に達しています(不要なグループを退出してから再試行してください)"
                        .to_string()
                })?;
            return Ok(false);
        }
        match c.promote_group_invite(&gid).map_err(|_| {
            "参加できるグループ数の上限に達しています(不要なグループを退出してから再試行してください)"
                .to_string()
        })? {
            PromoteGroupOutcome::Removed => Ok(true),
            PromoteGroupOutcome::Activated | PromoteGroupOutcome::Unchanged => Ok(false),
        }
    })?;
    let now = now();
    with_app_data(state, |d| {
        if verified {
            d.pending_group_invites.retain(|p| p.group_hex != ghex);
            if activated_removed {
                d.pending_seed_groups.retain(|p| p.group_hex != ghex);
            } else {
                mark_seed_pending(d, &ghex, now);
            }
        }
        // 未検証の承認は承認待ちのまま残す(Claim::GroupInviter の照合対象)。
        // シード配布は検証後に process_pending_group_invites が開始する。
    })?;
    crate::persist_vault_locked(state)?;
    Ok(if !verified {
        INVITE_OUTCOME_PENDING_VERIFICATION.to_string()
    } else if activated_removed {
        INVITE_OUTCOME_REMOVED.to_string()
    } else {
        INVITE_OUTCOME_JOINED.to_string()
    })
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

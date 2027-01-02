// 複数端末(§18): 端末リストの統合・端末の解除・端末リンクのセレモニー。
//
// このアプリのアカウントは、どの端末もルート鍵を持つ(リカバリーフレーズからの復元と
// 同じ)。リンクは、新しい端末が自分で生成した端末鍵(§18.3)を既存の端末が承認し、
// 検証コード(§18.2)を目視で照合してから、ルート鍵の種(フレーズのエントロピー)と
// 連絡先などのアプリデータを暗号化チャネルで渡す。ラチェット状態は写さない(§18.6)。
// 結果として、フレーズを手で入力して復元するのと同じ信頼関係になる(リンクはその
// 入力を安全に省くだけ)。秘密を写すことの帰結(解除した端末もルート鍵を持ち続ける)
// は画面で説明する。
//
// 端末の間の連絡は、リンクコード `kamelio://link?n=<ノード>&k=<秘密 16 バイト>` から
// 導いた 2 つの一時メールボックス(新端末宛て・既存端末宛て)を使う。秘密を知る者
// だけが読み書きでき、ノードには暗号文しか見えない。リンクコードを盗み見られても、
// 検証コードの照合で中間者は見抜ける(コードが一致しない)。
//
// 端末リストの統合: どの端末も、公開の前にノード上の自分の端末リストを読み、他の
// 端末の項目を引き継いで版を進める。自分が載っていない新しい版(自分の最後の公開より
// 後のもの)が出ていたら、別の端末から解除されたとみなし、以後は公開も送信もしない。

use super::*;
use kamelio_core::keys::DeviceKeys;
use kamelio_core::link::{LinkAcceptor, LinkChannel, LinkJoiner, LinkTransfer, QrPayload};
use kamelio_core::objects::{DeviceList, DeviceListEntry, Profile, RetiredDevice};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// 端末リストの統合
// ---------------------------------------------------------------------------

pub(crate) fn entry_of(o: &OwnDevice) -> Option<DeviceListEntry> {
    let device_id: [u8; 16] = hex_decode(&o.device_hex)?.as_slice().try_into().ok()?;
    Some(DeviceListEntry {
        device_id,
        verify_key: hex_decode(&o.vk_hex)?,
        ikx_public: hex_to_32(&o.ikx_hex)?,
        pq_encapsulation: hex_decode(&o.pq_hex)?,
        added_epoch: o.added,
    })
}

pub(crate) fn own_of(e: &DeviceListEntry, added: u64) -> OwnDevice {
    own_of_with_label(e, added, String::new())
}

pub(crate) fn own_of_with_label(e: &DeviceListEntry, added: u64, label: String) -> OwnDevice {
    OwnDevice {
        device_hex: hex_encode(&e.device_id),
        vk_hex: hex_encode(&e.verify_key),
        ikx_hex: hex_encode(&e.ikx_public),
        pq_hex: hex_encode(&e.pq_encapsulation),
        added,
        added_version: 0,
        published_version: 0,
        label: sanitize_device_label(&label),
    }
}

/// 自分が載っていない検証済みの端末リスト(版 `version`)が、この端末を
/// 解除したものと言えるか。
///
/// 公開に成功した端末は、最後に自分を含むリストを公開した版(`own_dl_published`)
/// より新しい自分不在のリストで解除とみなす。リンク直後の未公開端末は、リンク時に
/// ノードの検証済みリストから決めた基準版(`link_baseline_version`)より新しい
/// 自分不在のリストで解除とみなす。基準版は公開失敗の試行回数
/// (`device_list_version`)とは独立なので、失敗を重ねても解除を見逃さない。
pub(crate) fn self_revoked_by_listing(d: &AppData, version: u64) -> bool {
    if d.own_dl_published > 0 {
        return version > d.own_dl_published;
    }
    if d.link_baseline_version > 0 {
        return version > d.link_baseline_version;
    }
    // 旧 Vault のリンク端末(基準版が無い)は、従来どおりリンク時に
    // device_list_version = 旧版 + 2 を渡されていたので、その 1 つ前を基準とみなす
    // (version >= device_list_version で解除)。旧版以前や旧版+1 は誤検出しない。
    if d.device_list_version < 2 {
        return false;
    }
    version >= d.device_list_version
}

/// 公開する端末リストに載せる、この端末以外の端末を決める。
///
/// `fetched` はノード上の自分の端末リスト(ルート鍵で検証済み、最も新しい版)。
/// 自分が載っていない新しい版が出ていたら(自分の最後の公開より後)、解除されたと
/// して Err を返し、`device_revoked` を立てる。
pub(crate) fn merge_devices(
    d: &mut AppData,
    own_id: &[u8; 16],
    fetched: Option<&DeviceList>,
) -> Result<Vec<DeviceListEntry>, ()> {
    if let Some(l) = fetched {
        let listed = l.devices.iter().any(|e| &e.device_id == own_id);
        if !listed && self_revoked_by_listing(d, l.version) {
            d.device_revoked = true;
            return Err(());
        }
    }
    // 既知の最新版: 検証済みリストから内容を取り込んだ版か、この端末が公開に
    // 成功した版。`device_list_version` は失敗した公開試行でも進むため使わない
    // (失敗を重ねた後に届いた、より新しい検証済みリストを取り込めなくなる)。
    let known_version = d.device_list_known_version.max(d.own_dl_published);
    let own_hex = hex_encode(own_id);
    let revoked = |h: &str| d.revoked_devices.iter().any(|r| r == h);
    let mut out: Vec<DeviceListEntry> = Vec::new();
    if let Some(l) = fetched {
        if l.version > known_version {
            for e in &l.devices {
                let h = hex_encode(&e.device_id);
                if h != own_hex && !revoked(&h) && !out.iter().any(|x| x.device_id == e.device_id) {
                    out.push(e.clone());
                }
            }
        }
    }
    for o in &d.own_devices {
        if o.device_hex == own_hex
            || revoked(&o.device_hex)
            || out.iter().any(|x| hex_encode(&x.device_id) == o.device_hex)
        {
            continue;
        }
        // 自分の最後の公開より後に別の端末が出したリストに載っていない端末は、
        // その端末が解除したものとして戻さない。ただし、そのリストより後にリンクした
        // 端末と、この端末がまだ含むリストを公開していない端末(リンク直後で他の
        // 古い兄弟端末が知らないだけかもしれない)は残す。この端末が一度その端末を
        // 含むリストの公開に成功した後(`published_version > 0`)なら、新しい版での
        // 欠落は本物の解除として扱う。旧 Vault の `published_version` 欠落データは
        // 従来の `own_dl_published > added_version` で引き継ぐ。
        if let Some(l) = fetched {
            let published_by_us =
                o.published_version > 0 || d.own_dl_published > o.added_version;
            if l.version > known_version
                && o.added <= l.created_at
                && published_by_us
            {
                continue;
            }
        }
        if let Some(e) = entry_of(o) {
            out.push(e);
        }
    }
    out.truncate(kamelio_client::social::MAX_LINKED_DEVICES - 1);
    let previous = std::mem::take(&mut d.own_devices);
    d.own_devices = out
        .iter()
        .map(|e| {
            let h = hex_encode(&e.device_id);
            let prev = previous.iter().find(|o| o.device_hex == h);
            let added = prev.map(|o| o.added).unwrap_or(e.added_epoch);
            let label = prev.map(|o| o.label.clone()).unwrap_or_default();
            let mut o = own_of_with_label(e, added, label);
            if let Some(prev) = prev {
                o.added_version = prev.added_version;
                o.published_version = prev.published_version;
            }
            o
        })
        .collect();
    if let Some(l) = fetched {
        if l.version > known_version {
            d.device_list_known_version = d.device_list_known_version.max(l.version);
        }
    }
    // 引退済み端末(過去投稿検証用)もノードの最新リストと統合する。
    // 現役端末と重複するもの・投稿上限 0 のものは除外し、新しい順に上限まで残す。
    let mut retired: Vec<RetiredDevice> = Vec::new();
    let mut push_retired = |r: &RetiredDevice| {
        if r.max_sequence_exclusive == 0
            || &r.device_id == own_id
            || out.iter().any(|e| e.device_id == r.device_id)
        {
            return;
        }
        if let Some(existing) = retired.iter_mut().find(|x| x.device_id == r.device_id) {
            if r.max_sequence_exclusive > existing.max_sequence_exclusive {
                existing.max_sequence_exclusive = r.max_sequence_exclusive;
            }
            if r.retired_at > existing.retired_at {
                existing.retired_at = r.retired_at;
            }
        } else {
            retired.push(r.clone());
        }
    };
    if let Some(l) = fetched {
        for r in &l.retired_devices {
            push_retired(r);
        }
    }
    for r in &d.retired_devices {
        push_retired(r);
    }
    retired.sort_by_key(|r| std::cmp::Reverse(r.retired_at));
    retired.truncate(kamelio_core::objects::MAX_RETIRED_DEVICES);
    d.retired_devices = retired;
    Ok(out)
}

/// プロフィールの配送先: 他の端末の配送先(ノード上のプロフィールから)を引き継ぎ、
/// この端末の分は作り直す。
pub(crate) fn merge_destinations(
    seen: Option<&Profile>,
    others: &[DeviceListEntry],
    own: Vec<Destination>,
) -> Vec<Destination> {
    let mut out = own;
    if let Some(p) = seen {
        for dst in &p.destinations {
            if others.iter().any(|e| e.device_id == dst.device_id) && !out.contains(dst) {
                out.push(dst.clone());
            }
        }
    }
    out.truncate(MAX_DESTINATIONS * kamelio_client::social::MAX_LINKED_DEVICES);
    out
}

#[derive(Serialize)]
pub struct DeviceInfo {
    pub device: String,
    pub this: bool,
    pub added: u64,
    /// 利用者が付けた端末名(空なら未設定)。
    pub label: String,
    /// 端末は登録済みだが、リンク転送の預け入れが未完了。
    pub pending_transfer: bool,
}

#[derive(Serialize)]
pub struct DevicesView {
    pub devices: Vec<DeviceInfo>,
    pub revoked: bool,
}

#[tauri::command]
pub fn list_devices(state: tauri::State<AppState>) -> Result<DevicesView, String> {
    let (own, created) = with_client(&state, |c| {
        Ok((
            hex_encode(&c.account().device().device_id()),
            c.account().created_at(),
        ))
    })?;
    let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
    let mut devices = vec![DeviceInfo {
        device: own,
        this: true,
        added: created,
        label: d.this_device_label.clone(),
        pending_transfer: false,
    }];
    devices.extend(d.own_devices.iter().map(|o| DeviceInfo {
        device: o.device_hex.clone(),
        this: false,
        added: o.added,
        label: o.label.clone(),
        pending_transfer: d
            .pending_link_transfers
            .iter()
            .any(|p| p.device_hex == o.device_hex),
    }));
    Ok(DevicesView {
        devices,
        revoked: d.device_revoked,
    })
}

/// この端末またはリンク済み端末の表示名を変更する(手元の Vault のみ。ネットワークには送らない)。
#[tauri::command(async)]
pub fn rename_device(
    device: String,
    label: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    rename_device_core(&state, device, label)
}

pub(crate) fn rename_device_core(
    state: &AppState,
    device: String,
    label: String,
) -> Result<(), String> {
    let hex = device.trim().to_ascii_lowercase();
    let clean = sanitize_device_label(&label);
    let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
    let own = with_client(state, |c| {
        Ok(hex_encode(&c.account().device().device_id()))
    })?;
    with_app_data(state, |d| {
        if hex == own {
            d.this_device_label = clean;
            Ok(())
        } else if let Some(o) = d.own_devices.iter_mut().find(|o| o.device_hex == hex) {
            o.label = clean;
            Ok(())
        } else {
            Err("端末が見つかりません".to_string())
        }
    })
    .and_then(|r| r)?;
    crate::persist_vault_locked(state)
}

/// 自分の別端末を解除する(端末リストから外して出し直す)。
#[tauri::command(async)]
pub fn revoke_device(
    app: tauri::AppHandle,
    device: String,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let gen = current_session_gen(&state);
    let out = revoke_device_core(&state, device);
    // 解除の通知が増えたらフロントへ即座に知らせる。
    emit_notif_change(&app, &state, gen);
    out
}

pub(crate) fn revoke_device_core(state: &AppState, device: String) -> Result<(), String> {
    let hex = device.trim().to_ascii_lowercase();
    let own_addrs = own_node_addrs(state);
    let (gen, self_account, target_vk_bytes, nodes, route) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (self_account, own) = with_same_client(state, gen, |c| {
            Ok((
                c.account().account_id(),
                hex_encode(&c.account().device().device_id()),
            ))
        })?;
        if hex == own {
            return Err("この端末自身は解除できません".into());
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        let vk = d
            .own_devices
            .iter()
            .find(|o| o.device_hex == hex)
            .and_then(|o| hex_decode(&o.vk_hex));
        (
            gen,
            self_account,
            vk,
            effective_nodes(&d, &own_addrs),
            NetRoute::from_data(&d),
        )
    };
    let self_hex = hex_encode(&self_account);
    // 解除前に、対象端末がノード上に残している最新の検証済み投稿連番をベストエフォートで確認する
    // (この端末がオフラインだった間に別端末から投稿された分も過去投稿として残せるように)。
    let remote_max_seq_ex = if let (Some(vk_bytes), Some(dev_id)) = (
        target_vk_bytes.as_deref(),
        hex_decode(&hex).and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok()),
    ) {
        if let Ok(vk) = HybridVerifyingKey::from_bytes(vk_bytes) {
            let mut conns = NodeConns::new(state, &nodes, route);
            let prefix = [&self_account[..], &dev_id[..]].concat();
            let check = |b: &[u8]| -> Option<kamelio_core::objects::SignedObject<kamelio_core::objects::PublicPost>> {
                let obj = kamelio_core::objects::SignedObject::<kamelio_core::objects::PublicPost>::decode_envelope(b).ok()?;
                obj.verify(&vk).ok()?;
                (obj.payload.author_id == self_account && obj.payload.device_id == dev_id)
                    .then_some(obj)
            };
            let mut max_ex = 0u64;
            if let Some(seqs) = conns.list_seqs(&prefix, 0, 4) {
                // 未認証 put で公開情報の端末・連番にごみを置かれると、上位 8 件だけを
                // 見る固定窓は全部ごみになり得る。列挙できた範囲を新しい順に辿り、
                // 署名検証で連番対応が確かめられた最新の投稿を見つける。
                for &k in seqs.iter().rev() {
                    let key = kamelio_client::social::post_key(&self_account, &dev_id, k);
                    if let Ok(Some(obj)) = conns.fetch_post(&key, &check) {
                        if key_matches(k, &obj.payload) {
                            max_ex = max_ex.max(obj.payload.device_sequence.saturating_add(1));
                            break;
                        }
                    }
                }
            }
            max_ex
        } else {
            0
        }
    } else {
        0
    };
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        ensure_generation_locked(state, gen)?;
        let t_now = now();
        with_app_data(state, |d| {
            let removed_vk = d
                .own_devices
                .iter()
                .find(|o| o.device_hex == hex)
                .and_then(|o| hex_decode(&o.vk_hex));
            // 解除前の過去投稿を残すため、ローカル履歴・カーソル・ノード確認から最終許可連番を確定する。
            let mut max_seq_ex = remote_max_seq_ex;
            for p in &d.timeline {
                if p.author_hex == self_hex && p.device_hex == hex {
                    max_seq_ex = max_seq_ex.max(p.device_sequence.saturating_add(1));
                }
            }
            for c in &d.feed_cursors {
                if c.author_hex == self_hex && c.device_hex == hex && !c.unanchored {
                    max_seq_ex = max_seq_ex.max(c.next_seq);
                }
            }
            if max_seq_ex > 0 {
                if let (Some(vk_bytes), Some(dev_id)) = (
                    removed_vk,
                    hex_decode(&hex).and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok()),
                ) {
                    if HybridVerifyingKey::from_bytes(&vk_bytes)
                        .is_ok_and(|vk| kamelio_core::keys::device_id_of(&vk) == dev_id)
                    {
                        d.retired_devices.retain(|r| r.device_id != dev_id);
                        d.retired_devices.push(RetiredDevice {
                            device_id: dev_id,
                            verify_key: vk_bytes,
                            max_sequence_exclusive: max_seq_ex,
                            retired_at: t_now,
                        });
                        d.retired_devices.sort_by_key(|r| std::cmp::Reverse(r.retired_at));
                        d.retired_devices
                            .truncate(kamelio_core::objects::MAX_RETIRED_DEVICES);
                    }
                }
            }
            d.own_devices.retain(|o| o.device_hex != hex);
            // 未配送のリンク転送も取り消す。解除した端末へ秘密を届けない。
            d.pending_link_transfers.retain(|p| p.device_hex != hex);
            if !d.revoked_devices.contains(&hex) {
                d.revoked_devices.push(hex.clone());
            }
            // 端末リストの再公開が完了するまで dirty のままにする(公開失敗時は
            // 自動再公開の周期を待たずに再試行する)。版も進め、並行する古い公開の
            // 完了が dirty を消さないようにする。
            d.device_list_version = d.device_list_version.saturating_add(1);
            d.identity_dirty = true;
            super::social::push_notif(
                d,
                Notif {
                    id: format!("device_revoked:{hex}"),
                    kind: "device_revoked".into(),
                    actor_hex: String::new(),
                    post_key: String::new(),
                    text: hex.clone(),
                    at: t_now,
                    event_at: 0,
                },
            );
        })?;
        crate::persist_vault_locked(state)?;
    }
    publish_identity_with_expected(state, None, None, Some(gen))
}

// ---------------------------------------------------------------------------
// リンクのランデブー(一時メールボックス)
// ---------------------------------------------------------------------------

const LINK_PREFIX: &str = "kamelio://link?";
const RDV_MAGIC: &[u8; 8] = b"KMLRDV02";
/// ランデブー暗号文の先頭に置くランダムノンス長。
const RDV_NONCE_LEN: usize = 12;
/// リンクの手続きの有効時間。過ぎたら最初からやり直す。
const LINK_TTL_SECS: u64 = 30 * 60;
/// 転送するアプリデータの 1 チャンク上限(1 通 1 MiB のメールボックス制限に余裕を持って収める)。
const LINK_CHUNK_BYTES: usize = 700 * 1024;
/// 転送に使う最大チャンク数(1 チャンク目 + 追加最大 5 チャンク = 最大約 4.2 MiB)。
const MAX_TRANSFER_CHUNKS: usize = 6;
/// 転送するアプリデータの合計上限(4 MiB: DM 履歴・連絡先・設定・ModList 購読を丸ごと運ぶ)。
const MAX_TRANSFER_APP_BYTES: usize = 4 * 1024 * 1024;
const LINK_CHUNK_AAD: &[u8] = b"kamelio-link-app-chunk-v1";
/// 届いていないかもしれない挨拶・端末情報を送り直す間隔(秒)。
const RDV_RESEND_SECS: u64 = 15;

fn link_chunk_nonce(chunk_idx: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&(chunk_idx as u64).to_be_bytes());
    n
}

fn seal_app_chunk(app_key: &[u8; 32], chunk_idx: u32, pt: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = link_chunk_nonce(chunk_idx);
    kamelio_crypto::aead::encrypt(app_key, &nonce, LINK_CHUNK_AAD, pt)
        .map_err(|_| "seal failed".to_string())
}

fn open_app_chunk(
    app_key: &[u8; 32],
    chunk_idx: u32,
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let nonce = link_chunk_nonce(chunk_idx);
    kamelio_crypto::aead::decrypt(app_key, &nonce, LINK_CHUNK_AAD, ct)
        .map(Zeroizing::new)
        .map_err(|_| "bad link".to_string())
}

fn rdv_master(k: &[u8; 16], who: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    kamelio_crypto::hkdf::derive_key32(None, k, "kamelio-link-mailbox-v1", who.as_bytes())
        .map_err(|_| "kdf failed".to_string())
}

/// 一時メールボックスの ID と、読み出し・受領確認・削除のケイパビリティ。
type RdvCaps = (Vec<u8>, [Zeroizing<[u8; 32]>; 3]);

fn rdv_caps(master: &[u8; 32], node: &str) -> Result<RdvCaps, String> {
    let node_id = node.as_bytes();
    let mbox = mailbox_id_for(master, node_id).to_vec();
    let cap = |op| {
        mailbox::derive_capability(master, node_id, &mbox, op)
            .map(|c| Zeroizing::new(*c))
            .map_err(|_| "capability".to_string())
    };
    Ok((
        mbox.clone(),
        [
            cap(MailboxOp::Read)?,
            cap(MailboxOp::Ack)?,
            cap(MailboxOp::Delete)?,
        ],
    ))
}

fn rdv_register(state: &AppState, node: &str, master: &[u8; 32], route: NetRoute) -> Result<(), String> {
    let (mbox, [r, a, d]) = rdv_caps(master, node)?;
    let mut conn = connect_node(state, node, route)?;
    conn.register(&mbox, &r, &a, &d)
        .map_err(|_| "register failed".to_string())
}

fn rdv_deposit(
    state: &AppState,
    node: &str,
    master: &[u8; 32],
    blob: &[u8],
    route: NetRoute,
) -> Result<(), String> {
    let (mbox, _) = rdv_caps(master, node)?;
    let mut conn = connect_node(state, node, route)?;
    conn.deposit(&mbox, blob, now() + 3600)
        .map(|_| ())
        .map_err(|_| "deposit failed".to_string())
}

/// 受信箱の中身を取り、読めたものは受領確認して消す(戻り値は中身)。
fn rdv_take(state: &AppState, node: &str, master: &[u8; 32], route: NetRoute) -> Result<Vec<Vec<u8>>, String> {
    let (mbox, [read, ack, _]) = rdv_caps(master, node)?;
    let mut conn = connect_node(state, node, route)?;
    let (ch, exp) = conn
        .challenge()
        .map_err(|_| "challenge failed".to_string())?;
    let proof = mailbox::prove(&read, &mbox, &mailbox::ProofRequest::Read, &ch, exp);
    let envs = conn
        .fetch(&mbox, &proof, &ch, exp)
        .map_err(|_| "fetch failed".to_string())?;
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut out = Vec::new();
    for (id, blob) in envs {
        if let Ok(a) = <[u8; 32]>::try_from(id.as_slice()) {
            ids.push(a);
            out.push(blob);
        }
    }
    if !ids.is_empty() {
        if let Ok((ch, exp)) = conn.challenge() {
            let proof = mailbox::prove(&ack, &mbox, &mailbox::ProofRequest::Ack(&ids), &ch, exp);
            let _ = conn.ack(&mbox, &ids, &proof, &ch, exp);
        }
    }
    Ok(out)
}

/// ランデブーの 1 通を暗号化する。鍵は (秘密, 方向, 番号) から導くが、再試行や同じ
/// リンクコードの再利用で同じ鍵・同じノンスにならないよう、メッセージごとに
/// ランダムな 12 バイトのノンスを生成してヘッダと鍵導出・AEAD に束縛する。
fn rdv_seal(k: &[u8; 16], dir: &str, counter: u32, pt: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = kamelio_crypto::rng::random_bytes::<RDV_NONCE_LEN>();
    let ctx = [dir.as_bytes(), &counter.to_be_bytes(), &nonce[..]].concat();
    let key = kamelio_crypto::hkdf::derive_key32(None, k, "kamelio-link-rendezvous-v2", &ctx)
        .map_err(|_| "kdf failed".to_string())?;
    let header = [
        &RDV_MAGIC[..],
        dir.as_bytes(),
        &counter.to_be_bytes(),
        &nonce[..],
    ]
    .concat();
    let ct = kamelio_crypto::aead::encrypt(&key, &nonce, &header, pt)
        .map_err(|_| "seal failed".to_string())?;
    Ok([header, ct].concat())
}

fn rdv_open(k: &[u8; 16], dir: &str, blob: &[u8]) -> Option<(u32, Zeroizing<Vec<u8>>)> {
    let hl = RDV_MAGIC.len() + dir.len() + 4 + RDV_NONCE_LEN;
    if blob.len() < hl || &blob[..8] != RDV_MAGIC || &blob[8..8 + dir.len()] != dir.as_bytes() {
        return None;
    }
    let counter_start = 8 + dir.len();
    let counter = u32::from_be_bytes(
        blob[counter_start..counter_start + 4].try_into().ok()?,
    );
    if counter > MAX_TRANSFER_CHUNKS as u32 {
        return None;
    }
    let nonce_start = counter_start + 4;
    let nonce_bytes = &blob[nonce_start..nonce_start + RDV_NONCE_LEN];
    let mut nonce = [0u8; RDV_NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);
    let ctx = [dir.as_bytes(), &counter.to_be_bytes(), nonce_bytes].concat();
    let key =
        kamelio_crypto::hkdf::derive_key32(None, k, "kamelio-link-rendezvous-v2", &ctx).ok()?;
    let pt = kamelio_crypto::aead::decrypt(&key, &nonce, &blob[..hl], &blob[hl..]).ok()?;
    Some((counter, Zeroizing::new(pt)))
}

/// ランデブーで受け取った暗号化済みの内側の CBOR を読む。
/// 相手から届く未信頼の入力なので、厳格なノード予算(ネットワーク入力用)と
/// 値ツリーのゼロ化を使う。信頼側の decode 関数は密な配列を通すため使わない。
fn decode_rdv_cbor(
    bytes: &[u8],
) -> Result<Zeroizing<kamelio_cbor::Value>, String> {
    kamelio_cbor::decode_secret_strict_with_limits(
        bytes,
        kamelio_core::vault::MAX_PAYLOAD_LEN,
        64,
    )
    .map_err(|_| "bad link".to_string())
}

fn parse_link_code(code: &str) -> Option<(String, Zeroizing<[u8; 16]>)> {
    let q = code.trim().strip_prefix(LINK_PREFIX)?;
    let mut node = None;
    let mut k = None;
    for part in q.split('&') {
        let Some((key, v)) = part.split_once('=') else {
            continue;
        };
        match key {
            "n" if valid_node_addr(v) => node = Some(v.to_string()),
            "k" => {
                let b = hex_decode(&v.to_ascii_lowercase())?;
                k = Some(Zeroizing::new(<[u8; 16]>::try_from(b.as_slice()).ok()?));
            }
            _ => {}
        }
    }
    Some((node?, k?))
}

fn code_groups(code: &str) -> Vec<String> {
    code.split(' ').map(str::to_string).collect()
}

// ---------------------------------------------------------------------------
// 新しい端末の側
// ---------------------------------------------------------------------------

pub struct JoinState {
    node: String,
    k: Zeroizing<[u8; 16]>,
    /// 開始時のアカウント世代。途中で切り替わったら結果を使わない。
    gen: u64,
    device: Option<DeviceKeys>,
    joiner: Option<LinkJoiner>,
    qr_bytes: Vec<u8>,
    label: String,
    info_blob: Option<Vec<u8>>,
    info_sent_at: u64,
    channel: Option<LinkChannel>,
    account: Option<AccountId>,
    acceptor_vk: Option<Vec<u8>>,
    code: Option<String>,
    transfer: Option<Zeroizing<Vec<u8>>>,
    /// 大容量転送時の期待総チャンク数(1 なら単一チャンク、2..=MAX_TRANSFER_CHUNKS なら分割)。
    expected_chunks: u32,
    /// 2 チャンク目以降(counter = 2..=N)の未復号ペイロード。順序逆転して届いても保持できる。
    extra_chunks: std::collections::BTreeMap<u32, Vec<u8>>,
    started: u64,
}

impl JoinState {
    fn transfer_ready(&self) -> bool {
        if self.transfer.is_none() || self.expected_chunks == 0 {
            return false;
        }
        (2..=self.expected_chunks).all(|c| self.extra_chunks.contains_key(&c))
    }
}

#[derive(Serialize)]
pub struct LinkStatus {
    /// "waiting"(相手を待っている)/ "verify"(コードを照合)/ "ready"(受け取り済み)/
    /// "done"(完了)/ "expired"。
    pub phase: String,
    pub code: Vec<String>,
    /// 手続きの有効期限(Unix 時刻秒。完了・期限切れ時は 0)。
    pub expires_at: u64,
    /// 新しい端末が申告した端末名(既存端末の照合画面に表示。空なら未設定)。
    pub peer_label: String,
}

fn link_nodes(state: &AppState) -> Vec<String> {
    let own = own_node_addrs(state);
    let mut out: Vec<String> = state
        .app_data
        .lock()
        .map(|d| effective_nodes(&d, &own))
        .unwrap_or_default();
    for n in builtin_seeds().into_iter().chain(read_seed_file(state)) {
        if !out.contains(&n) && !is_own_node(&n, &own) && !is_onion_node_addr(&n) {
            out.push(n);
        }
    }
    out
}

/// 新しい端末でリンクを始める。既存の端末に入力してもらうリンクコードを返す。
#[tauri::command(async)]
pub fn link_join_start(
    label: Option<String>,
    state: tauri::State<AppState>,
) -> Result<String, String> {
    link_join_start_core_with_label(&state, label)
}

#[allow(dead_code)]
pub(crate) fn link_join_start_core(state: &AppState) -> Result<String, String> {
    link_join_start_core_with_label(state, None)
}

pub(crate) fn link_join_start_core_with_label(
    state: &AppState,
    label: Option<String>,
) -> Result<String, String> {
    crate::ensure_single_instance(state)?;
    let route = NetRoute::capture(state)?;
    let gen = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        state.session_gen.load(std::sync::atomic::Ordering::SeqCst)
    };
    let k: Zeroizing<[u8; 16]> = Zeroizing::new(kamelio_crypto::rng::random_bytes());
    let mj = rdv_master(&k, "j")?;
    let ma = rdv_master(&k, "a")?;
    let mut chosen = None;
    let mut last_err = String::from("no nodes configured");
    for node in link_nodes(state) {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        match rdv_register(state, &node, &mj, route).and_then(|_| rdv_register(state, &node, &ma, route)) {
            Ok(()) => {
                chosen = Some(node);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let node = chosen.ok_or(last_err)?;
    let device = DeviceKeys::generate(now());
    let joiner = LinkJoiner::new(&device);
    let qr_bytes = joiner
        .qr_payload()
        .encode()
        .map_err(|_| "encode failed".to_string())?;
    let code = format!("{LINK_PREFIX}n={node}&k={}", hex_encode(&k[..]));
    // ネットワーク待ちの間にロック・アカウント切り替えが起きていたら状態を書かない。
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        *state.link_join.lock().map_err(|_| "lock poisoned")? = Some(JoinState {
            node,
            k,
            gen,
            device: Some(device),
            joiner: Some(joiner),
            qr_bytes,
            label: sanitize_device_label(label.as_deref().unwrap_or("")),
            info_blob: None,
            info_sent_at: 0,
            channel: None,
            account: None,
            acceptor_vk: None,
            code: None,
            transfer: None,
            expected_chunks: 1,
            extra_chunks: std::collections::BTreeMap::new(),
            started: now(),
        });
    }
    Ok(code)
}

/// 新しい端末: 既存の端末からの応答を確かめる(画面から数秒ごとに呼ぶ)。
#[tauri::command(async)]
pub fn link_join_poll(state: tauri::State<AppState>) -> Result<LinkStatus, String> {
    link_join_poll_core(&state)
}

pub(crate) fn link_join_poll_core(state: &AppState) -> Result<LinkStatus, String> {
    let route = NetRoute::capture(state)?;
    let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (node, k) = {
        let g = state.link_join.lock().map_err(|_| "lock poisoned")?;
        let j = g.as_ref().ok_or("no link in progress")?;
        if j.gen != gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        if now().saturating_sub(j.started) > LINK_TTL_SECS {
            return Ok(LinkStatus {
                phase: "expired".into(),
                code: Vec::new(),
                expires_at: 0,
                peer_label: String::new(),
            });
        }
        (j.node.clone(), Zeroizing::new(*j.k))
    };
    let mj = rdv_master(&k, "j")?;
    let ma = rdv_master(&k, "a")?;
    let blobs = rdv_take(state, &node, &mj, route)?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(super::social::ACCOUNT_SWITCHED.into());
    }
    let mut g = state.link_join.lock().map_err(|_| "lock poisoned")?;
    let j = g.as_mut().ok_or("no link in progress")?;
    if j.gen != gen {
        return Err(super::social::ACCOUNT_SWITCHED.into());
    }
    for blob in blobs {
        let Some((counter, pt)) = rdv_open(&k, "a2j", &blob) else {
            continue;
        };
        if counter == 0 && j.joiner.is_some() {
            // 既存の端末の挨拶: アカウント・一時公開鍵・端末検証鍵。
            let Ok(v) = decode_rdv_cbor(&pt) else {
                continue;
            };
            let (Some(acc), Some(eph), Some(vk_bytes)) = (
                v.get_bytes("account")
                    .and_then(|b| <[u8; 32]>::try_from(b).ok()),
                v.get_bytes("eph")
                    .and_then(|b| <[u8; 32]>::try_from(b).ok()),
                v.get_bytes("vk"),
            ) else {
                continue;
            };
            let Ok(vk) = HybridVerifyingKey::from_bytes(vk_bytes) else {
                continue;
            };
            let Some(joiner) = j.joiner.take() else {
                continue;
            };
            let Ok((channel, code)) = joiner.complete(&eph, &vk, &acc) else {
                continue;
            };
            let Some(device) = j.device.as_ref() else {
                continue;
            };
            let mut info_fields = vec![
                ("v", kamelio_cbor::Value::Uint(1)),
                ("qr", kamelio_cbor::Value::bytes(j.qr_bytes.clone())),
                (
                    "ikx",
                    kamelio_cbor::Value::bytes(
                        device.ikx_secret().public_key().to_bytes().to_vec(),
                    ),
                ),
                (
                    "pq",
                    kamelio_cbor::Value::bytes(device.public_keys().pq_encapsulation),
                ),
            ];
            if !j.label.is_empty() {
                info_fields.push(("label", kamelio_cbor::Value::text(j.label.clone())));
            }
            let info = kamelio_cbor::encode(&kamelio_cbor::Value::map(info_fields))
                .map_err(|_| "encode failed".to_string())?;
            j.info_blob = Some(rdv_seal(&k, "j2a", 0, &info)?);
            j.channel = Some(channel);
            j.account = Some(acc);
            j.acceptor_vk = Some(vk_bytes.to_vec());
            j.code = Some(code);
        } else if counter == 1 && j.transfer.is_none() {
            if let Some(ch) = j.channel.as_mut() {
                if let Ok(inner) = ch.open(&pt) {
                    let expected = decode_rdv_cbor(&inner)
                        .ok()
                        .and_then(|v| v.get_uint("app_chunks"))
                        .unwrap_or(1);
                    if (1..=MAX_TRANSFER_CHUNKS as u64).contains(&expected) {
                        j.expected_chunks = expected as u32;
                        j.transfer = Some(inner);
                    }
                }
            }
        } else if (2..=MAX_TRANSFER_CHUNKS as u32).contains(&counter) && pt.len() <= 1024 * 1024 {
            j.extra_chunks.entry(counter).or_insert_with(|| pt.to_vec());
        }
    }
    // 自分の情報を既存の端末へ送る(届くまで同じバイト列を送り直す。受け取った側は
    // 受領確認で消すので、重複は相手の受信箱に溜まらない)。
    if !j.transfer_ready() && now().saturating_sub(j.info_sent_at) >= RDV_RESEND_SECS {
        if let Some(blob) = j.info_blob.clone() {
            j.info_sent_at = now();
            drop(g);
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                return Err(super::social::ACCOUNT_SWITCHED.into());
            }
            let _ = rdv_deposit(state, &node, &ma, &blob, route);
            g = state.link_join.lock().map_err(|_| "lock poisoned")?;
        }
    }
    let j = g.as_ref().ok_or("no link in progress")?;
    let code = j.code.as_deref().map(code_groups).unwrap_or_default();
    let phase = if j.transfer_ready() {
        "ready"
    } else if j.code.is_some() {
        "verify"
    } else {
        "waiting"
    };
    Ok(LinkStatus {
        phase: phase.into(),
        code,
        expires_at: j.started.saturating_add(LINK_TTL_SECS),
        peer_label: String::new(),
    })
}

/// 新しい端末: 受け取った内容でアカウントを作る(利用者がコードの一致を確かめた後)。
#[tauri::command(async)]
pub fn link_join_finish(
    password: String,
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    link_join_finish_core(&state, password)?;
    // 端末リスト・プロフィールに自分を載せて出し直す(既存の端末も載せているはずだが、
    // 届いていなくてもこの端末から載せる)。時間がかかるので別スレッドで行う。
    spawn_publish(&app);
    Ok(())
}

/// 端末リスト・プロフィールの公開と ModList の同期を別スレッドで行う(リンクの直後)。
fn spawn_publish(app: &tauri::AppHandle) {
    let handle = app.clone();
    crate::platform::spawn("kamelio-link-publish", move || {
        use tauri::Manager;
        let st = handle.state::<AppState>();
        let _ = publish_identity_core(&st, None);
        let _ = super::moderation::sync_own_mod_list(&st);
        let _ = super::moderation::sync_subscribed_mod_lists(&st);
    });
}

pub(crate) fn link_join_finish_core(state: &AppState, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    if password.len() < 8 {
        return Err("password too short".into());
    }
    let mut js = state
        .link_join
        .lock()
        .map_err(|_| "lock poisoned")?
        .take()
        .ok_or("no link in progress")?;
    let gen = js.gen;
    if gen != state.session_gen.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(super::social::ACCOUNT_SWITCHED.into());
    }
    let result = (|| -> Result<(kamelio_client::Client, Zeroizing<[u8; 32]>, AppData), String> {
        let transfer = js.transfer.as_ref().ok_or("link not ready")?;
        let account_id = js.account.ok_or("link not ready")?;
        let a_vk =
            HybridVerifyingKey::from_bytes(js.acceptor_vk.as_deref().ok_or("link not ready")?)
                .map_err(|_| "bad link".to_string())?;
        let v = decode_rdv_cbor(transfer)?;
        if v.get_uint("v") != Some(1) {
            return Err("bad link".into());
        }
        let link = LinkTransfer::decode(v.get_bytes("link").ok_or("bad link")?)
            .map_err(|_| "bad link".to_string())?;
        let entropy: Zeroizing<[u8; 32]> = Zeroizing::new(
            v.get_bytes("entropy")
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or("bad link")?,
        );
        let device = js.device.take().ok_or("link not ready")?;
        // 承認は既存の端末の鍵で署名され、この端末の鍵を指していること。
        link.device_link
            .verify(&a_vk)
            .map_err(|_| "bad link".to_string())?;
        if link.device_link.payload.new_device_id != device.device_id()
            || link.device_link.payload.account != account_id
        {
            return Err("bad link".into());
        }
        // 承認された暗号鍵がこの端末自身のものと一致すること。検証コードが束縛するのは
        // 署名鍵(検証鍵)だけなので、ランデブーを制した中間者が端末情報の暗号鍵だけを
        // 差し替えると、承認は有効なまま連絡の暗号が攻撃者に読まれる(差し替えを
        // 検出できずアカウントを作ってしまう)。一致しなければ手続きをやり直す。
        let own_pk = device.public_keys();
        if link.device_link.payload.new_device_ikx != own_pk.ikx.to_bytes()
            || link.device_link.payload.new_device_pq != own_pk.pq_encapsulation
        {
            return Err("bad link".into());
        }
        // 受け取った種から作ったルート鍵が、挨拶で名乗ったアカウントのものであること。
        let seeds = kamelio_core::recovery::derive_root_seeds(&entropy)
            .map_err(|_| "bad link".to_string())?;
        let (account, _next) = kamelio_core::account::Account::from_parts(&seeds, device, now())
            .map_err(|_| "bad link".to_string())?;
        if account.account_id() != account_id
            || account.root().verifying_key().to_bytes() != link.root_verify_key
        {
            return Err("bad link".into());
        }
        let app_raw: Zeroizing<Vec<u8>> = if js.expected_chunks <= 1 {
            Zeroizing::new(v.get_bytes("app").unwrap_or(&[]).to_vec())
        } else {
            let app_key: Zeroizing<[u8; 32]> = Zeroizing::new(
                v.get_bytes("app_key")
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or("bad link")?,
            );
            let expected_hash: [u8; 32] = v
                .get_bytes("app_sha256")
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or("bad link")?;
            let mut full = Zeroizing::new(v.get_bytes("app").unwrap_or(&[]).to_vec());
            for counter in 2..=js.expected_chunks {
                let ct = js.extra_chunks.get(&counter).ok_or("link not ready")?;
                let chunk_idx = counter - 1;
                let part = open_app_chunk(&app_key, chunk_idx, ct)?;
                if full.len().saturating_add(part.len()) > kamelio_core::vault::MAX_PAYLOAD_LEN {
                    return Err("bad link".into());
                }
                full.extend_from_slice(&part);
            }
            if kamelio_crypto::hash::sha256(&full) != expected_hash {
                return Err("bad link".into());
            }
            full
        };
        if app_raw.is_empty() {
            return Err("bad link".into());
        }
        let mut app = app_data_from_cbor(&app_raw);
        app.this_device_label = js.label.clone();
        let mut client = kamelio_client::Client::new(account, PREKEY_STOCK, PREKEY_STOCK);
        if let Some(ml_bytes) = v.get_bytes("own_mod_list") {
            if let Ok(ml_val) = kamelio_cbor::decode_with_limits(
                ml_bytes,
                kamelio_core::vault::MAX_PAYLOAD_LEN,
                32,
            ) {
                if let Ok(ml) =
                    <kamelio_core::objects::ModList as kamelio_core::objects::SignedPayload>::decode_body(&ml_val)
                {
                    client.adopt_own_mod_list(ml);
                }
            }
        } else {
            // 旧端末からの転送(own_mod_list 未同梱)では公開済み版を引き継がない。
            app.mod_list_published_seq = 0;
            app.mod_list_pending_publish = false;
        }
        Ok((client, entropy, app))
    })();
    let (client, entropy, app_data) = result?;
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err(super::social::ACCOUNT_SWITCHED.into());
    }
    crate::install_linked_account(state, client, entropy, password, app_data)
}

#[tauri::command]
pub fn link_join_cancel(state: tauri::State<AppState>) {
    if let Ok(mut g) = state.link_join.lock() {
        *g = None;
    }
}

// ---------------------------------------------------------------------------
// 既存の端末の側
// ---------------------------------------------------------------------------

pub struct AcceptState {
    node: String,
    k: Zeroizing<[u8; 16]>,
    acceptor: Option<LinkAcceptor>,
    hello_blob: Vec<u8>,
    hello_sent_at: u64,
    channel: Option<LinkChannel>,
    code: Option<String>,
    /// 封をした転送(再試行では同じバイト列を送る。封じ直すと同じ鍵で別の内容を
    /// 暗号化することになる)と、新しい端末の項目。大容量時は複数チャンクに分かれる。
    transfer_blobs: Option<(Vec<Vec<u8>>, DeviceListEntry)>,
    qr: Option<QrPayload>,
    peer_label: String,
    pub(crate) ikx: [u8; 32],
    pub(crate) pq: Vec<u8>,
    gen: u64,
    done: bool,
    started: u64,
}

/// 既存の端末: 新しい端末のリンクコードを受け付け、挨拶を送る。
#[tauri::command(async)]
pub fn link_accept_start(code: String, state: tauri::State<AppState>) -> Result<(), String> {
    link_accept_start_core(&state, code)
}

pub(crate) fn link_accept_start_core(state: &AppState, code: String) -> Result<(), String> {
    let route = NetRoute::capture(state)?;
    let (node, k) = parse_link_code(&code).ok_or("bad link code")?;
    if is_onion_node_addr(&node) {
        return Err(
            "このリンクコードは廃止された .onion アドレスのため接続できません。新しい端末でクリアネットのノードを指定してコードを再発行してください"
                .into(),
        );
    }
    // コードのノードが手元のネットワークを指すなら、自分で設定したノードに限る
    // (知らない人のコードで手元のネットワークへ接続させない)。
    if !kamelio_delivery::routable_discovered_addr(&node) && !link_nodes(state).contains(&node) {
        return Err("bad link code".into());
    }
    let mj = rdv_master(&k, "j")?;
    let current_gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let existing_hello = {
        let g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
        g.as_ref().and_then(|a| {
            (a.gen == current_gen
                && a.k[..] == k[..]
                && a.node == node
                && !a.done
                && now().saturating_sub(a.started) <= LINK_TTL_SECS)
                .then(|| a.hello_blob.clone())
        })
    };
    if let Some(blob) = existing_hello {
        // 同じリンクコードでの再開始は、進行中の挨拶をそのまま送り直す。
        // 新しい一時鍵で封じ直すと検証コードが食い違い、同じ鍵/番号で別内容を
        // 暗号化することにもなる。
        rdv_deposit(state, &node, &mj, &blob, route)?;
        if let Ok(mut g) = state.link_accept.lock() {
            if let Some(a) = g.as_mut() {
                a.hello_sent_at = now();
            }
        }
        return Ok(());
    }
    // 前回の中断で残った封筒(古い挨拶など)が次の試行で先に読まれないよう掃除する。
    let _ = rdv_take(state, &node, &mj, route);
    // 世代・失効・端末数・挨拶の材料は persist_lock の下でまとめて確定する。
    let (gen, acceptor, hello_blob, mj) = {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        if state
            .client
            .lock()
            .map_err(|_| "lock poisoned")?
            .is_none()
        {
            return Err("locked".into());
        }
        let d = state.app_data.lock().map_err(|_| "lock poisoned")?;
        if d.device_revoked {
            return Err("device revoked".into());
        }
        let count = d.own_devices.len();
        drop(d);
        if count + 1 >= kamelio_client::social::MAX_LINKED_DEVICES {
            return Err("リンクできる端末の上限(5 台)に達しています".into());
        }
        let acceptor = LinkAcceptor::new();
        let hello = with_same_client(state, gen, |c| {
            kamelio_cbor::encode(&kamelio_cbor::Value::map(vec![
                ("v", kamelio_cbor::Value::Uint(1)),
                (
                    "account",
                    kamelio_cbor::Value::bytes(c.account().account_id().to_vec()),
                ),
                (
                    "eph",
                    kamelio_cbor::Value::bytes(acceptor.ephemeral_public().to_vec()),
                ),
                (
                    "vk",
                    kamelio_cbor::Value::bytes(c.account().device().verifying_key().to_bytes()),
                ),
            ]))
            .map_err(|_| "encode failed".to_string())
        })?;
        let hello_blob = rdv_seal(&k, "a2j", 0, &hello)?;
        (gen, acceptor, hello_blob, mj)
    };
    rdv_deposit(state, &node, &mj, &hello_blob, route)?;
    // ネットワーク待ちの間にロック・切り替えが起きていたら古いアカウントの
    // リンク状態を残さない。
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        if state
            .client
            .lock()
            .map_err(|_| "lock poisoned")?
            .is_none()
        {
            return Err("locked".into());
        }
        *state.link_accept.lock().map_err(|_| "lock poisoned")? = Some(AcceptState {
            node,
            k,
            acceptor: Some(acceptor),
            hello_blob,
            hello_sent_at: now(),
            channel: None,
            code: None,
            transfer_blobs: None,
            qr: None,
            peer_label: String::new(),
            ikx: [0u8; 32],
            pq: Vec::new(),
            gen,
            done: false,
            started: now(),
        });
    }
    Ok(())
}

/// 既存の端末: 新しい端末の情報を待ち、検証コードを出す。
#[tauri::command(async)]
pub fn link_accept_poll(state: tauri::State<AppState>) -> Result<LinkStatus, String> {
    link_accept_poll_core(&state)
}

pub(crate) fn link_accept_poll_core(state: &AppState) -> Result<LinkStatus, String> {
    let route = NetRoute::capture(state)?;
    let current_gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
    let (node, k, waiting) = {
        let g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
        let a = g.as_ref().ok_or("no link in progress")?;
        if a.gen != current_gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        if a.done {
            return Ok(LinkStatus {
                phase: "done".into(),
                code: Vec::new(),
                expires_at: 0,
                peer_label: a.peer_label.clone(),
            });
        }
        if now().saturating_sub(a.started) > LINK_TTL_SECS {
            return Ok(LinkStatus {
                phase: "expired".into(),
                code: Vec::new(),
                expires_at: 0,
                peer_label: String::new(),
            });
        }
        (a.node.clone(), Zeroizing::new(*a.k), a.code.is_none())
    };
    if waiting {
        let ma = rdv_master(&k, "a")?;
        let blobs = rdv_take(state, &node, &ma, route)?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != current_gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        let mut g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
        let a = g.as_mut().ok_or("no link in progress")?;
        if a.gen != current_gen {
            return Err(super::social::ACCOUNT_SWITCHED.into());
        }
        for blob in blobs {
            let Some((0, pt)) = rdv_open(&k, "j2a", &blob) else {
                continue;
            };
            let Ok(v) = decode_rdv_cbor(&pt) else {
                continue;
            };
            let (Some(qr_b), Some(ikx), Some(pq)) = (
                v.get_bytes("qr"),
                v.get_bytes("ikx")
                    .and_then(|b| <[u8; 32]>::try_from(b).ok()),
                v.get_bytes("pq"),
            ) else {
                continue;
            };
            let Ok(qr) = QrPayload::decode(qr_b) else {
                continue;
            };
            if pq.len() != kamelio_crypto::mlkem::EK_LEN {
                continue;
            }
            let Some(acceptor) = a.acceptor.take() else {
                continue;
            };
            let accepted = with_same_client(state, a.gen, |c| {
                acceptor
                    .accept(&qr, c.account().device(), &c.account().account_id())
                    .map_err(|_| "link failed".to_string())
            });
            let Ok((channel, code)) = accepted else {
                continue;
            };
            a.channel = Some(channel);
            a.code = Some(code);
            a.qr = Some(qr);
            a.peer_label = sanitize_device_label(v.get_text("label").unwrap_or(""));
            a.ikx = ikx;
            a.pq = pq.to_vec();
            break;
        }
        if a.code.is_none() && now().saturating_sub(a.hello_sent_at) >= RDV_RESEND_SECS {
            // 挨拶がまだ届いていないかもしれないので送り直す(同じバイト列)。
            a.hello_sent_at = now();
            let blob = a.hello_blob.clone();
            let gen = a.gen;
            drop(g);
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                return Err(super::social::ACCOUNT_SWITCHED.into());
            }
            let mj = rdv_master(&k, "j")?;
            let _ = rdv_deposit(state, &node, &mj, &blob, route);
        }
    }
    let g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
    let a = g.as_ref().ok_or("no link in progress")?;
    if a.gen != current_gen {
        return Err(super::social::ACCOUNT_SWITCHED.into());
    }
    Ok(match &a.code {
        Some(c) => LinkStatus {
            phase: "verify".into(),
            code: code_groups(c),
            expires_at: a.started.saturating_add(LINK_TTL_SECS),
            peer_label: a.peer_label.clone(),
        },
        None => LinkStatus {
            phase: "waiting".into(),
            code: Vec::new(),
            expires_at: a.started.saturating_add(LINK_TTL_SECS),
            peer_label: String::new(),
        },
    })
}

/// 転送するアプリデータ(連絡先・ノード・プロフィール・設定・ミュート・リスト・ブロック・最近の DM など)。
/// ラチェット状態は含めない(§18.6)。
fn transfer_app_data(
    d: &AppData,
    this_device: OwnDevice,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut t = AppData::new();
    t.nodes = d.nodes.clone();
    t.discovered_nodes = d.discovered_nodes.clone();
    t.lookup_nodes = d.lookup_nodes.clone();
    t.contacts = d.contacts.clone();
    t.comm_mode = d.comm_mode;
    t.profile_name = d.profile_name.clone();
    t.profile_bio = d.profile_bio.clone();
    t.profile_avatar = d.profile_avatar.clone();
    t.pinned_post = d.pinned_post.clone();
    t.profile_header = d.profile_header.clone();
    t.profile_ext_version = d.profile_ext_version;
    t.profile_ext_dirty = d.profile_ext_dirty;
    t.profile_lookup_done = true;
    t.blocked = d.blocked.clone();
    t.blocked_vks = d.blocked_vks.clone();
    // 既存端末と新端末がリンク直後に同時公開しても同じ版で別内容を署名(equivocation)
    // しないよう、新端末側には +2 進めた版を渡す。解除判定の基準はノード上の
    // 検証済みリストの最大版と手元の公開版から決めた `device_list_version + 1`
    // (リンク前に確定した旧兄弟端末の +1 版は誤検出しない)。
    t.device_list_version = d.device_list_version.saturating_add(2);
    t.link_baseline_version = d.device_list_version.saturating_add(1);
    t.list_publicly = d.list_publicly;
    t.public_hide_replies = d.public_hide_replies;
    t.dm_open = d.dm_open;
    t.publish_following = d.publish_following;
    t.publish_followers = d.publish_followers;
    t.operator_nodes = d.operator_nodes.clone();
    t.read_receipts = d.read_receipts;
    t.notify_os = d.notify_os;
    t.notify_body = d.notify_body;
    t.lock_mins = d.lock_mins;
    t.lock_on_close = d.lock_on_close;
    t.notif_seen_at = d.notif_seen_at;
    t.muted_words = d.muted_words.clone();
    t.muted_accounts = d.muted_accounts.clone();
    t.muted_threads = d.muted_threads.clone();
    t.dm_disappear_secs = d.dm_disappear_secs.clone();
    t.group_disappear_secs = d.group_disappear_secs.clone();
    t.lists = d.lists.clone();
    t.followers = d.followers.clone();
    t.sender_map = d.sender_map.clone();
    t.mod_list_subscriptions = d.mod_list_subscriptions.clone();
    t.mod_list_states = d.mod_list_states.clone();
    t.own_mod_flags = d.own_mod_flags.clone();
    t.mod_flag_threshold = d.mod_flag_threshold;
    t.mod_sensitive_mode = d.mod_sensitive_mode.clone();
    t.mod_image_safety_enabled = d.mod_image_safety_enabled;
    t.mod_image_nsfw_enabled = d.mod_image_nsfw_enabled;
    t.mod_image_nsfl_enabled = d.mod_image_nsfl_enabled;
    t.mod_pdq_enabled = d.mod_pdq_enabled;
    t.mod_pdq_threshold = d.mod_pdq_threshold;
    t.mod_list_published_seq = d.mod_list_published_seq;
    t.mod_list_pending_publish = d.mod_list_pending_publish;
    t.last_mod_list_refresh = d.last_mod_list_refresh;
    t.my_like_ops = d.my_like_ops.clone();
    t.my_repost_ops = d.my_repost_ops.clone();
    // 投票の操作と削除の記録も転送する。無いと新しい端末では取消し済みの
    // 票が分からず、投票の取り消しが他端末で効かない。
    t.my_vote_ops = d.my_vote_ops.clone();
    t.deleted_posts = d.deleted_posts.clone();
    t.inbound_deleted = d.inbound_deleted.clone();
    t.inbound_deleted_speculative = d.inbound_deleted_speculative.clone();
    t.bookmarks = d.bookmarks.clone();
    t.own_attachments = d.own_attachments.clone();
    t.revoked_devices = d.revoked_devices.clone();
    t.retired_devices = d.retired_devices.clone();
    t.own_devices = d.own_devices.clone();
    t.own_devices.retain(|o| o.device_hex != this_device.device_hex);
    t.own_devices.truncate(kamelio_client::social::MAX_LINKED_DEVICES.saturating_sub(2));
    t.own_devices.insert(0, this_device);
    // 新端末はまだどの別端末も含むリストを公開していない。既存端末の基準を
    // 引き継ぐと、最初の公開前から解除済み扱いになってしまう。
    for o in t.own_devices.iter_mut() {
        o.added_version = 0;
        o.published_version = 0;
    }
    t.messages = d.messages.clone();
    t.dm_read = d.dm_read.clone();
    t.dm_opened = d.dm_opened.clone();
    t.group_messages = d.group_messages.clone();
    t.group_read = d.group_read.clone();
    t.group_opened = d.group_opened.clone();
    // 上限(4 MiB)に収まるまで落とす。ネットワークから学び直せる情報(削除記録・
    // フォロワー・購読モデレーション状態)を先に落とし、利用者の設定・連絡先・DM 履歴・
    // 既読位置・ブックマークを守る。
    loop {
        let bytes = app_data_to_cbor(&t);
        if bytes.len() <= MAX_TRANSFER_APP_BYTES {
            return Ok(bytes);
        }
        if !t.inbound_deleted_speculative.is_empty() {
            // 投機的な記録は最も犠牲にできる(学び直せる・そもそも不確か)。
            t.inbound_deleted_speculative.clear();
        } else if !t.inbound_deleted.is_empty() {
            let drop = (t.inbound_deleted.len() / 4).max(1);
            t.inbound_deleted.drain(..drop);
        } else if !t.followers.is_empty() {
            let drop = (t.followers.len() / 4).max(1);
            t.followers.drain(..drop);
        } else if !t.group_messages.is_empty() {
            let drop = (t.group_messages.len() / 4).max(1);
            t.group_messages.drain(..drop);
        } else if !t.mod_list_states.is_empty() {
            t.mod_list_states.clear();
        } else if !t.messages.is_empty() {
            let drop = (t.messages.len() / 4).max(1);
            t.messages.drain(..drop);
        } else if !t.bookmarks.is_empty() {
            t.bookmarks.clear();
        } else if !t.own_attachments.is_empty() {
            t.own_attachments.clear();
        } else if !t.own_mod_flags.is_empty() {
            t.own_mod_flags.clear();
        } else if !t.lists.is_empty() {
            t.lists.clear();
        } else {
            t.my_like_ops.clear();
            t.my_repost_ops.clear();
            t.my_vote_ops.clear();
            t.deleted_posts.clear();
            t.sender_map.clear();
            t.dm_read.clear();
            t.dm_opened.clear();
            t.group_read.clear();
            t.group_opened.clear();
            let bytes = app_data_to_cbor(&t);
            return if bytes.len() <= MAX_TRANSFER_APP_BYTES {
                Ok(bytes)
            } else {
                // 上限に収まらなかったことを黙って空データとして送ると、
                // 新しい端末が連絡先・設定・プロフィールを失ったままリンク完了になる。
                Err("転送するアプリデータが上限を超えています".into())
            };
        }
    }
}

/// ノード上の、ルート鍵で検証済みの自分の端末リストの最大版を調べる。
/// リンクされた新端末の解除基準を、手元の公開版(他端末の公開や公開失敗でノードに
/// 遅れうる)ではなく実際にノードへ確定している最新版に合わせるために使う。
/// ネットワーク待ちはロックの外で行う。
fn fetch_baseline_device_list_version(
    state: &AppState,
    gen: u64,
    extra_node: &str,
    route: NetRoute,
) -> u64 {
    let own_addrs = own_node_addrs(state);
    let (aid, root_vk, nodes) = {
        let Ok(_persist) = state.persist_lock.lock() else {
            return 0;
        };
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return 0;
        }
        let Ok((aid, root_vk)) = with_same_client(state, gen, |c| {
            Ok((
                c.account().account_id(),
                c.account().root().verifying_key(),
            ))
        }) else {
            return 0;
        };
        let Ok(d) = state.app_data.lock() else {
            return 0;
        };
        let mut nodes = effective_nodes(&d, &own_addrs);
        if !nodes.iter().any(|n| n == extra_node) {
            nodes.insert(0, extra_node.to_string());
        }
        (aid, root_vk, nodes)
    };
    // 全ノードへ並行に当たる(逐次だと応答の無いノードごとに接続待ちが積み重なり、
    // ノードが増えるほどリンク確定が待たされる)。1 台の接続待ちは 6 秒で打ち切られる。
    let versions = super::nodes::par_map(&nodes, |addr| -> u64 {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return 0;
        }
        let Ok(mut conn) = connect_node(state, addr, route) else {
            return 0;
        };
        match Client::fetch_device_list(&mut conn, &aid, &root_vk) {
            Ok(Some(list)) => list.version,
            _ => 0,
        }
    });
    versions.into_iter().max().unwrap_or(0)
}

/// 既存の端末: 利用者がコードの一致を確かめたので、承認と鍵の種・アプリデータを送る。
#[tauri::command(async)]
pub fn link_accept_confirm(
    app: tauri::AppHandle,
    state: tauri::State<AppState>,
) -> Result<(), String> {
    let gen = current_session_gen(&state);
    let result = link_accept_confirm_core(&state);
    // 端末登録の通知が増えたらフロントへ即座に知らせる(登録がコミット済みなら
    // 転送の預け入れに失敗していても通知は増えている)。
    emit_notif_change(&app, &state, gen);
    // 端末登録は Vault への永続化をコミット点にする。転送の預け入れだけに
    // 失敗した場合も、登録済みの端末リストは公開し直す。
    let committed = result
        .as_ref()
        .err()
        .is_some_and(|e| e == LINK_TRANSFER_DEPOSIT_FAILED);
    if result.is_ok() || committed {
        spawn_publish(&app);
    }
    result
}

pub(crate) const LINK_TRANSFER_DEPOSIT_FAILED: &str = "link transfer deposit failed";

pub(crate) fn link_accept_confirm_core(state: &AppState) -> Result<(), String> {
    link_accept_confirm_core_with(state, rdv_deposit)
}

pub(crate) fn link_accept_confirm_core_with(
    state: &AppState,
    mut deposit: impl FnMut(&AppState, &str, &[u8; 32], &[u8], NetRoute) -> Result<(), String>,
) -> Result<(), String> {
    let route = NetRoute::capture(state)?;
    let (node, k, gen, attempt_id) = {
        let g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
        let a = g.as_ref().ok_or("no link in progress")?;
        if now().saturating_sub(a.started) > LINK_TTL_SECS {
            return Err("link expired".into());
        }
        if a.code.is_none() {
            return Err("link not ready".into());
        }
        (a.node.clone(), Zeroizing::new(*a.k), a.gen, a.started)
    };
    let attempt_current = |a: &AcceptState| {
        a.gen == gen && a.started == attempt_id && a.node == node && a.k[..] == k[..]
    };
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err("account switched".into());
    }
    let now = now();
    let entropy = state
        .entropy
        .lock()
        .map_err(|_| "lock poisoned")?
        .as_ref()
        .map(|e| Zeroizing::new(**e))
        .ok_or("locked")?;
    // ノードに確定している検証済み端末リストの最大版(ロックの外で読む)。
    // 手元の device_list_version だけを基準にすると、他端末が先に公開した版を
    // 新端末が重複して自分不在のリストと誤認して解除されたと判定する。
    let node_baseline = fetch_baseline_device_list_version(state, gen, &node, route);
    if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return Err("account switched".into());
    }
    // 転送スナップショットの取得と新端末の登録を、身元公開と同じ
    // publish_lock → persist_lock の順で直列化する(ロック順は公開側と揃える。
    // 逆順にすると公開処理とデッドロックしうる)。ここを分けると、間に入った
    // 並行公開が新端末を知らない古い端末一覧を確定・送信し、新端末が
    // 自分を解除されたと誤認する。
    let (primary_blob, extra_blobs, mj, device_hex) = {
        let _publishing = state.publish_lock.lock().map_err(|_| "lock poisoned")?;
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
        let (blobs, new_entry, peer_label) = {
            let mut g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
        let a = g.as_mut().ok_or("no link in progress")?;
        if !attempt_current(a) {
            return Err("link cancelled".into());
        }
        let label = a.peer_label.clone();
        if let Some(t) = &a.transfer_blobs {
            (t.0.clone(), t.1.clone(), label)
        } else {
            let qr = a.qr.clone().ok_or("link not ready")?;
            let (transfer, this_device, own_mod_list_bytes) =
                with_same_client(state, gen, |c| {
                    let t = LinkTransfer::build(
                    c.account().device(),
                    &c.account().account_id(),
                    &c.account().root().verifying_key(),
                    &qr,
                    a.ikx,
                    a.pq.clone(),
                    now,
                )
                .map_err(|_| "link failed".to_string())?;
                let pk = c.account().device().public_keys();
                let this = DeviceListEntry {
                    device_id: pk.device_id(),
                    verify_key: pk.verify.to_bytes(),
                    ikx_public: pk.ikx.to_bytes(),
                    pq_encapsulation: pk.pq_encapsulation,
                    added_epoch: c.account().created_at(),
                };
                let ml_bytes = <kamelio_core::objects::ModList as kamelio_core::objects::SignedPayload>::encode_body(
                    c.own_mod_list(),
                )
                .ok()
                .and_then(|v| kamelio_cbor::encode(&v).ok())
                .filter(|b| b.len() <= 200 * 1024);
                Ok((t, this, ml_bytes))
            })?;
            let app_bytes = {
                let mut d = state.app_data.lock().map_err(|_| "lock poisoned")?;
                // 新端末に渡す公開版と解除基準を、ノード上の検証済みリストの最大版まで
                // 引き上げる(この更新は下の Vault 永続化で同じコミットに載る)。
                d.device_list_version = d.device_list_version.max(node_baseline);
                transfer_app_data(
                    &d,
                    own_of_with_label(&this_device, this_device.added_epoch, d.this_device_label.clone()),
                )?
            };
            let chunks: Vec<&[u8]> = if app_bytes.is_empty() {
                vec![&[]]
            } else {
                app_bytes.chunks(LINK_CHUNK_BYTES).collect()
            };
            let mut fields = vec![
                ("v", kamelio_cbor::Value::Uint(1)),
                (
                    "link",
                    kamelio_cbor::Value::bytes(
                        transfer.encode().map_err(|_| "encode failed".to_string())?,
                    ),
                ),
                ("entropy", kamelio_cbor::Value::bytes(entropy.to_vec())),
                ("app", kamelio_cbor::Value::bytes(chunks[0].to_vec())),
            ];
            if let Some(ml) = own_mod_list_bytes {
                fields.push(("own_mod_list", kamelio_cbor::Value::bytes(ml)));
            }
            let mut extra_rdv_blobs = Vec::new();
            if chunks.len() > 1 {
                let app_key: Zeroizing<[u8; 32]> =
                    Zeroizing::new(kamelio_crypto::rng::random_bytes());
                let app_hash = kamelio_crypto::hash::sha256(&app_bytes);
                fields.push(("app_chunks", kamelio_cbor::Value::Uint(chunks.len() as u64)));
                fields.push(("app_sha256", kamelio_cbor::Value::bytes(app_hash.to_vec())));
                fields.push(("app_key", kamelio_cbor::Value::bytes(app_key.to_vec())));
                for (i, chunk) in chunks.iter().enumerate().skip(1) {
                    let ct = seal_app_chunk(&app_key, i as u32, chunk)?;
                    extra_rdv_blobs.push(rdv_seal(&k, "a2j", 1 + i as u32, &ct)?);
                }
            }
            let payload = Zeroizing::new(
                kamelio_cbor::encode_secret(&Zeroizing::new(kamelio_cbor::Value::map(fields)))
                    .map_err(|_| "encode failed".to_string())?,
            );
            let ch = a.channel.as_mut().ok_or("link not ready")?;
            let sealed = ch.seal(&payload).map_err(|_| "seal failed".to_string())?;
            let new_entry = DeviceListEntry {
                device_id: qr.device_id,
                verify_key: qr.device_verify_key.clone(),
                ikx_public: a.ikx,
                pq_encapsulation: a.pq.clone(),
                added_epoch: now,
            };
            let mut all_blobs = Vec::with_capacity(1 + extra_rdv_blobs.len());
            all_blobs.push(rdv_seal(&k, "a2j", 1, &sealed)?);
            all_blobs.extend(extra_rdv_blobs);
            let t = (all_blobs, new_entry);
            a.transfer_blobs = Some(t.clone());
            (t.0, t.1, label)
        }
        };
        let (primary_blob, extra_blobs) = match blobs.split_first() {
            Some((first, rest)) => (first.clone(), rest.to_vec()),
            None => return Err("link not ready".into()),
        };
        let mj = rdv_master(&k, "j")?;
        let device_hex = hex_encode(&new_entry.device_id);
        // 先に新しい端末の登録と「登録済み・転送未配送」の状態を Vault に永続化する。
        // これをコミット点にすることで、deposit 中の切り替え・クラッシュでも秘密だけが
        // 届いて旧端末に記録が残らない状態を作らない。
        // 取り消し・新しいリンク開始で対話状態が差し替わっていたら、古い試行の
        // 端末登録や転送予定を書き込まない。
        {
            let g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
            let a = g.as_ref().ok_or("link cancelled")?;
            if !attempt_current(a) || a.done || a.code.is_none() {
                return Err("link cancelled".into());
            }
            let matches = a
                .transfer_blobs
                .as_ref()
                .is_some_and(|(_, e)| e.device_id == new_entry.device_id);
            if !matches {
                return Err("link cancelled".into());
            }
        }
        with_app_data(state, |d| {
            if d.device_revoked {
                return Err("device revoked".to_string());
            }
            let already = d.own_devices.iter().any(|o| o.device_hex == device_hex);
            if !already && d.own_devices.len() + 1 >= kamelio_client::social::MAX_LINKED_DEVICES {
                return Err("リンクできる端末の上限(5 台)に達しています".to_string());
            }
            d.revoked_devices.retain(|r| *r != device_hex);
            d.own_devices.retain(|o| o.device_hex != device_hex);
            d.device_list_version = d.device_list_version.max(node_baseline);
            // リンク時点の基準版。この公開版より後にこの端末を含むリストを
            // 公開した成功 (`published_version > 0`) までは、検証済みリストでの
            // 欠落を古い兄弟端末の公開かもしれないものとして残す。
            let baseline = d.device_list_version;
            let mut linked = own_of_with_label(&new_entry, now, peer_label.clone());
            linked.added_version = baseline;
            linked.published_version = 0;
            d.own_devices.push(linked);
            d.pending_link_transfers
                .retain(|p| p.device_hex != device_hex);
            d.pending_link_transfers.push(crate::engine::PendingLinkTransfer {
                node: node.clone(),
                master: mj.clone(),
                blob: primary_blob.clone(),
                extra_blobs: extra_blobs.clone(),
                device_hex: device_hex.clone(),
                started: now,
                last_attempt: now,
            });
            if d.pending_link_transfers.len() > 4 {
                let drop = d.pending_link_transfers.len() - 4;
                d.pending_link_transfers.drain(..drop);
            }
            super::social::push_notif(
                d,
                Notif {
                    id: format!("device_linked:{device_hex}"),
                    kind: "device_linked".into(),
                    actor_hex: String::new(),
                    post_key: String::new(),
                    text: device_hex.clone(),
                    at: now,
                    event_at: 0,
                },
            );
            Ok(())
        })
        .and_then(|r| r)?;
        crate::persist_vault_locked(state)?;
        (primary_blob, extra_blobs, mj, device_hex)
    };
    // deposit の直前にも世代を確かめる。切り替え済みなら旧アカウントの秘密を
    // 新しい操作の流れで預けない(永続化済みの pending は旧アカウントに残る)。
    {
        let _persist = state.persist_lock.lock().map_err(|_| "lock poisoned")?;
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return Err("account switched".into());
        }
    }
    for b in std::iter::once(&primary_blob).chain(extra_blobs.iter()) {
        // 取り消し・差し替え後の古い試行では、ネットワークへ秘密を預けない。
        {
            let g = state.link_accept.lock().map_err(|_| "lock poisoned")?;
            let a = g.as_ref().ok_or("link cancelled")?;
            if !attempt_current(a) || a.done {
                return Err("link cancelled".into());
            }
        }
        if let Err(e) = deposit(state, &node, &mj, b, route) {
            let _ = e;
            return Err(LINK_TRANSFER_DEPOSIT_FAILED.into());
        }
    }
    // 届いた。pending と対話状態を同じ世代のまま片付ける。片付けの永続化に
    // 失敗しても配送は済んでいるため、利用者には成功を返す(再送は冪等)。
    if let Ok(_persist) = state.persist_lock.lock() {
        if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen {
            let _ = with_app_data(state, |d| {
                d.pending_link_transfers
                    .retain(|p| p.device_hex != device_hex);
            })
            .and_then(|_| crate::persist_vault_locked(state));
            if let Ok(mut g) = state.link_accept.lock() {
                if let Some(a) = g.as_mut() {
                    if attempt_current(a) {
                        a.done = true;
                        a.channel = None;
                    }
                }
            }
        }
    }
    Ok(())
}

/// 登録済みだが転送未配送の端末リンクを再送する。失敗しても poll 全体は落とさない。
pub(crate) fn process_pending_link_transfers(state: &AppState) {
    process_pending_link_transfers_inner(state, || {});
}

#[cfg(all(test, not(kamelio_web)))]
pub(crate) fn process_pending_link_transfers_with_hook(
    state: &AppState,
    before_deposit: impl FnMut(),
) {
    process_pending_link_transfers_inner(state, before_deposit);
}

fn process_pending_link_transfers_inner(state: &AppState, mut before_deposit: impl FnMut()) {
    struct Snapshot {
        node: String,
        blob: Vec<u8>,
        extra_blobs: Vec<Vec<u8>>,
        device_hex: String,
        started: u64,
        last_attempt: u64,
    }

    let now = now();
    // スナップショットには master を含めない(共有秘密の写しを増やさない)。
    // 登録が消えた端末への再送はここで止め、pending も除去する。端末一覧の競合で
    // 登録が外れた以上、その端末は自分の端末として扱えず、root entropy を送り続ける
    // 正当な根拠がないため(設計判断: pending は残さず除去)。
    let (gen, pending, route) = {
        let Ok(_persist) = state.persist_lock.lock() else {
            return;
        };
        let gen = state.session_gen.load(std::sync::atomic::Ordering::SeqCst);
        let mut revoked = false;
        let mut changed = false;
        let route;
        let snapshot = {
            let Ok(mut d) = state.app_data.lock() else {
                return;
            };
            route = NetRoute::from_data(&d);
            if d.device_revoked {
                // 解除済みの端末からはアカウント秘密を送らない。未配送分は取り消す。
                revoked = true;
                changed = !d.pending_link_transfers.is_empty();
                d.pending_link_transfers.clear();
                None
            } else {
                let before = d.pending_link_transfers.len();
                let registered: std::collections::HashSet<String> = d
                    .own_devices
                    .iter()
                    .map(|o| o.device_hex.clone())
                    .collect();
                d.pending_link_transfers
                    .retain(|p| registered.contains(&p.device_hex));
                changed = changed || d.pending_link_transfers.len() != before;
                if d.pending_link_transfers.is_empty() {
                    None
                } else {
                    Some(
                        d.pending_link_transfers
                            .iter()
                            .map(|p| Snapshot {
                                node: p.node.clone(),
                                blob: p.blob.clone(),
                                extra_blobs: p.extra_blobs.clone(),
                                device_hex: p.device_hex.clone(),
                                started: p.started,
                                last_attempt: p.last_attempt,
                            })
                            .collect::<Vec<_>>(),
                    )
                }
            }
        };
        if changed {
            let _ = crate::persist_vault_locked(state);
        }
        if revoked {
            return;
        }
        let Some(pending) = snapshot else {
            return;
        };
        (gen, pending, route)
    };
    for p in pending {
        let expired = p.started != 0 && now.saturating_sub(p.started) > LINK_TTL_SECS;
        let remove = |state: &AppState| {
            if let Ok(_persist) = state.persist_lock.lock() {
                if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) == gen {
                    let _ = with_app_data(state, |d| {
                        d.pending_link_transfers
                            .retain(|x| x.device_hex != p.device_hex);
                    })
                    .and_then(|_| crate::persist_vault_locked(state));
                }
            }
        };
        if expired {
            // 転送の有効期限を過ぎたら秘密の再送はやめる。登録済み端末は
            // 利用者が端末一覧から解除できる。
            remove(state);
            continue;
        }
        if p.last_attempt != 0 && now.saturating_sub(p.last_attempt) < RDV_RESEND_SECS {
            continue;
        }
        // deposit 直前に、世代・対象端末の登録・pending の存在を同じ persist_lock
        // の下で確かめる。master の写しはこの 1 回だけ(network 待ちにロックを持ち越せない
        // ため、ロック内の実体を参照したまま送ることはしない)。
        before_deposit();
        let master = {
            let Ok(_persist) = state.persist_lock.lock() else {
                return;
            };
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                return;
            }
            let Ok(d) = state.app_data.lock() else {
                return;
            };
            // 解除された端末からは root entropy を送らない。解除経路は pending も消すが、
            // 端末リストの競合(merge_devices)は device_revoked だけを立てるので、
            // ここで両方を確かめる。
            if d.device_revoked {
                return;
            }
            let registered = d.own_devices.iter().any(|o| o.device_hex == p.device_hex);
            if !registered {
                None
            } else {
                d.pending_link_transfers
                    .iter()
                    .find(|x| x.device_hex == p.device_hex)
                    .map(|x| x.master.clone())
            }
        };
        let Some(master) = master else {
            remove(state);
            continue;
        };
        let all_ok = std::iter::once(&p.blob)
            .chain(p.extra_blobs.iter())
            .all(|b| rdv_deposit(state, &p.node, &master, b, route).is_ok());
        if all_ok {
            remove(state);
        } else if let Ok(_persist) = state.persist_lock.lock() {
            if state.session_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
                return;
            }
            let _ = with_app_data(state, |d| {
                if let Some(x) = d
                    .pending_link_transfers
                    .iter_mut()
                    .find(|x| x.device_hex == p.device_hex)
                {
                    x.last_attempt = now;
                }
            })
            .and_then(|_| crate::persist_vault_locked(state));
        }
    }
}

#[tauri::command]
pub fn link_accept_cancel(state: tauri::State<AppState>) {
    let device_hex = if let Ok(mut g) = state.link_accept.lock() {
        g.take()
            .and_then(|a| a.qr.map(|qr| hex_encode(&qr.device_id)))
    } else {
        None
    };
    // confirm が端末登録まで進んだあと deposit に失敗していた場合、キャンセルは
    // 未配送の転送も取り消す。登録済み端末自体は利用者が端末一覧から解除できる。
    if let Some(hex) = device_hex {
        if let Ok(_persist) = state.persist_lock.lock() {
            let _ = with_app_data(&state, |d| {
                d.pending_link_transfers.retain(|p| p.device_hex != hex);
            })
            .and_then(|_| crate::persist_vault_locked(&state));
        }
    }
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    fn entry(byte: u8) -> DeviceListEntry {
        let dk = DeviceKeys::generate(byte as u64);
        let pk = dk.public_keys();
        DeviceListEntry {
            device_id: pk.device_id(),
            verify_key: pk.verify.to_bytes(),
            ikx_public: pk.ikx.to_bytes(),
            pq_encapsulation: pk.pq_encapsulation,
            added_epoch: byte as u64,
        }
    }

    fn list(version: u64, created_at: u64, devices: Vec<DeviceListEntry>) -> DeviceList {
        DeviceList {
            account: [1u8; 32],
            version,
            created_at,
            expires_at: created_at + 1000,
            next_root_commitment: [0u8; 32],
            devices,
            retired_devices: Vec::new(),
        }
    }

    #[test]
    fn merge_keeps_other_devices_and_detects_revocation() {
        let me = entry(1);
        let other = entry(2);
        let mut d = AppData::new();
        // まだ公開していない端末: ノードのリストの他端末を引き継ぐ。
        let l = list(3, 100, vec![other.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&l)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(d.own_devices.len(), 1);
        // 自分が v3 を公開した後で、自分の載っていない v4 が出た → 解除された。
        d.own_dl_published = 3;
        let l4 = list(4, 200, vec![other.clone()]);
        assert!(merge_devices(&mut d, &me.device_id, Some(&l4)).is_err());
        assert!(d.device_revoked);
    }

    #[test]
    fn unpublished_linked_device_is_revoked_by_newer_list_without_self() {
        let me = entry(1);
        let other = entry(2);
        let mut d = AppData::new();
        d.device_list_version = 4; // リンク時に旧版 2 を受け取った(旧版+2)
        // リンク前の古い版(2)には自分が載っていないが解除ではない。
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(2, 100, vec![other.clone()])))
            .is_ok());
        assert!(!d.device_revoked);
        // 旧端末が並行して確定した古い版(旧版+1 = 3)も、まだ自分を知らない
        // だけなので解除とみなさない。
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(3, 150, vec![other.clone()])))
            .is_ok());
        assert!(!d.device_revoked);
        assert!(!self_revoked_by_listing(&d, 3));
        // リンク後に別端末が自分を外した版(4 = 旧版+2)は解除とみなす。
        assert!(self_revoked_by_listing(&d, 4));
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(4, 200, vec![other]))).is_err());
        assert!(d.device_revoked);
    }

    #[test]
    fn merge_drops_devices_removed_elsewhere_but_keeps_new_links() {
        let me = entry(1);
        let removed = entry(2);
        let fresh = entry(3);
        let mut d = AppData::new();
        d.own_dl_published = 5;
        d.own_devices = vec![own_of(&removed, 50), own_of(&fresh, 500)];
        // 別端末が v6(時刻 300)で removed を外した。fresh はその後(500)にリンクした。
        let l = list(6, 300, vec![me.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&l)).unwrap();
        let ids: Vec<_> = out.iter().map(|e| e.device_id).collect();
        assert_eq!(ids, vec![fresh.device_id]);
        // 自分で解除した端末は、ノードのリストに残っていても戻さない。
        d.revoked_devices.push(hex_encode(&fresh.device_id));
        let l7 = list(7, 600, vec![me.clone(), fresh.clone()]);
        d.own_dl_published = 7;
        assert!(merge_devices(&mut d, &me.device_id, Some(&l7))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn stale_fetched_list_does_not_resurrect_removed_devices() {
        let me = entry(1);
        let removed = entry(2);
        let fresh = entry(3);
        let mut d = AppData::new();
        d.own_dl_published = 6;
        d.own_devices = vec![own_of(&fresh, 500)];
        // 別端末が v6 で外した端末を含む古い v3 がノードから返っても復活させない。
        let stale = list(3, 100, vec![me.clone(), removed.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&stale)).unwrap();
        assert!(out.iter().all(|e| e.device_id != removed.device_id));
        assert!(out.iter().any(|e| e.device_id == fresh.device_id));
        assert!(d
            .own_devices
            .iter()
            .all(|o| o.device_hex != hex_encode(&removed.device_id)));
    }

    #[test]
    fn stale_sibling_list_between_link_and_publish_keeps_new_device() {
        let me = entry(1);
        let sibling = entry(2);
        let newly_linked = entry(3);
        let mut d = AppData::new();
        d.own_dl_published = 2;
        d.device_list_version = 2;
        d.own_devices = vec![own_of(&sibling, 10)];
        // リンクで新しい端末を追加した(まだこの端末の公開リストには載っていない)。
        let baseline = d.device_list_version;
        let mut linked = own_of(&newly_linked, 200);
        linked.added_version = baseline;
        d.own_devices.push(linked);

        // 古い兄弟端末が、リンク前の内容のまま新しい版(created_at はリンク後)を
        // 公開した。新しい端末を含まないが、まだこの端末が公開していないだけなので残す。
        let stale = list(4, 300, vec![me.clone(), sibling.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&stale)).unwrap();
        assert!(!d.device_revoked);
        assert!(out.iter().any(|e| e.device_id == newly_linked.device_id));
        assert!(out.iter().any(|e| e.device_id == sibling.device_id));

        // この端末が新しい端末を含むリストを公開した後なら、より新しい版での欠落は
        // 本物の解除として落とす。
        d.own_dl_published = 6;
        d.device_list_version = 6;
        let revoke = list(7, 400, vec![me.clone(), sibling.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&revoke)).unwrap();
        assert!(out.iter().all(|e| e.device_id != newly_linked.device_id));
        assert!(out.iter().any(|e| e.device_id == sibling.device_id));
    }

    #[test]
    fn link_before_publish_is_not_covered_by_same_version_publication() {
        let me = entry(1);
        let sibling = entry(2);
        let newly_linked = entry(3);
        let mut d = AppData::new();
        d.own_dl_published = 2;
        d.own_devices = vec![own_of(&sibling, 10)];
        // 公開の確定後に(まだ成功の記録が付く前に)リンクされた端末は、
        // 確定済みの版ではなく次の版を待つ。
        d.device_list_version = 3;
        let mut linked = own_of(&newly_linked, 300);
        linked.added_version = d.device_list_version;
        d.own_devices.push(linked);
        d.own_dl_published = 3;
        let stale = list(4, 350, vec![me.clone(), sibling.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&stale)).unwrap();
        assert!(out.iter().any(|e| e.device_id == newly_linked.device_id));
        // 次の公開(版 4)が成功した後は解除として落とせる。
        d.own_dl_published = 4;
        d.device_list_version = 4;
        let revoke = list(5, 450, vec![me.clone(), sibling.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&revoke)).unwrap();
        assert!(out.iter().all(|e| e.device_id != newly_linked.device_id));
    }

    #[test]
    fn explicit_link_baseline_ignores_stale_node_list_and_detects_revocation() {
        let me = entry(1);
        let other = entry(2);
        let mut d = AppData::new();
        // リンク時にノードの検証済みリストが版 5 だった(手元の公開版は 3 のまま)。
        // 新端末が受け取る基準は 6(版 5 の古いリストと並行した版 6 の旧兄弟を許容)。
        d.device_list_version = 7; // 受領した公開カウンタ(基準とは別軸)
        d.link_baseline_version = 6;
        assert!(!self_revoked_by_listing(&d, 5));
        assert!(!self_revoked_by_listing(&d, 6));
        // 版 7 の自分不在のリストは本物の解除。
        assert!(self_revoked_by_listing(&d, 7));
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(6, 100, vec![other.clone()])))
            .is_ok());
        assert!(!d.device_revoked);
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(7, 200, vec![other]))).is_err());
        assert!(d.device_revoked);
    }

    #[test]
    fn failed_publish_attempts_do_not_hide_genuine_revocation() {
        let me = entry(1);
        let other = entry(2);
        let mut d = AppData::new();
        d.link_baseline_version = 4;
        // 公開の試行だけが 2 回失敗して device_list_version が 8 に進んでも、
        // own_dl_published は 0 のまま。基準版 4 より新しい版 5 の自分不在リストは解除。
        d.device_list_version = 8;
        d.own_dl_published = 0;
        assert!(self_revoked_by_listing(&d, 5));
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(5, 100, vec![other.clone()])))
            .is_err());
        assert!(d.device_revoked);

        // 一度公開に成功した後も、失敗した試行の版ではなく公開成功版が基準。
        let mut d = AppData::new();
        d.link_baseline_version = 4;
        d.own_dl_published = 6;
        d.device_list_version = 12;
        assert!(!self_revoked_by_listing(&d, 6));
        assert!(self_revoked_by_listing(&d, 7));
        assert!(merge_devices(&mut d, &me.device_id, Some(&list(7, 100, vec![other]))).is_err());
        assert!(d.device_revoked);
    }

    #[test]
    fn merge_adopts_newer_verified_list_despite_failed_publish_counter() {
        let me = entry(1);
        let sibling = entry(3);
        let mut d = AppData::new();
        d.own_dl_published = 3;
        d.device_list_known_version = 3;
        // 公開の試行が失敗して device_list_version だけが 10 に進んでいる。
        d.device_list_version = 10;
        // ノードには検証済みの版 5(新しい兄弟を含む)がある。古い known ではなく
        // 検証済みの最新版として取り込む。
        let l = list(5, 300, vec![me.clone(), sibling.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&l)).unwrap();
        assert!(out.iter().any(|e| e.device_id == sibling.device_id));
        assert_eq!(d.device_list_known_version, 5);
    }

    #[test]
    fn merge_uses_published_containment_not_link_baseline() {
        let me = entry(1);
        let linked = entry(3);
        let sibling = entry(2);
        let mut d = AppData::new();
        d.own_dl_published = 12;
        d.device_list_known_version = 12;
        // リンク基準版(added_version)が公開版より大きくても、実際にその端末を
        // 含むリストの公開に成功していれば(published_version > 0)、新しめの
        // 検証済みリストでの欠落は本物の解除として落とす。
        let mut o = own_of(&linked, 100);
        o.added_version = 20;
        o.published_version = 12;
        d.own_devices = vec![own_of(&sibling, 50), o];
        let revoke = list(13, 200, vec![me.clone(), sibling.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&revoke)).unwrap();
        assert!(out.iter().all(|e| e.device_id != linked.device_id));
        assert!(out.iter().any(|e| e.device_id == sibling.device_id));

        // まだ含むリストを公開していない端末は、リンク後に古い兄弟端末が公開した
        // 新しい版に載っていなくても残す(本物の解除と区別できないため安全側)。
        let mut d = AppData::new();
        d.own_dl_published = 12;
        d.device_list_known_version = 12;
        let mut o = own_of(&linked, 100);
        o.added_version = 20;
        o.published_version = 0;
        d.own_devices = vec![own_of(&sibling, 50), o];
        let stale = list(13, 200, vec![me.clone(), sibling]);
        let out = merge_devices(&mut d, &me.device_id, Some(&stale)).unwrap();
        assert!(out.iter().any(|e| e.device_id == linked.device_id));
    }

    #[test]
    fn transfer_app_data_sets_link_baseline_and_resets_containment() {
        let mut d = AppData::new();
        d.device_list_version = 5;
        d.own_dl_published = 2;
        d.device_list_known_version = 2;
        let old = entry(3);
        let mut sibling = own_of(&old, 100);
        sibling.added_version = 2;
        sibling.published_version = 5;
        d.own_devices = vec![sibling];
        let this_dev = entry(9);
        let bytes = transfer_app_data(&d, own_of(&this_dev, 500)).expect("transfer fits");
        let decoded = app_data_from_cbor(&bytes);
        assert_eq!(decoded.device_list_version, 7);
        assert_eq!(decoded.link_baseline_version, 6);
        assert_eq!(decoded.own_dl_published, 0);
        assert!(decoded.own_devices.iter().all(|o| o.published_version == 0
            && o.added_version == 0));
    }

    #[test]
    fn rendezvous_decoder_rejects_dense_cbor() {
        use kamelio_cbor::Value;
        let dense = Value::map(vec![
            ("v", Value::Uint(1)),
            (
                "app_chunks",
                Value::Array((0u64..5000).map(Value::Uint).collect()),
            ),
        ]);
        let bytes = kamelio_cbor::encode(&dense).unwrap();
        // 信頼側のデコーダは通す(回帰の前提)。
        assert!(kamelio_cbor::decode_secret_with_limits(
            &bytes,
            kamelio_core::vault::MAX_PAYLOAD_LEN,
            64,
        )
        .is_ok());
        // ランデブーで相手から届く転送は未信頼入力として厳格に拒否する。
        assert!(decode_rdv_cbor(&bytes).is_err());
        let small = kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("app_chunks", Value::Uint(1)),
        ]))
        .unwrap();
        assert!(decode_rdv_cbor(&small).is_ok());
    }

    #[test]
    fn rendezvous_is_directional_and_bound_to_the_secret() {
        let k = [5u8; 16];
        let blob = rdv_seal(&k, "a2j", 0, b"hello").unwrap();
        assert_eq!(&*rdv_open(&k, "a2j", &blob).unwrap().1, b"hello");
        // 方向違い・秘密違い・改ざんは開けない。
        assert!(rdv_open(&k, "j2a", &blob).is_none());
        assert!(rdv_open(&[6u8; 16], "a2j", &blob).is_none());
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(rdv_open(&k, "a2j", &bad).is_none());
        let code = format!("kamelio://link?n=8.8.4.4:9393&k={}", "ab".repeat(16));
        let (node, kk) = parse_link_code(&code).unwrap();
        assert_eq!(node, "8.8.4.4:9393");
        assert_eq!(*kk, [0xab; 16]);
        assert!(parse_link_code("kamelio://link?n=8.8.4.4:9393&k=00").is_none());
    }

    #[test]
    fn sanitize_device_label_strips_control_and_caps_length() {
        assert_eq!(sanitize_device_label("  自宅PC\n\t\x07  "), "自宅PC");
        // BiDi 制御・行区切り・BOM も除外される。
        assert_eq!(
            sanitize_device_label("abc\u{202E}def\u{2028}ghi\u{FEFF}"),
            "abcdefghi"
        );
        // 切り詰め末尾の空白も残らない。
        let padded = format!("{}   extra", "a".repeat(MAX_DEVICE_LABEL_CHARS - 2));
        assert_eq!(
            sanitize_device_label(&padded),
            "a".repeat(MAX_DEVICE_LABEL_CHARS - 2)
        );
        let long = "あ".repeat(60);
        let clean = sanitize_device_label(&long);
        assert_eq!(clean.chars().count(), MAX_DEVICE_LABEL_CHARS);
        assert!(clean.len() <= 160);
    }

    #[test]
    fn merge_devices_preserves_existing_labels() {
        let me = entry(1);
        let other = entry(2);
        let mut d = AppData::new();
        d.own_devices = vec![own_of_with_label(&other, 100, "仕事用PC".into())];
        let l = list(2, 200, vec![me.clone(), other.clone()]);
        let out = merge_devices(&mut d, &me.device_id, Some(&l)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(d.own_devices.len(), 1);
        assert_eq!(d.own_devices[0].label, "仕事用PC");
    }

    #[test]
    fn transfer_app_data_carries_settings_mutes_lists_and_labels() {
        let mut d = AppData::new();
        let valid_pin = format!("{}.{}.1.{}", "aa".repeat(32), "bb".repeat(16), "cc".repeat(32));
        let valid_header = format!(
            "km1|image/png|1|1|{}|{}|{}",
            "11".repeat(32),
            "22".repeat(32),
            "33".repeat(32)
        );
        d.profile_name = "Alice".into();
        d.pinned_post = valid_pin.clone();
        d.profile_header = valid_header.clone();
        d.profile_ext_version = 4;
        d.list_publicly = false;
        d.public_hide_replies = true;
        d.dm_open = false;
        d.publish_following = true;
        d.publish_followers = true;
        d.read_receipts = false;
        d.notify_os = false;
        d.notify_body = false;
        d.lock_mins = 30;
        d.lock_on_close = true;
        d.tor_enabled = true;
        d.notif_seen_at = 1_700_000_000;
        d.muted_words = vec!["ネタバレ".into()];
        d.muted_accounts = vec!["ab".repeat(32)];
        d.lists = vec![extras::UserList {
            id: "l1".into(),
            name: "ニュース".into(),
            members: vec![extras::ListMember {
                account_hex: "cd".repeat(32),
                name: "Carol".into(),
            }],
        }];
        d.mod_list_subscriptions = vec!["ef".repeat(32)];
        d.mod_list_published_seq = 7;
        d.mod_list_pending_publish = true;
        d.this_device_label = "メインPC".into();
        // 既存の own_devices が上限付近でも this_device が先頭に重複なく残ること。
        let this_dev = entry(9);
        d.own_devices = vec![
            own_of(&entry(10), 100),
            own_of(&entry(11), 101),
            own_of(&entry(12), 102),
            own_of(&entry(13), 103),
            own_of(&this_dev, 104),
        ];

        let bytes = transfer_app_data(&d, own_of_with_label(&this_dev, 500, d.this_device_label.clone()))
            .expect("transfer fits");
        let decoded = app_data_from_cbor(&bytes);

        assert_eq!(decoded.pinned_post, valid_pin);
        assert_eq!(decoded.profile_header, valid_header);
        assert_eq!(decoded.profile_ext_version, 4);
        assert!(!decoded.list_publicly);
        assert!(decoded.public_hide_replies);
        assert!(!decoded.dm_open);
        assert!(decoded.publish_following);
        assert!(decoded.publish_followers);
        assert!(!decoded.read_receipts);
        assert!(!decoded.notify_os);
        assert!(!decoded.notify_body);
        assert_eq!(decoded.lock_mins, 30);
        assert!(decoded.lock_on_close);
        // Tor 接続は端末ごとの通信経路なので、端末リンクで新端末へは引き継がない。
        assert!(!decoded.tor_enabled);
        assert_eq!(decoded.notif_seen_at, 1_700_000_000);
        assert_eq!(decoded.muted_words, vec!["ネタバレ"]);
        assert_eq!(decoded.muted_accounts, vec!["ab".repeat(32)]);
        assert_eq!(decoded.lists.len(), 1);
        assert_eq!(decoded.lists[0].name, "ニュース");
        assert_eq!(decoded.mod_list_subscriptions, vec!["ef".repeat(32)]);
        assert_eq!(decoded.mod_list_published_seq, 7);
        assert!(decoded.mod_list_pending_publish);
        assert_eq!(
            decoded.own_devices.len(),
            kamelio_client::social::MAX_LINKED_DEVICES - 1
        );
        assert_eq!(decoded.own_devices[0].device_hex, hex_encode(&this_dev.device_id));
        assert_eq!(decoded.own_devices[0].label, "メインPC");
    }
}

//! SNS アプリケーション層(§7.2/§19.1)。
//!
//! 署名済み公開オブジェクトをノード経由で配布・取得する。
//! ノードは配管にすぎず、取得側は必ず署名を検証する。
//!
//! ノード上のオブジェクト種別:
//! - kind 1: プロフィール(アカウントごと 1 件、版管理)
//! - kind 2: プレキーバンドル(端末ごと 1 件、版=epoch)
//! - kind 3: 端末リスト(アカウントごと 1 件、版管理)
//! - kind 4: 公開投稿(キー = account ‖ device ‖ seq(8B BE) で列挙可能)

use crate::client::{Client, ClientError, ClientResult};
use kamelio_core::keys::AccountId;
use kamelio_core::objects::{check_version, Profile, SignedObject};
use kamelio_net::client::NodeClient;
use std::io::{Read, Write};

/// ノード上のオブジェクト種別(`kamelio_net::protocol::objkind` を単一定義として再エクスポート)。
pub use kamelio_net::protocol::objkind as kinds;

/// 1 回の投稿取得での最大件数上限(悪意あるノードによる OOM 防止)。
pub const MAX_FETCH_POSTS: usize = 256;
/// 1 回の投稿取得での合計バイト数上限(8 MiB)。
pub const MAX_FETCH_POST_BYTES: usize = 8 * 1024 * 1024;
/// 1 アカウントに載せる端末の上限(§18.1)。
pub const MAX_LINKED_DEVICES: usize = 5;

/// 投稿オブジェクトのキーを構成する: account ‖ device ‖ seq(BE)。
pub fn post_key(account: &AccountId, device: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(56);
    k.extend_from_slice(&account[..]);
    k.extend_from_slice(&device[..]);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// フォロー関係の管理。クライアント状態に含め、スナップショットで永続化する。
#[derive(Clone, Default)]
pub struct FollowList {
    /// フォロー中のアカウント。
    pub accounts: Vec<AccountId>,
}

impl FollowList {
    pub fn follow(&mut self, account: AccountId) {
        if !self.accounts.contains(&account) {
            self.accounts.push(account);
        }
    }

    pub fn unfollow(&mut self, account: &AccountId) {
        self.accounts.retain(|a| a != account);
    }

    pub fn is_following(&self, account: &AccountId) -> bool {
        self.accounts.contains(account)
    }
}

/// 版の巻き戻し検査状態(§17)。
///
/// ノードは信頼しない。ノード側の版管理は最善努力の防御でしかなく、
/// 期限切れで掃除されれば版の床を忘れる。クライアント側で
/// (kind, key) ごとに受理済みの (version, hash) を記録し、
/// 巻き戻りと同版差し替えを検出する。
///
/// kind 別にする理由: プロフィール・端末リスト・バンドルは独立した
/// 版カウンタを持つため、アカウント単位の単一カウンタでは
/// 種別をまたいだ誤検出が起きる。キーはノード上のオブジェクトキー
/// そのもの(バンドルは account ‖ device で端末別になる)。
#[derive(Clone, Default)]
pub struct VersionGate {
    /// (kind, key) → (version, hash)。O(1) 検索用。
    map: std::collections::HashMap<(u64, Vec<u8>), (u64, [u8; 32])>,
    /// 登録順(上限到達時の追い出し用)。
    order: std::collections::VecDeque<(u64, Vec<u8>)>,
}

impl VersionGate {
    /// 保持エントリの総数上限(スナップショット 16 MiB 予算を圧迫しないサイズ)。
    pub const MAX_ENTRIES: usize = 4096;
    /// 記録を許すキー長の最大値。
    pub const MAX_KEY_LEN: usize = 128;

    /// 受信オブジェクトの版検査(§17)。受理したら状態を更新する。
    ///
    /// 初回(記録なし)は無条件受理(TOFU)。巻き戻りは VersionRollback、
    /// 同版で内容が違えば VersionConflict を返す。
    pub fn check_and_accept(
        &mut self,
        kind: u64,
        key: &[u8],
        version: u64,
        hash: [u8; 32],
    ) -> kamelio_core::error::CoreResult<()> {
        if key.len() > Self::MAX_KEY_LEN {
            return Err(kamelio_core::error::CoreError::MalformedObject(
                "version gate key too long",
            ));
        }
        let lookup = (kind, key.to_vec());
        let current = self.map.get(&lookup).copied();
        check_version(current, version, hash)?;
        if let Some(entry) = self.map.get_mut(&lookup) {
            *entry = (version, hash);
            return Ok(());
        }
        if self.map.len() >= Self::MAX_ENTRIES {
            // バンドルは端末ごとに増やされやすいため優先的に古いものから追い出し、
            // なければ最古のエントリを FIFO で追い出す。
            let victim_pos = self
                .order
                .iter()
                .position(|(k, _)| *k == kinds::BUNDLE)
                .unwrap_or(0);
            if let Some(victim) = self.order.remove(victim_pos) {
                self.map.remove(&victim);
            }
        }
        self.map.insert(lookup.clone(), (version, hash));
        self.order.push_back(lookup);
        Ok(())
    }

    /// 永続化用のエントリ一覧(登録順)。
    pub fn entries(&self) -> Vec<(u64, Vec<u8>, u64, [u8; 32])> {
        self.order
            .iter()
            .filter_map(|k| {
                let (ver, hash) = self.map.get(k)?;
                Some((k.0, k.1.clone(), *ver, *hash))
            })
            .collect()
    }

    /// 永続化からの復元(上限を超える分・過大キーは無視して安全に読み込む)。
    pub fn restore(&mut self, entries: Vec<(u64, Vec<u8>, u64, [u8; 32])>) {
        self.map.clear();
        self.order.clear();
        for (kind, key, ver, hash) in entries {
            if key.len() > Self::MAX_KEY_LEN || self.map.len() >= Self::MAX_ENTRIES {
                continue;
            }
            let k = (kind, key);
            if self.map.insert(k.clone(), (ver, hash)).is_none() {
                self.order.push_back(k);
            }
        }
    }
}

impl Client {
    /// 自分のプロフィールを署名してノードに公開する(§7.2)。
    ///
    /// version は単調増加でなければならない(§17)。呼び出し側が
    /// 「前回 +1」を守る。ノード側でも巻き戻しは拒否される。
    pub fn publish_profile<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        display_name: &str,
        bio: &str,
        version: u64,
        now: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        self.publish_profile_with_destinations(
            client,
            display_name,
            bio,
            Vec::new(),
            version,
            now,
            expires_at,
        )
    }

    /// 配送先つきでプロフィールを公開する(§7.2)。
    ///
    /// 配送先は自分のメールボックスを公開するもので、送信者はここに
    /// 暗号文を預け入れる。ノード ID とメールボックス ID は呼び出し側が
    /// 自分の mailbox master から導出して渡す。
    #[allow(clippy::too_many_arguments)]
    pub fn publish_profile_with_destinations<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        display_name: &str,
        bio: &str,
        destinations: Vec<kamelio_core::objects::Destination>,
        version: u64,
        now: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        self.publish_profile_full(client, display_name, bio, None, destinations, version, now, expires_at)
    }

    /// アバター参照つきでプロフィールを公開する(§21)。参照の形式はアプリが決める
    /// (暗号化添付の保管場所と復号鍵。公開プロフィールなので鍵も公開情報になる)。
    #[allow(clippy::too_many_arguments)]
    pub fn publish_profile_full<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        display_name: &str,
        bio: &str,
        avatar_ref: Option<String>,
        destinations: Vec<kamelio_core::objects::Destination>,
        version: u64,
        now: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        let profile = Profile {
            account: self.account().account_id(),
            version,
            created_at: now,
            display_name: display_name.to_string(),
            bio: bio.to_string(),
            avatar_ref: avatar_ref.filter(|r| !r.is_empty()),
            destinations,
        };
        let signed = SignedObject::sign(profile, self.account().root().signing_key())
            .map_err(ClientError::Core)?;
        let object = signed.encode_envelope().map_err(ClientError::Core)?;
        client
            .put_object(
                kinds::PROFILE,
                &self.account().account_id(),
                version,
                &object,
                expires_at,
            )
            .map_err(|_| ClientError::Network)?;
        Ok(())
    }

    /// プロフィールの拡張(ヘッダー画像・固定投稿)を公開する。version はノードの単調増加の
    /// 規則に従う(時刻を使えばよい)。
    pub fn publish_profile_ext<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        header_ref: &str,
        pinned: &str,
        version: u64,
        now: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        let ext = kamelio_core::objects::ProfileExt {
            account: self.account().account_id(),
            version,
            created_at: now,
            header_ref: header_ref.to_string(),
            pinned: pinned.to_string(),
            following: None,
            followers: None,
            operator_nodes: Vec::new(),
            legacy_operator_node: false,
        };
        let signed = SignedObject::sign(ext, self.account().root().signing_key()).map_err(ClientError::Core)?;
        let object = signed.encode_envelope().map_err(ClientError::Core)?;
        client
            .put_object(kinds::PROFILE_EXT, &self.account().account_id(), version, &object, expires_at)
            .map_err(|_| ClientError::Network)?;
        Ok(())
    }

    /// 他アカウントのプロフィールの拡張を取得してルート鍵で検証する(無ければ None)。
    pub fn fetch_profile_ext<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<kamelio_core::objects::ProfileExt>> {
        let Some((_ver, bytes)) = client
            .get_object(kinds::PROFILE_EXT, account)
            .map_err(|_| ClientError::Network)?
        else {
            return Ok(None);
        };
        let signed: SignedObject<kamelio_core::objects::ProfileExt> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        if &signed.payload.account != account {
            return Err(ClientError::Verification);
        }
        Ok(Some(signed.payload))
    }

    /// 他アカウントのプロフィールを取得して署名検証する。
    ///
    /// 戻り値は (version, display_name, bio)。署名不正・取得失敗は Err。
    pub fn fetch_profile<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<(u64, String, String)>> {
        let res = client
            .get_object(kinds::PROFILE, account)
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let signed: SignedObject<Profile> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        let p = &signed.payload;
        if &p.account != account {
            // 鍵とアカウントの不一致(なりすまし保管)を拒否。
            return Err(ClientError::Verification);
        }
        Ok(Some((p.version, p.display_name.clone(), p.bio.clone())))
    }

    /// 他アカウントのプロフィールを配送先込みで取得して署名検証する。
    /// 戻り値は検証済みの Profile ペイロード全体。
    pub fn fetch_profile_full<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<Profile>> {
        let res = client
            .get_object(kinds::PROFILE, account)
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let signed: SignedObject<Profile> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        let p = signed.payload;
        if &p.account != account {
            return Err(ClientError::Verification);
        }
        Ok(Some(p))
    }

    /// 自分のプレキーバンドルをノードに公開する(§7.2)。
    pub fn publish_bundle<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        epoch: u64,
        now: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        let bundle = self.issue_bundle(epoch, now, expires_at)?;
        let bytes = bundle.encode().map_err(ClientError::Core)?;
        // キー: account ‖ device で端末ごと 1 件。
        let mut key = Vec::with_capacity(64);
        key.extend_from_slice(&self.account().account_id());
        key.extend_from_slice(&self.account().device().device_id());
        client
            .put_object(kinds::BUNDLE, &key, epoch, &bytes, expires_at)
            .map_err(|_| ClientError::Network)?;
        Ok(())
    }

    /// 他端末のプレキーバンドルを取得して検証する。
    /// コンタクトカード不要で初回コンタクトできる(§7.2 の公開配布)。
    /// 本番のピア発見では `fetch_bundle_raw` で取得・検証してから
    /// `accept_bundle_gated` をクライアントのロック下で通すこと。
    pub fn fetch_bundle<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        device: &[u8; 16],
        device_vk: &kamelio_core::hybrid::HybridVerifyingKey,
        now: u64,
    ) -> ClientResult<Option<kamelio_core::prekey::PrekeyBundle>> {
        Ok(Self::fetch_bundle_raw(client, account, device, device_vk, now)?
            .map(|(bundle, _hash)| bundle))
    }

    /// 相手のプレキーバンドルを取得・検証し、ハッシュ付きで返す(ゲートなし)。
    /// 呼び出し側は `accept_bundle_gated` でバージョンの巻き戻しを拒否する。
    pub fn fetch_bundle_raw<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        device: &[u8; 16],
        device_vk: &kamelio_core::hybrid::HybridVerifyingKey,
        now: u64,
    ) -> ClientResult<Option<(kamelio_core::prekey::PrekeyBundle, [u8; 32])>> {
        let mut key = Vec::with_capacity(64);
        key.extend_from_slice(&account[..]);
        key.extend_from_slice(&device[..]);
        let res = client
            .get_object(kinds::BUNDLE, &key)
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let hash = kamelio_crypto::hash::sha256(&bytes);
        let bundle = kamelio_core::prekey::PrekeyBundle::decode(&bytes).map_err(ClientError::Core)?;
        bundle.verify(device_vk, now).map_err(ClientError::Core)?;
        Ok(Some((bundle, hash)))
    }

    /// タイムライン収集:フォロー中アカウントの公開投稿を列挙・取得する。
    ///
    /// 戻り値は (account, key, version, object_bytes) の列。署名検証は
    /// 呼び出し側で FeedVerifier に通す(端末鍵が必要なため)。
    #[allow(clippy::type_complexity)]
    pub fn fetch_post_objects<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<Vec<(Vec<u8>, u64, Vec<u8>)>> {
        let keys = client
            .list_objects(kinds::POST, account)
            .map_err(|_| ClientError::Network)?;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut attempts = 0usize;
        let mut total_bytes = 0usize;
        for (key, _ver) in keys {
            // NotFound 連発による大量逐次 RPC を防ぐため、取得試行回数そのものを制限する。
            if attempts >= MAX_FETCH_POSTS {
                break;
            }
            // 正規の投稿キー(account(32) || device(16) || seq(8) = 56B)のみ対象。重複も除外。
            if key.len() != 56 || !key.starts_with(account) || !seen.insert(key.clone()) {
                continue;
            }
            attempts += 1;
            if let Some((v, obj)) = client
                .get_object(kinds::POST, &key)
                .map_err(|_| ClientError::Network)?
            {
                let next_total = total_bytes.saturating_add(key.len()).saturating_add(obj.len());
                if next_total > MAX_FETCH_POST_BYTES {
                    break;
                }
                total_bytes = next_total;
                out.push((key, v, obj));
            }
        }
        Ok(out)
    }

    /// 投稿をノードに公開する(§19.1:複数ノードへの複製を想定)。
    pub fn distribute_post<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        device: &[u8; 16],
        seq: u64,
        object: &[u8],
        expires_at: u64,
    ) -> ClientResult<()> {
        let key = post_key(account, device, seq);
        // 投稿は不変なので version は常に 1。ノードは同じ内容の再 put を
        // 期限の延長として受理する(put_immutable)ので、期限前の再公開にも使える。
        client
            .put_object(kinds::POST, &key, 1, object, expires_at)
            .map_err(|_| ClientError::Network)?;
        Ok(())
    }

    /// フォロー一覧の参照(永続化用)。
    pub fn follows(&self) -> &FollowList {
        &self.follows
    }

    /// フォロー一覧の可変参照(永続化用)。
    pub fn follows_mut(&mut self) -> &mut FollowList {
        &mut self.follows
    }

    /// アカウントをフォローする。
    pub fn follow(&mut self, account: AccountId) {
        self.follows.follow(account);
    }

    /// フォローを外す。
    pub fn unfollow(&mut self, account: &AccountId) {
        self.follows.unfollow(account);
    }

    /// タイムライン収集: フォロー中全アカウントの公開投稿を取得する。
    ///
    /// 返り値はアカウントごとの投稿オブジェクト列。署名検証と連鎖検証は
    /// 呼び出し側で FeedVerifier に通す(端末鍵・端末リストが必要なため)。
    #[allow(clippy::type_complexity)]
    pub fn fetch_timeline<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
    ) -> Vec<(AccountId, Vec<(Vec<u8>, u64, Vec<u8>)>)> {
        let mut out = Vec::new();
        for account in &self.follows.accounts {
            if let Ok(posts) = Self::fetch_post_objects(client, account) {
                if !posts.is_empty() {
                    out.push((*account, posts));
                }
            }
        }
        out
    }

    /// 自分の端末リストを署名してノードに公開する(§17/§19.3)。
    ///
    /// 投稿検証には端末リストが必要なので、公開投稿を行うアカウントは
    /// 端末リストも公開する。version は単調増加。
    pub fn publish_device_list<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        version: u64,
        now: u64,
        ttl_secs: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        use kamelio_core::objects::SignedObject;
        let list = self.account().initial_device_list(now, ttl_secs);
        // version を引数に合わせる(initial は 1 固定のため)。
        let mut list = list;
        list.version = version;
        let signed = SignedObject::sign(list, self.account().root().signing_key())
            .map_err(ClientError::Core)?;
        let object = signed.encode_envelope().map_err(ClientError::Core)?;
        client
            .put_object(
                kinds::DEVICE_LIST,
                &self.account().account_id(),
                version,
                &object,
                expires_at,
            )
            .map_err(|_| ClientError::Network)?;
        Ok(())
    }

    /// 複数端末(§18)を載せた端末リストを署名して公開する。
    ///
    /// `others` はこの端末以外の端末(リンク済みの端末)。この端末の項目は常に
    /// 先頭に入れ直す(呼び出し側の古い項目で自分の鍵を上書きさせない)。同じ端末 ID の
    /// 重複は捨て、上限 `MAX_LINKED_DEVICES` 台までにする。鍵の形式が不正な項目は
    /// 載せない(載せると受信側の検証で端末リスト全体が拒否されうる)。
    #[allow(clippy::too_many_arguments)]
    pub fn publish_device_list_with<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        others: &[kamelio_core::objects::DeviceListEntry],
        version: u64,
        now: u64,
        ttl_secs: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        use kamelio_core::objects::SignedObject;
        let list = self.device_list_with(others, version, now, ttl_secs);
        let signed = SignedObject::sign(list, self.account().root().signing_key())
            .map_err(ClientError::Core)?;
        let object = signed.encode_envelope().map_err(ClientError::Core)?;
        client
            .put_object(
                kinds::DEVICE_LIST,
                &self.account().account_id(),
                version,
                &object,
                expires_at,
            )
            .map_err(|_| ClientError::Network)?;
        Ok(())
    }

    /// `publish_device_list_with` が署名する端末リスト(公開せずに組み立てる)。
    pub fn device_list_with(
        &self,
        others: &[kamelio_core::objects::DeviceListEntry],
        version: u64,
        now: u64,
        ttl_secs: u64,
    ) -> kamelio_core::objects::DeviceList {
        self.device_list_with_retired(others, &[], version, now, ttl_secs)
    }

    /// 現役端末と引退済み端末(過去投稿検証用)を含む端末リストを組み立てる。
    pub fn device_list_with_retired(
        &self,
        others: &[kamelio_core::objects::DeviceListEntry],
        retired: &[kamelio_core::objects::RetiredDevice],
        version: u64,
        now: u64,
        ttl_secs: u64,
    ) -> kamelio_core::objects::DeviceList {
        let mut list = self.account().initial_device_list(now, ttl_secs);
        list.version = version;
        let own = self.account().device().device_id();
        for e in others {
            if list.devices.len() >= MAX_LINKED_DEVICES {
                break;
            }
            if e.device_id == own || list.devices.iter().any(|d| d.device_id == e.device_id) {
                continue;
            }
            let Ok(vk) = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&e.verify_key) else {
                continue;
            };
            if kamelio_core::keys::device_id_of(&vk) != e.device_id
                || e.pq_encapsulation.len() != kamelio_crypto::mlkem::EK_LEN
            {
                continue;
            }
            list.devices.push(e.clone());
        }
        for r in retired {
            if list.retired_devices.len() >= kamelio_core::objects::MAX_RETIRED_DEVICES {
                break;
            }
            if r.max_sequence_exclusive == 0
                || r.device_id == own
                || list.devices.iter().any(|d| d.device_id == r.device_id)
                || list.retired_devices.iter().any(|x| x.device_id == r.device_id)
            {
                continue;
            }
            let Ok(vk) = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&r.verify_key) else {
                continue;
            };
            if kamelio_core::keys::device_id_of(&vk) != r.device_id {
                continue;
            }
            list.retired_devices.push(r.clone());
        }
        list
    }

    /// 他アカウントの端末リストを取得して検証する。
    pub fn fetch_device_list<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<kamelio_core::objects::DeviceList>> {
        use kamelio_core::objects::{DeviceList, SignedObject};
        let res = client
            .get_object(kinds::DEVICE_LIST, &account[..])
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let signed: SignedObject<DeviceList> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        if signed.payload.account != *account {
            return Err(ClientError::Verification);
        }
        Ok(Some(signed.payload))
    }

    /// 自分のルート検証鍵をノードに公開する(初回コンタクトの発見用)。
    ///
    /// 他者はアカウント ID だけからこの鍵を取得し、`key_id` の照合で真正性を
    /// 確かめたうえで、プロフィール・端末リストの署名を検証できる
    /// (`fetch_*_by_account`)。呼ぶたびに期限を延長する(冪等)。ノードの保管期限
    /// (最長 90 日)が切れる前に、端末リストの公開などと合わせて定期的に呼び直すこと。
    pub fn publish_root_key<S: Read + Write>(
        &self,
        client: &mut NodeClient<S>,
        now: u64,
        expires_at: u64,
    ) -> ClientResult<()> {
        let vk = self.account().root().verifying_key().to_bytes();
        let account = self.account().account_id();
        // ノードは自己証明(key = SHA-256(鍵))しない内容を拒否し、同じ内容の
        // 再公開は版に関係なく期限を延ばす。第三者が最大の版・短い期限で同じ鍵を
        // 置いても、この呼び出しで期限は延長される。失敗はそのまま報告する。
        client
            .put_object(kinds::ROOT_KEY, &account, now, &vk, expires_at)
            .map_err(|_| ClientError::Network)
    }

    /// アカウント ID だけから、そのアカウントのルート検証鍵を取得する。
    ///
    /// アカウント ID は `key_id(ルート検証鍵)`(SHA-256)なので、取得した鍵の
    /// `key_id` が一致すれば真正である(ノード・第三者が差し替えると一致しない)。
    /// アカウント ID 自体は信頼できる経路(QR・コンタクトカード・既知の連絡先)で
    /// 得ること。より強い確認には検証コード(§14)の目視照合を併用する。
    /// 注: ルート鍵をローテーションしたアカウントは初期鍵と一致しないため対象外。
    pub fn fetch_root_key<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<Option<kamelio_core::hybrid::HybridVerifyingKey>> {
        let res = client
            .get_object(kinds::ROOT_KEY, account)
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        // 自己証明しない内容(検査をしない旧ノードに第三者が置いたごみ等)は、
        // このアカウントの鍵ではないので「見つからない」と同じに扱う(偽物は受理しない)。
        match kamelio_core::hybrid::HybridVerifyingKey::from_bytes(&bytes) {
            Ok(vk) if vk.key_id() == *account => Ok(Some(vk)),
            _ => Ok(None),
        }
    }

    /// アカウント ID だけからプロフィールを取得・検証する(巻き戻しゲートつき)。
    /// 戻り値は (version, display_name, bio, ルート検証鍵)。
    #[allow(clippy::type_complexity)]
    pub fn fetch_profile_by_account<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<Option<(u64, String, String, kamelio_core::hybrid::HybridVerifyingKey)>> {
        let Some(root_vk) = Self::fetch_root_key(client, account)? else {
            return Ok(None);
        };
        Ok(self
            .fetch_profile_gated(client, account, &root_vk)?
            .map(|(v, name, bio)| (v, name, bio, root_vk)))
    }

    /// アカウント ID だけから端末リストを取得・検証する(巻き戻しゲートつき)。
    /// 戻り値は (端末リスト, ルート検証鍵)。
    pub fn fetch_device_list_by_account<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<
        Option<(
            kamelio_core::objects::DeviceList,
            kamelio_core::hybrid::HybridVerifyingKey,
        )>,
    > {
        let Some(root_vk) = Self::fetch_root_key(client, account)? else {
            return Ok(None);
        };
        Ok(self
            .fetch_device_list_gated(client, account, &root_vk)?
            .map(|list| (list, root_vk)))
    }

    /// プロフィールを取得し、§17 の巻き戻しゲートにかける。
    ///
    /// 署名検証に加えて、(kind, key) ごとの受理済み版と照合する。
    /// 巻き戻り・同版差し替えを検出した場合は Err を返し、
    /// ゲート状態は更新しない。初回は無条件受理(TOFU)。
    pub fn fetch_profile_gated<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<(u64, String, String)>> {
        let res = client
            .get_object(kinds::PROFILE, account)
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let signed: SignedObject<Profile> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        let hash = kamelio_crypto::hash::sha256(&bytes);
        let p = &signed.payload;
        if &p.account != account {
            return Err(ClientError::Verification);
        }
        self.gate
            .check_and_accept(kinds::PROFILE, account, p.version, hash)
            .map_err(ClientError::Core)?;
        Ok(Some((p.version, p.display_name.clone(), p.bio.clone())))
    }

    /// アカウント ID だけから端末リストを取得・検証する(ゲート未適用、クライアントロック外用)。
    /// 戻り値は (端末リスト, ルート検証鍵, 元のエンベロープの SHA-256)。
    /// 呼び出し側はその後 `accept_device_list_gate` に通すこと。
    #[allow(clippy::type_complexity)]
    pub fn fetch_device_list_by_account_raw<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<
        Option<(
            kamelio_core::objects::DeviceList,
            kamelio_core::hybrid::HybridVerifyingKey,
            [u8; 32],
        )>,
    > {
        let Some(root_vk) = Self::fetch_root_key(client, account)? else {
            return Ok(None);
        };
        Ok(Self::fetch_device_list_with_root_raw(client, account, &root_vk)?
            .map(|(list, hash)| (list, root_vk, hash)))
    }

    /// 既知のルート検証鍵で端末リストを取得・署名検証する(ゲート未適用、クライアントロック外用)。
    pub fn fetch_device_list_with_root_raw<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<(kamelio_core::objects::DeviceList, [u8; 32])>> {
        use kamelio_core::objects::DeviceList;
        let res = client
            .get_object(kinds::DEVICE_LIST, &account[..])
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let signed: SignedObject<DeviceList> =
            SignedObject::decode_envelope(&bytes).map_err(ClientError::Core)?;
        signed.verify(root_vk).map_err(ClientError::Core)?;
        let hash = kamelio_crypto::hash::sha256(&bytes);
        if signed.payload.account != *account {
            return Err(ClientError::Verification);
        }
        Ok(Some((signed.payload, hash)))
    }

    /// 取得・署名検証済みの端末リストを §17 の巻き戻しゲートに通す。
    pub fn accept_device_list_gate(
        &mut self,
        account: &AccountId,
        version: u64,
        hash: [u8; 32],
    ) -> ClientResult<()> {
        self.gate
            .check_and_accept(kinds::DEVICE_LIST, &account[..], version, hash)
            .map_err(ClientError::Core)
    }

    /// 端末リストを取得し、§17 の巻き戻しゲートにかける。
    pub fn fetch_device_list_gated<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
        root_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> ClientResult<Option<kamelio_core::objects::DeviceList>> {
        let Some((list, hash)) = Self::fetch_device_list_with_root_raw(client, account, root_vk)? else {
            return Ok(None);
        };
        self.accept_device_list_gate(account, list.version, hash)?;
        Ok(Some(list))
    }

    /// プレキーバンドルを取得し、§17 の巻き戻しゲートにかける。
    ///
    /// バンドルの版は epoch。キーは account ‖ device で端末別に管理される。
    pub fn fetch_bundle_gated<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        account: &AccountId,
        device: &[u8; 16],
        device_vk: &kamelio_core::hybrid::HybridVerifyingKey,
        now: u64,
    ) -> ClientResult<Option<kamelio_core::prekey::PrekeyBundle>> {
        let Some((bundle, hash)) = Self::fetch_bundle_raw(client, account, device, device_vk, now)?
        else {
            return Ok(None);
        };
        self.accept_bundle_gated(account, device, &bundle, hash)?;
        Ok(Some(bundle))
    }

    /// 取得・検証済みのプレキーバンドルを VersionGate に通す。
    /// ネットワーク I/O の間にクライアントのロックを持たないための分離。
    pub fn accept_bundle_gated(
        &mut self,
        account: &AccountId,
        device: &[u8; 16],
        bundle: &kamelio_core::prekey::PrekeyBundle,
        hash: [u8; 32],
    ) -> ClientResult<()> {
        let mut key = Vec::with_capacity(64);
        key.extend_from_slice(&account[..]);
        key.extend_from_slice(&device[..]);
        self.gate
            .check_and_accept(kinds::BUNDLE, &key, bundle.epoch, hash)
            .map_err(ClientError::Core)
    }

    /// 巻き戻しゲートの参照(永続化用)。
    pub fn version_gate(&self) -> &VersionGate {
        &self.gate
    }

    /// 巻き戻しゲートの可変参照(永続化用)。
    pub fn version_gate_mut(&mut self) -> &mut VersionGate {
        &mut self.gate
    }

    /// タイムライン収集+検証(§19.3): フォロー中アカウントの投稿を
    /// 署名・連鎖検証まで行う統合メソッド。
    ///
    /// 各アカウントについて端末リストを取得し、FeedVerifier で
    /// 連鎖検証する。有効な投稿だけを (account, sequence, content) で返す。
    /// 巻き戻し検査の状態は follows に記録される。
    pub fn fetch_verified_timeline<S: Read + Write>(
        &mut self,
        client: &mut NodeClient<S>,
        root_vks: &std::collections::HashMap<AccountId, kamelio_core::hybrid::HybridVerifyingKey>,
        now: u64,
    ) -> Vec<(AccountId, u64, String)> {
        use crate::feed::{FeedVerifier, PostVerdict};
        use kamelio_core::objects::{PublicPost, SignedObject};
        let mut out = Vec::new();
        for account in self.follows.accounts.clone() {
            let Some(root_vk) = root_vks.get(&account) else {
                continue;
            };
            // 端末リストを取得(投稿検証の前提)。巻き戻しは拒否し、
            // そのアカウントの収集をあきらめる(§17)。
            let Ok(Some(list)) = self.fetch_device_list_gated(client, &account, root_vk) else {
                continue;
            };
            // 端末ごとの検証鍵をマップ化(引退済み端末も過去投稿の検証に含める。
            // 連番上限の検査は FeedVerifier::verify が post_verify_key で行う)。
            let mut device_vks: std::collections::HashMap<[u8; 16], Vec<u8>> = list
                .devices
                .iter()
                .map(|d| (d.device_id, d.verify_key.clone()))
                .collect();
            for r in &list.retired_devices {
                device_vks
                    .entry(r.device_id)
                    .or_insert_with(|| r.verify_key.clone());
            }
            let Ok(posts) = Self::fetch_post_objects(client, &account) else {
                continue;
            };
            let mut verifier = FeedVerifier::new();
            verifier.update_device_list(list);
            // sequence 順に並べて連鎖検証。
            let mut parsed: Vec<(u64, SignedObject<PublicPost>)> = Vec::new();
            for (key, _, bytes) in posts {
                // キー = account(32) || device(16) || seq_be(8) の対応を署名検証前に
                // 確かめ、悪意あるノードが正当な投稿を別キーへ再掲するのを防ぐ。
                if key.len() != 56 || key[..32] != account {
                    continue;
                }
                if let Ok(obj) = SignedObject::<PublicPost>::decode_envelope(&bytes) {
                    let key_dev: [u8; 16] = key[32..48].try_into().unwrap_or([0; 16]);
                    let key_seq =
                        u64::from_be_bytes(key[48..56].try_into().unwrap_or([0; 8]));
                    if key_dev != obj.payload.device_id
                        || !(key_seq == obj.payload.device_sequence
                            || key_seq == obj.payload.device_sequence.saturating_add(1))
                    {
                        continue;
                    }
                    parsed.push((obj.payload.device_sequence, obj));
                }
            }
            parsed.sort_by_key(|(s, _)| *s);
            for (_, obj) in parsed {
                let Some(vk_bytes) = device_vks.get(&obj.payload.device_id) else {
                    continue;
                };
                let Ok(vk) = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(vk_bytes) else {
                    continue;
                };
                let verdict = verifier.verify(&obj, &vk, now);
                if matches!(verdict, PostVerdict::Valid) {
                    out.push((account, obj.payload.device_sequence, obj.payload.content.clone()));
                }
            }
        }
        out.sort_by_key(|(_, s, _)| *s);
        out
    }
}

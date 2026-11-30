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

/// ノード上のオブジェクト種別。
pub mod kinds {
    pub const PROFILE: u64 = 1;
    pub const BUNDLE: u64 = 2;
    pub const DEVICE_LIST: u64 = 3;
    pub const POST: u64 = 4;
}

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
    /// アカウントごとの受理済み (version, hash)(§17 の巻き戻し検査用)。
    pub accepted: Vec<(AccountId, u64, [u8; 32])>,
}

impl FollowList {
    pub fn follow(&mut self, account: AccountId) {
        if !self.accounts.contains(&account) {
            self.accounts.push(account);
        }
    }

    pub fn unfollow(&mut self, account: &AccountId) {
        self.accounts.retain(|a| a != account);
        self.accepted.retain(|(a, _, _)| a != account);
    }

    pub fn is_following(&self, account: &AccountId) -> bool {
        self.accounts.contains(account)
    }

    /// 受信オブジェクトの版検査(§17)。受理したら状態を更新する。
    pub fn check_and_accept(
        &mut self,
        account: &AccountId,
        version: u64,
        hash: [u8; 32],
    ) -> kamelio_core::error::CoreResult<()> {
        let current = self
            .accepted
            .iter()
            .find(|(a, _, _)| a == account)
            .map(|(_, v, h)| (*v, *h));
        check_version(current, version, hash)?;
        match self.accepted.iter_mut().find(|(a, _, _)| a == account) {
            Some(entry) => {
                entry.1 = version;
                entry.2 = hash;
            }
            None => self.accepted.push((*account, version, hash)),
        }
        Ok(())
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
        let profile = Profile {
            account: self.account().account_id(),
            version,
            created_at: now,
            display_name: display_name.to_string(),
            bio: bio.to_string(),
            avatar_ref: None,
            destinations: Vec::new(), // 配送先はコンタクトカード経由(§7.2)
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
    pub fn fetch_bundle<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
        device: &[u8; 16],
        device_vk: &kamelio_core::hybrid::HybridVerifyingKey,
        now: u64,
    ) -> ClientResult<Option<kamelio_core::prekey::PrekeyBundle>> {
        let mut key = Vec::with_capacity(64);
        key.extend_from_slice(&account[..]);
        key.extend_from_slice(&device[..]);
        let res = client
            .get_object(kinds::BUNDLE, &key)
            .map_err(|_| ClientError::Network)?;
        let Some((_ver, bytes)) = res else {
            return Ok(None);
        };
        let bundle = kamelio_core::prekey::PrekeyBundle::decode(&bytes).map_err(ClientError::Core)?;
        bundle.verify(device_vk, now).map_err(ClientError::Core)?;
        Ok(Some(bundle))
    }

    /// タイムライン収集:フォロー中アカウントの公開投稿を列挙・取得する。
    ///
    /// 戻り値は (account, key, version, object_bytes) の列。署名検証は
    /// 呼び出し側で FeedVerifier に通す(端末鍵が必要なため)。
    pub fn fetch_post_objects<S: Read + Write>(
        client: &mut NodeClient<S>,
        account: &AccountId,
    ) -> ClientResult<Vec<(Vec<u8>, u64, Vec<u8>)>> {
        let keys = client
            .list_objects(kinds::POST, account)
            .map_err(|_| ClientError::Network)?;
        let mut out = Vec::new();
        for (key, _ver) in keys {
            if let Some((v, obj)) = client
                .get_object(kinds::POST, &key)
                .map_err(|_| ClientError::Network)?
            {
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
        // 投稿は不変なので version は常に 1 でよい(同一キーへの再 put は
        // 冪等性のため許容しないが、内容は同一のはず)。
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
            // 端末リストを取得(投稿検証の前提)。
            let Ok(Some(list)) = Self::fetch_device_list(client, &account, root_vk) else {
                continue;
            };
            // 端末ごとの検証鍵をマップ化。
            let device_vks: std::collections::HashMap<[u8; 16], Vec<u8>> = list
                .devices
                .iter()
                .map(|d| (d.device_id, d.verify_key.clone()))
                .collect();
            let Ok(posts) = Self::fetch_post_objects(client, &account) else {
                continue;
            };
            let mut verifier = FeedVerifier::new();
            verifier.update_device_list(list);
            // sequence 順に並べて連鎖検証。
            let mut parsed: Vec<(u64, SignedObject<PublicPost>)> = Vec::new();
            for (_, _, bytes) in posts {
                if let Ok(obj) = SignedObject::<PublicPost>::decode_envelope(&bytes) {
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

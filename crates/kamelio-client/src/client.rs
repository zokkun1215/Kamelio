//! クライアント状態機械本体。

use crate::feed::FeedPublisher;
use crate::message::{conversation_id, ConversationId, ConversationReceiver, MessageContent, ReceivedMessage};
use kamelio_core::account::Account;
use kamelio_core::keys::{AccountId, DeviceId};
use kamelio_core::objects::ModList;
use kamelio_core::prekey::{PrekeyBundle, PrekeySecrets};
use kamelio_crypto::x25519::X25519PublicKey;
use kamelio_session::kika::KikaInitialMessage;
use kamelio_session::session::ResponderKeys;
use kamelio_session::{InitialMessage, Session, SessionError};
use std::collections::HashMap;

#[derive(Debug)]
pub enum ClientError {
    Session(SessionError),
    Core(kamelio_core::error::CoreError),
    Cbor(kamelio_cbor::CborError),
    /// 未知のセッションからのメッセージ(初期メッセージでないのに復号できない)。
    UnknownSession,
    /// バンドルの検証失敗や期限切れ。
    InvalidPeerBundle,
    /// セッション相手と会話 ID が一致しない(なりすましの可能性)。
    ConversationMismatch,
    /// ノードとの通信に失敗した。
    Network,
    /// 公開オブジェクトの検証に失敗した(なりすまし・改ざん)。
    Verification,
    /// 処理済みの初期メッセージの再送(セッション巻き戻し攻撃)。
    /// 同一内容の KIKA メッセージでセッションを初期状態へ戻し、
    /// メッセージ鍵の再利用を誘発する攻撃を拒否した。
    SessionReplay,
    /// 保留バッファが満杯で、このメッセージは保持されなかった(一時的)。
    /// アプリケーションはこのエンベロープを受領確認せずノードに残すこと
    /// (`is_retryable`)。ノードは受領確認されないものを次回以降の取得で
    /// 後回しにするため、残しても新着の取得を塞がない。
    PendingFull,
    /// 処理済みメッセージの重複配送(複数預け先・再送)。破棄してよい。
    DuplicateMessage,
    /// モデレーション操作の入力が仕様外(未知 kind/category・容量超過など)。
    InvalidModerationInput(&'static str),
}

impl ClientError {
    /// このエンベロープを受領確認せずノードに残し、後で再処理すべき
    /// (一時的な)失敗か。それ以外の失敗(改ざん・リプレイ・形式不正)と
    /// `UnknownSession`(保留に保持済み・永続化される)は受領確認してよい。
    pub fn is_retryable(&self) -> bool {
        matches!(self, ClientError::PendingFull)
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ClientError {}
impl From<SessionError> for ClientError {
    fn from(e: SessionError) -> Self {
        ClientError::Session(e)
    }
}
impl From<kamelio_core::error::CoreError> for ClientError {
    fn from(e: kamelio_core::error::CoreError) -> Self {
        ClientError::Core(e)
    }
}
impl From<kamelio_cbor::CborError> for ClientError {
    fn from(e: kamelio_cbor::CborError) -> Self {
        ClientError::Cbor(e)
    }
}

pub type ClientResult<T> = Result<T, ClientError>;

/// 送信先となる相手端末の情報。
/// バンドルは §16.2 の検証(署名・期限)を済ませてから渡すこと。
#[derive(Clone)]
pub struct PeerDevice {
    pub account: AccountId,
    pub device_id: DeviceId,
    pub ikx_public: X25519PublicKey,
    pub bundle: PrekeyBundle,
}

/// 受信イベント。
#[derive(Debug)]
pub struct Received {
    /// 送信元端末の X25519 公開鍵(セッション識別子)。
    pub peer_key: [u8; 32],
    pub message: ReceivedMessage,
}

/// クライアント。1 アカウント・1 端末分の状態を持つ。
pub struct Client {
    pub(crate) account: Account,
    prekeys: PrekeySecrets,
    /// 現行バンドルのエポック識別(v1 では固定値で 1 回だけ発行)。
    spk_id: u32,
    pqspk_id: u32,
    /// セッション。キーは相手端末の X25519 公開鍵(KIKA で交換される値)。
    sessions: HashMap<[u8; 32], Session>,
    /// 処理済みの初期メッセージのハッシュ履歴(ピア鍵ごと、古い順、上限つき)。
    /// 同一初期メッセージの再処理(リプレイ)でセッションが初期状態へ
    /// 巻き戻るのを防ぐ。巻き戻しはメッセージ鍵の再利用(GCM ノンス再使用)
    /// につながるため、プロトコル上の致命的欠陥として扱う。
    /// 最新の 1 件だけでなく履歴を持つのは、正当なリキー(M1→M2)の後に
    /// 古い M1 を再送されてセッションが S1 の初期状態へ戻るのを防ぐため。
    /// 履歴はそのピア鍵の所有者(ik_a の秘密鍵の保持者)しか増やせないので、
    /// 第三者が大量のハンドシェイクで古い記録を押し出すことはできない。
    session_initials: HashMap<[u8; 32], Vec<[u8; 32]>>,
    /// セッション相手の端末検証鍵(KIKA トランスクリプト署名で検証済み)。
    /// レスポンダとして受け入れたセッションでのみ設定される。
    /// グループ制御メッセージ等の検証で、アプリケーションがヒントに
    /// 頼らず相手の鍵を引けるようにするための束縛。
    session_vks: HashMap<[u8; 32], Vec<u8>>,
    /// セッションキー → 相手アカウントの対応。
    session_accounts: HashMap<[u8; 32], AccountId>,
    /// セッションごとの最終使用時刻(論理時計。復号・暗号化の成功で更新)。
    /// 公開バンドルさえあれば誰でも有効な初期メッセージでセッションを作れるため、
    /// 未関連付けのセッション数を上限で抑え、最も長く使われていないものから
    /// 追い出す(セッション・スキップ鍵の無制限な蓄積でスナップショットが
    /// 肥大し、Vault が読めなくなるのを防ぐ)。進行中の会話は使用のたびに
    /// 時刻が進むため、追い出しの対象になりにくい。
    session_last_used: HashMap<[u8; 32], u64>,
    /// 論理時計(単調増加)。スナップショットに永続化する。
    use_clock: u64,
    /// 追い出したセッションの初期メッセージハッシュ(古い順、上限つき)。
    /// 追い出し後も初期メッセージの再送でセッションを初期状態に
    /// 作り直されないよう、履歴は追い出しを越えて保持する。
    retired_initials: std::collections::VecDeque<[u8; 32]>,
    /// `retired_initials` の検索用集合(線形探索を避ける)。
    retired_initials_set: std::collections::HashSet<[u8; 32]>,
    /// 保留の再試行位置(ラウンドロビン)。すべての保留がいずれ再試行される。
    pending_cursor: usize,
    /// 追放されたグループの墓標(相手起点): グループ ID → (作成者, 最後のエポック)。
    /// 作成者ごとの上限と全体上限の FIFO で管理する。
    pub(crate) group_tombstones: HashMap<[u8; 32], (AccountId, u64)>,
    /// 追放墓標の登録順(FIFO 追い出し用。攻撃者制御の epoch を追い出し基準にしない)。
    pub(crate) group_tombstone_order: std::collections::VecDeque<[u8; 32]>,
    /// 利用者が明示的に退出(`leave_group`)したグループの墓標。
    /// 相手起点の追放墓標とは別枠で保持し、他者の招待+追放連打で追い出されないようにする。
    pub(crate) left_group_tombstones: HashMap<[u8; 32], (AccountId, u64)>,
    /// 退出墓標の登録順(FIFO)。
    pub(crate) left_group_tombstone_order: std::collections::VecDeque<[u8; 32]>,
    /// 自身が署名・公開済みのプロフィール版(§17 の単調増加を未信頼ノードに委ねない)。
    pub(crate) profile_version: u64,
    /// 会話ごとの送信シーケンス。
    pub(crate) send_seqs: HashMap<ConversationId, u64>,
    /// 会話ごとの受信状態。
    receivers: HashMap<ConversationId, ConversationReceiver>,
    /// 復号できなかったメッセージの保留バッファ。
    /// 初期メッセージより先に後続メッセージが届いた場合に保持し、
    /// セッション確立後に再試行する(§7.3 の順序変更への対応)。
    pending: Vec<(u64, Vec<u8>)>,
    /// 自分の公開投稿チェーン(§19.2)。端末ごとのストリーム。
    feed: FeedPublisher,
    /// 自分の共有モデレーションリストの最新編集状態(docs/spec/moderation.md)。
    /// 公開した版を覚えて seq を単調に進める。スナップショットに永続化する。
    pub(crate) own_mod_list: ModList,
    /// グループセッション(§20, ADR 0004)。スナップショットで永続化する。
    pub(crate) groups: HashMap<[u8; 32], kamelio_group::GroupSession>,
    /// 未関連付けセッション経由で受け取った招待グループ(group_id → 送信者検証鍵のドメイン分離ハッシュ)。
    /// 通常のグループ枠(`MAX_GROUPS` / `MAX_GROUPS_PER_CREATOR`)とは独立した上限で隔離する。
    pub(crate) unassociated_groups: HashMap<[u8; 32], [u8; 32]>,
    /// フォロー関係(§19)。スナップショットで永続化する。
    pub(crate) follows: crate::social::FollowList,
    /// 版の巻き戻し検査状態(§17)。スナップショットで永続化する。
    pub(crate) gate: crate::social::VersionGate,
}

impl Client {
    /// アカウントから構築する。プレキーは指定個数だけ生成する。
    pub fn new(account: Account, opk_count: usize, pqopk_count: usize) -> Self {
        let device_id = account.device().device_id();
        Client {
            feed: FeedPublisher::new(device_id),
            own_mod_list: ModList::empty(),
            account,
            prekeys: PrekeySecrets::generate(opk_count, pqopk_count, 10),
            spk_id: 1,
            pqspk_id: 2,
            sessions: HashMap::new(),
            session_initials: HashMap::new(),
            session_vks: HashMap::new(),
            session_accounts: HashMap::new(),
            session_last_used: HashMap::new(),
            use_clock: 0,
            retired_initials: std::collections::VecDeque::new(),
            retired_initials_set: std::collections::HashSet::new(),
            group_tombstones: HashMap::new(),
            group_tombstone_order: std::collections::VecDeque::new(),
            left_group_tombstones: HashMap::new(),
            left_group_tombstone_order: std::collections::VecDeque::new(),
            profile_version: 0,
            pending_cursor: 0,
            groups: HashMap::new(),
            unassociated_groups: HashMap::new(),
            follows: crate::social::FollowList::default(),
            gate: crate::social::VersionGate::default(),
            send_seqs: HashMap::new(),
            receivers: HashMap::new(),
            pending: Vec::new(),
        }
    }

    pub fn account(&self) -> &Account {
        &self.account
    }

    /// 公開用のプレキー束を発行する(§16.1)。
    pub fn issue_bundle(&self, epoch: u64, now: u64, expires_at: u64) -> ClientResult<PrekeyBundle> {
        Ok(PrekeyBundle::issue(
            &self.prekeys,
            self.spk_id,
            self.pqspk_id,
            self.account.device().signing_key(),
            self.account.device().device_id(),
            epoch,
            now,
            expires_at,
        )?)
    }

    /// プレキー残数を確認し、目標数まで補充する(§16.3 の運用要件)。
    ///
    /// 返り値が true なら新しい鍵が追加されている。アプリケーションは
    /// その場合に限り `issue_bundle` で新しいバンドルを publish する
    /// こと(無駄なバンドル更新はオブジェクトストアの版を消費する)。
    /// 永続化規律どおり、補充した状態は publish 前に永続化すること。
    pub fn ensure_prekey_stock(
        &mut self,
        opk_target: usize,
        pqopk_target: usize,
    ) -> ClientResult<bool> {
        Ok(self.prekeys.replenish(opk_target, pqopk_target)?)
    }

    /// 残りのワンタイムプレキー数。(opk, pqopk)
    pub fn prekey_remaining(&self) -> (usize, usize) {
        self.prekeys.remaining()
    }

    /// 自分の X25519 公開鍵(相手から見たセッションキーになる)。
    pub fn identity_key_public(&self) -> [u8; 32] {
        self.account.device().ikx_secret().public_key().to_bytes()
    }

    /// テキストメッセージを暗号化し、配送用の blob を返す。
    ///
    /// 初回はセッションを確立して InitialMessage で包む。返した blob は
    /// 相手の預け先すべてに配送する(重複排除は受信側で行う、§7.2)。
    pub fn send_text(
        &mut self,
        peer: &PeerDevice,
        body: &str,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        self.send_message(peer, body, now, None, false)
    }

    /// オプションつき送信(§22 の自動削除・View-Once)。
    pub fn send_message(
        &mut self,
        peer: &PeerDevice,
        body: &str,
        now: u64,
        expire_after_secs: Option<u64>,
        view_once: bool,
    ) -> ClientResult<Vec<u8>> {
        let conv = conversation_id(&self.account.account_id(), &peer.account);
        let seq = self.send_seqs.entry(conv).or_insert(0);
        let content = MessageContent {
            msg_id: kamelio_crypto::rng::random_bytes(),
            seq: *seq,
            created_at: now,
            body: body.to_string(),
            expire_after_secs,
            view_once,
            revoke_envelope: None,
            group_control: None,
            group_payload: None,
            app: None,
        };
        self.send_content(peer, content)
    }

    /// アプリのメタ情報つきでテキストを送る(添付の参照・別端末への同期など)。
    /// 本文は空でもよい(メタ情報だけの制御メッセージ)。
    pub fn send_text_with_app(
        &mut self,
        peer: &PeerDevice,
        body: &str,
        app: Option<Vec<u8>>,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        let conv = conversation_id(&self.account.account_id(), &peer.account);
        let seq = self.send_seqs.entry(conv).or_insert(0);
        let content = MessageContent {
            msg_id: kamelio_crypto::rng::random_bytes(),
            seq: *seq,
            created_at: now,
            body: body.to_string(),
            expire_after_secs: None,
            view_once: false,
            revoke_envelope: None,
            group_control: None,
            group_payload: None,
            app,
        };
        self.send_content(peer, content)
    }

    /// メッセージ撤回(§22)。
    ///
    /// 撤回対象の msg_id に対して署名済み MessageRevoke を作り、
    /// E2EE チャネル内で制御メッセージとして送る。受信側は署名を
    /// 検証し、送信者本人の撤回のみを受理する。
    pub fn revoke_message(
        &mut self,
        peer: &PeerDevice,
        target_msg_id: [u8; 32],
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        use kamelio_core::objects::{MessageRevoke, SignedObject};
        let revoke = MessageRevoke {
            target_msg_id,
            sender: self.account.account_id(),
            device_id: self.account.device().device_id(),
            issued_at: now,
        };
        let signed = SignedObject::sign(revoke, self.account.device().signing_key())?;
        let envelope = signed.encode_envelope()?;
        let conv = conversation_id(&self.account.account_id(), &peer.account);
        let seq = self.send_seqs.entry(conv).or_insert(0);
        let content = MessageContent {
            msg_id: kamelio_crypto::rng::random_bytes(),
            seq: *seq,
            created_at: now,
            body: String::new(),
            expire_after_secs: None,
            view_once: false,
            revoke_envelope: Some(envelope),
            group_control: None,
            group_payload: None,
            app: None,
        };
        self.send_content(peer, content)
    }

    /// 組み立て済み内容の暗号化・配送用シリアライズ共通部。
    pub(crate) fn send_content(
        &mut self,
        peer: &PeerDevice,
        mut content: MessageContent,
    ) -> ClientResult<Vec<u8>> {
        use zeroize::Zeroize;
        let conv = conversation_id(&self.account.account_id(), &peer.account);
        let seq = *self.send_seqs.entry(conv).or_insert(0);
        // 平文(グループ配布のシード等を含みうる)はゼロ化つきでエンコードし、
        // 元の制御ペイロードも消去する。
        let plaintext = content.encode();
        // エンコード失敗時も制御ペイロード(シード)を消去してから返す。
        if let Some(g) = content.group_control.as_mut() {
            g.zeroize();
        }
        let plaintext = plaintext?;

        let peer_key = peer.ikx_public.to_bytes();
        // 既存セッション(応答側として受理したもの)への返信。
        // - 既に別アカウントに関連付いていれば取り違え・なりすましとして拒否
        // - KIKA で検証済みの送信端末鍵(session_vks)がある場合、PeerDevice の
        //   端末 ID がその鍵から導出される ID と一致しなければ拒否する
        //   (攻撃者の端末情報・アカウントと被害者の ikx を組み合わせた
        //   カードで、被害者とのセッションを攻撃者のアカウントに関連付け
        //   させない)。一致すれば、端末リスト検証済みの PeerDevice が示す
        //   アカウントとして関連付ける
        if self.sessions.contains_key(&peer_key) {
            if let Some(vk_bytes) = self.session_vks.get(&peer_key) {
                let vk = kamelio_core::hybrid::HybridVerifyingKey::from_bytes(vk_bytes)
                    .map_err(|_| ClientError::ConversationMismatch)?;
                if kamelio_core::keys::device_id_of(&vk) != peer.device_id {
                    return Err(ClientError::ConversationMismatch);
                }
            }
            match self.session_accounts.get(&peer_key) {
                Some(a) if *a != peer.account => return Err(ClientError::ConversationMismatch),
                Some(_) => {}
                None => {
                    self.session_accounts.insert(peer_key, peer.account);
                }
            }
        }
        if self.sessions.contains_key(&peer_key) {
            self.touch_session(peer_key);
        }
        if let std::collections::hash_map::Entry::Vacant(e) = self.sessions.entry(peer_key) {
            // 初回: KIKA でセッション確立(§15/§16)。
            let (session, kika_bytes) = Session::initiate(
                self.account.device().ikx_secret(),
                self.account.device().signing_key(),
                &peer.ikx_public,
                &peer.bundle,
            )?;
            e.insert(session);
            self.session_accounts.insert(peer_key, peer.account);
            self.touch_session(peer_key);
            let first = self
                .sessions
                .get_mut(&peer_key)
                .ok_or(ClientError::UnknownSession)?
                .encrypt(&plaintext)?;
            self.send_seqs.insert(conv, seq + 1);
            return Ok(InitialMessage::wrap(&kika_bytes, &first)?);
        }

        let blob = self
            .sessions
            .get_mut(&peer_key)
            .ok_or(ClientError::UnknownSession)?
            .encrypt(&plaintext)?;
        self.send_seqs.insert(conv, seq + 1);
        Ok(blob)
    }

    /// 撤回制御メッセージの検証(§22)。
    ///
    /// 受信した MessageContent の revoke_envelope を検証し、
    /// 正当な撤回なら撤回対象の msg_id を返す。
    ///
    /// 検証条件:
    /// - MessageRevoke の署名が送信者の端末鍵で有効
    /// - 端末 ID が検証鍵と一致する
    pub fn verify_revocation(
        &self,
        content: &MessageContent,
        sender_device_vk: &kamelio_core::hybrid::HybridVerifyingKey,
    ) -> Option<[u8; 32]> {
        use kamelio_core::objects::{MessageRevoke, SignedObject};
        let bytes = content.revoke_envelope.as_ref()?;
        let obj: SignedObject<MessageRevoke> = SignedObject::decode_envelope(bytes).ok()?;
        if obj.payload.device_id != kamelio_core::keys::device_id_of(sender_device_vk) {
            return None;
        }
        obj.verify(sender_device_vk).ok()?;
        Some(obj.payload.target_msg_id)
    }

    /// セッションの相手情報を使って撤回制御メッセージを検証する(§22)。
    /// 関連付け済みのアカウント ID と端末検証鍵の両方を内部解決して照合する。
    pub fn verify_revocation_for_session(
        &self,
        peer_key: &[u8; 32],
        content: &MessageContent,
    ) -> Option<[u8; 32]> {
        use kamelio_core::hybrid::HybridVerifyingKey;
        use kamelio_core::objects::{MessageRevoke, SignedObject};
        let account = self.session_accounts.get(peer_key)?;
        let vk_bytes = self.session_vks.get(peer_key)?;
        let vk = HybridVerifyingKey::from_bytes(vk_bytes).ok()?;
        let bytes = content.revoke_envelope.as_ref()?;
        let obj: SignedObject<MessageRevoke> = SignedObject::decode_envelope(bytes).ok()?;
        if &obj.payload.sender != account
            || obj.payload.device_id != kamelio_core::keys::device_id_of(&vk)
        {
            return None;
        }
        obj.verify(&vk).ok()?;
        Some(obj.payload.target_msg_id)
    }

    /// ローカルに永続化されている自身のプロフィール版。
    pub fn profile_version(&self) -> u64 {
        self.profile_version
    }

    /// プロフィール公開前にローカル版を進める(§17)。
    /// 未信頼ノードから得た版が古くても、ローカル記録を下回らない。
    pub fn advance_profile_version(&mut self, observed_node_version: Option<u64>) -> ClientResult<u64> {
        let base = self.profile_version.max(observed_node_version.unwrap_or(0));
        let next = base.checked_add(1).ok_or(ClientError::Verification)?;
        self.profile_version = next;
        Ok(next)
    }

    pub(crate) fn restore_profile_version(&mut self, v: u64) {
        self.profile_version = v;
    }

    /// 保留バッファの件数上限。悪意ある大量投入によるメモリ枯渇を防ぐ。
    pub(crate) const MAX_PENDING: usize = 256;
    /// 保留バッファの合計バイト上限。保留分はスナップショットに永続化される
    /// ため、スナップショット上限(Vault の 16 MiB)に対して十分小さく保つ。
    pub(crate) const MAX_PENDING_BYTES: usize = 1024 * 1024;
    /// 未関連付け(応答側で受理し、まだアカウント検証されていない)セッションの上限。
    /// 1 セッションのスキップ鍵は最大 2048 件(約 200 KB)なので、上限分でも
    /// スナップショットは数 MB に収まる。
    pub(crate) const MAX_UNASSOCIATED_SESSIONS: usize = 16;

    /// セッションの最終使用時刻を進める。
    fn touch_session(&mut self, peer_key: [u8; 32]) {
        self.use_clock = self.use_clock.saturating_add(1);
        self.session_last_used.insert(peer_key, self.use_clock);
    }

    /// 未関連付けセッションが上限に達していれば、最も長く使われていない
    /// ものから追い出す。関連付け済みのセッションは対象外。
    fn evict_unassociated_if_full(&mut self) {
        loop {
            let victim = {
                let mut count = 0usize;
                let mut lru: Option<([u8; 32], u64)> = None;
                for k in self.sessions.keys() {
                    if self.session_accounts.contains_key(k) {
                        continue;
                    }
                    count += 1;
                    let used = self.session_last_used.get(k).copied().unwrap_or(0);
                    if lru.is_none_or(|(_, u)| used < u) {
                        lru = Some((*k, used));
                    }
                }
                if count < Self::MAX_UNASSOCIATED_SESSIONS {
                    return;
                }
                match lru {
                    Some((k, _)) => k,
                    None => return,
                }
            };
            self.sessions.remove(&victim);
            self.session_vks.remove(&victim);
            self.session_last_used.remove(&victim);
            // リプレイ履歴は追い出しを越えて保持する(再送で作り直させない)。
            if let Some(hist) = self.session_initials.remove(&victim) {
                for h in hist {
                    self.retire_initial(h);
                }
            }
        }
    }

    /// 追い出したセッションの初期メッセージハッシュの保持上限。
    /// 押し流しには上限件数分の「成功した」ハンドシェイク(受信側で KIKA を
    /// 完了させる必要がある)が要る。押し流された場合の影響は、追い出された
    /// 未検証の相手の最初のチェーンのメッセージ再生に限られ、受信側の送信
    /// チェーンは新しい DH 鍵から作られるためノンス再使用は起きない。
    pub(crate) const MAX_RETIRED_INITIALS: usize = 32768;

    /// 追い出したセッションの初期メッセージハッシュを記録する(古いものから押し出す)。
    pub(crate) fn retire_initial(&mut self, h: [u8; 32]) {
        if !self.retired_initials_set.insert(h) {
            return;
        }
        while self.retired_initials.len() >= Self::MAX_RETIRED_INITIALS {
            if let Some(old) = self.retired_initials.pop_front() {
                self.retired_initials_set.remove(&old);
            }
        }
        self.retired_initials.push_back(h);
    }

    pub(crate) fn retired_initials_iter(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.retired_initials.iter()
    }

    pub(crate) fn session_last_used(&self, peer_key: &[u8; 32]) -> Option<u64> {
        self.session_last_used.get(peer_key).copied()
    }

    pub(crate) fn use_clock(&self) -> u64 {
        self.use_clock
    }

    /// 永続化から最終使用時刻を復元する。
    pub(crate) fn restore_session_last_used(&mut self, peer_key: [u8; 32], used: u64) {
        self.session_last_used.insert(peer_key, used);
        self.use_clock = self.use_clock.max(used);
    }

    pub(crate) fn restore_use_clock(&mut self, clock: u64) {
        self.use_clock = self.use_clock.max(clock);
    }

    /// 未関連付けセッションの数(診断・テスト用)。
    pub fn unassociated_session_count(&self) -> usize {
        self.sessions
            .keys()
            .filter(|k| !self.session_accounts.contains_key(*k))
            .count()
    }

    /// 保留バッファに追加する(重複は無視、上限超過は古いものから押し出す)。
    ///
    /// 保留分はスナップショットに永続化されるので、アプリケーションは
    /// 永続化の後に取得分をすべて受領確認(ack)してよい。これによりノード側に
    /// 復号できないエンベロープ(ごみ・順序逆転)が溜まって取得が詰まらない。
    ///
    /// 保持済みのものは古い側から押し出さない(取得済み・ack 済みのため、
    /// 押し出すと既に受け入れたメッセージが失われる)。満杯なら新しいものを
    /// 保持せず `PendingFull`(一時的: ack せずノードに残す)を返す。
    /// 保持から `PENDING_TTL_SECS` を過ぎたものは期限切れで捨てる。
    pub(crate) fn push_pending(&mut self, blob: &[u8], now: u64) -> ClientResult<()> {
        self.expire_pending(now);
        if self.pending.iter().any(|(_, p)| p == blob) {
            return Ok(());
        }
        let total: usize = self.pending.iter().map(|(_, b)| b.len()).sum();
        if self.pending.len() >= Self::MAX_PENDING
            || total.saturating_add(blob.len()) > Self::MAX_PENDING_BYTES
        {
            return Err(ClientError::PendingFull);
        }
        self.pending.push((now, blob.to_vec()));
        Ok(())
    }

    /// 保留の保持期限(秒)。7 日。順序逆転の正規メッセージは通常、数分〜数時間で
    /// 初期メッセージ等が届いて解消する。ごみが保留を占有し続けないよう短めにする。
    pub(crate) const PENDING_TTL_SECS: u64 = 7 * 24 * 3600;

    fn expire_pending(&mut self, now: u64) {
        for (t, _) in self.pending.iter_mut() {
            // 時刻未記録(旧形式から復元)のものは、ここから期限を数える。
            if *t == 0 {
                *t = now;
            }
        }
        self.pending
            .retain(|(t, _)| now.saturating_sub(*t) < Self::PENDING_TTL_SECS);
    }

    /// 永続化から保留を復元する(上限内のみ)。
    pub(crate) fn restore_pending(&mut self, held_at: u64, blob: &[u8]) -> ClientResult<()> {
        let total: usize = self.pending.iter().map(|(_, b)| b.len()).sum();
        if self.pending.len() >= Self::MAX_PENDING
            || total.saturating_add(blob.len()) > Self::MAX_PENDING_BYTES
        {
            return Err(ClientError::Core(kamelio_core::error::CoreError::MalformedObject(
                "pending over limit",
            )));
        }
        self.pending.push((held_at, blob.to_vec()));
        Ok(())
    }

    /// 保留中の blob(診断・テスト用)。
    #[cfg(test)]
    pub(crate) fn pending_iter(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.pending.iter().map(|(_, b)| b)
    }

    /// 保留中の (保持時刻, blob)(永続化用)。
    pub(crate) fn pending_entries(&self) -> impl Iterator<Item = &(u64, Vec<u8>)> {
        self.pending.iter()
    }

    /// 保留中の件数(診断・テスト用)。
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// blob を受け取って処理する。初期メッセージと通常メッセージを自動判別する。
    ///
    /// セッション未確立で復号できないメッセージは保留し、セッション確立後に
    /// 再試行する(配送の順序変更・逆転への対応、§7.3)。
    ///
    /// 失敗時、`ClientError::is_retryable()` が真のエンベロープはノードで
    /// 受領確認せずに残すこと。それ以外は(保留に保持済みのものを含め)
    /// 永続化後に受領確認してよい。
    pub fn receive(&mut self, blob: &[u8], now: u64) -> ClientResult<Vec<Received>> {
        let mut out = Vec::new();
        // 初期メッセージは "kika" キーを持つ CBOR マップ。
        if let Ok((kika_bytes, inner)) = InitialMessage::unwrap(blob) {
            let first = self.receive_initial(&kika_bytes, &inner, now)?;
            let new_peer = first.peer_key;
            out.push(first);
            // 新しく確立したセッションでだけ保留分を再試行する。保留分は
            // 「どのセッションでも復号できなかった」ものなので、他のセッションで
            // 再試行しても無駄であり、ごみの保留による CPU 増幅になる。
            out.extend(self.drain_pending_for(new_peer, usize::MAX));
        } else {
            match self.try_decrypt(blob) {
                Some(Ok(r)) => {
                    let key = r.peer_key;
                    out.push(r);
                    // 先行しすぎて保留された分(ChainTooFarAhead など)が、この
                    // 受信で間が埋まり復号可能になっている場合がある。同じ
                    // セッションに限り、件数予算つき・ラウンドロビンで再試行する。
                    out.extend(self.drain_pending_for(key, Self::PENDING_RETRY_BUDGET));
                }
                // 復号には成功した(鍵は消費済み)が内容が不正: 保留しても
                // 二度と復号できないので、保留せずにエラーを返す。
                Some(Err(e)) => return Err(e),
                None => {
                    // どのセッションでも復号できない。ラチェットメッセージとして
                    // 形式が正しいものだけ、初期メッセージ未到着の可能性があるので
                    // 保留する(上限つき・永続化対象)。形式不正は破棄。
                    if !Session::is_well_formed_message(blob) {
                        return Err(ClientError::Core(
                            kamelio_core::error::CoreError::MalformedObject("not a message"),
                        ));
                    }
                    // 既知チェーンの処理済み番号への重複配送は保留しない
                    // (at-least-once・複数預け先で日常的に起きる。保留を埋めない)。
                    if self.sessions.values().any(|s| s.is_stale_duplicate(blob)) {
                        return Err(ClientError::DuplicateMessage);
                    }
                    self.push_pending(blob, now)?;
                    return Err(ClientError::UnknownSession);
                }
            }
        }
        Ok(out)
    }

    /// 確立済みセッションでの復号を試みる。
    /// 復号は投機的で失敗時に状態を壊さないため、総当たりでよい
    /// (セッション数は端末数程度で小さい)。
    /// 返り値: `None` = どのセッションでも復号できない、`Some(Ok)` = 受理、
    /// `Some(Err)` = 復号できたが内容が不正(鍵は消費済み)。
    fn try_decrypt(&mut self, blob: &[u8]) -> Option<ClientResult<Received>> {
        let keys: Vec<[u8; 32]> = self.sessions.keys().copied().collect();
        for key in keys {
            if let Some(r) = self.try_decrypt_with(key, blob) {
                return Some(r);
            }
        }
        None
    }

    /// 指定セッションでの復号を試みる。成功したら最終使用時刻を進める。
    fn try_decrypt_with(&mut self, key: [u8; 32], blob: &[u8]) -> Option<ClientResult<Received>> {
        let session = self.sessions.get_mut(&key)?;
        let pt = session.decrypt(blob).ok()?;
        self.touch_session(key);
        Some(self.accept_plaintext(key, &pt))
    }

    /// 通常メッセージの受信後、ラチェット鍵が未知の保留を再試行する件数の上限
    /// (DH 計算を伴うので CPU 増幅対策として制限し、ラウンドロビンで回す)。
    /// 鍵が既知(同じチェーン)の保留は DH なしで判定でき、毎回すべて再試行する。
    const PENDING_RETRY_BUDGET: usize = 8;

    /// 保留メッセージを指定セッションで再試行し、復号できたものを返す。
    ///
    /// 前回の続き(ラウンドロビン)から最大 `budget` 件を試し、進展があれば
    /// 古い側から繰り返す(間を埋めたことで復号可能になった後続も拾う)。
    /// 試行位置は呼び出しをまたいで進むため、ごみが先頭を占めても
    /// すべての保留がいずれ再試行される。復号できたが内容が不正なものは
    /// 二度と復号できないので破棄する。順序(古い順)は保たれる。
    fn drain_pending_for(&mut self, key: [u8; 32], budget: usize) -> Vec<Received> {
        let mut out = Vec::new();
        let mut slots: Vec<Option<(u64, Vec<u8>)>> =
            std::mem::take(&mut self.pending).into_iter().map(Some).collect();
        let len = slots.len();
        if len == 0 {
            return out;
        }
        let mut attempts = 0usize;
        let mut start = self.pending_cursor % len;
        let mut next_cursor = start;
        loop {
            let mut progressed = false;
            for step in 0..len {
                let idx = (start + step) % len;
                let Some((held_at, blob)) = slots[idx].take() else {
                    continue;
                };
                // 同じチェーンの保留(既知のラチェット鍵)は予算外で常に試す。
                let known = self
                    .sessions
                    .get(&key)
                    .is_some_and(|s| s.knows_message_chain(&blob));
                if !known {
                    if attempts >= budget {
                        slots[idx] = Some((held_at, blob));
                        continue;
                    }
                    attempts += 1;
                    next_cursor = (idx + 1) % len;
                }
                match self.try_decrypt_with(key, &blob) {
                    Some(Ok(r)) => {
                        out.push(r);
                        progressed = true;
                    }
                    Some(Err(_)) => {
                        progressed = true; // 消費済みの不正内容は破棄
                    }
                    None => slots[idx] = Some((held_at, blob)),
                }
            }
            if !progressed {
                break;
            }
            start = 0;
        }
        // 試行位置を、詰めた後の添字に変換する(除去された分だけ前にずらす)。
        let removed_before = slots[..next_cursor.min(slots.len())]
            .iter()
            .filter(|s| s.is_none())
            .count();
        self.pending = slots.into_iter().flatten().collect();
        self.pending_cursor = next_cursor.saturating_sub(removed_before);
        out
    }

    /// 初期メッセージの処理。KIKA を再構成してセッションを作る。
    fn receive_initial(
        &mut self,
        kika_bytes: &[u8],
        inner: &[u8],
        _now: u64,
    ) -> ClientResult<Received> {
        let msg = KikaInitialMessage::decode(kika_bytes)?;
        // リプレイ検査: 同一内容の初期メッセージで既存セッションを
        // 初期状態へ巻き戻す攻撃を防ぐ。初期メッセージのハッシュが
        // 既存セッションのものと一致する場合は再インストールを拒否する
        // (ワンタイムプレキーが残っている場合でも機械的に防ぐ)。
        // 異なるハッシュの初期メッセージは新規ハンドシェイク(リキー)なので
        // セッションの置き換えを許可する。
        let initial_hash = kamelio_crypto::hash::sha256(kika_bytes);
        if self
            .session_initials
            .get(&msg.ik_a)
            .is_some_and(|seen| seen.contains(&initial_hash))
            || self.retired_initials_set.contains(&initial_hash)
        {
            return Err(ClientError::SessionReplay);
        }
        let is_new_stranger =
            !self.sessions.contains_key(&msg.ik_a) && !self.session_accounts.contains_key(&msg.ik_a);
        // 指定された OPK を取り出す(ワンタイム、§16.3)。
        // id が指定されているのに無ければ UnknownPrekey で拒否される。
        let opk = msg.opk_id.and_then(|id| self.prekeys.take_opk(id));
        let pqopk = msg.pqopk_id.and_then(|id| self.prekeys.take_pqopk(id));
        let opk_public = opk.as_ref().map(|k| k.public_key().to_bytes());
        let pqopk_ek = pqopk.as_ref().map(|k| k.encapsulation_key().to_bytes());

        let keys = ResponderKeys {
            ik: self.account.device().ikx_secret(),
            spk: &self.prekeys.spk,
            pqspk: &self.prekeys.pqspk,
            opk,
            pqopk,
            pqspk_encapsulation: self.prekeys.pqspk.encapsulation_key().to_bytes(),
            opk_public,
            pqopk_encapsulation: pqopk_ek,
        };
        let blob = InitialMessage::wrap(kika_bytes, inner)?;
        let result = Session::respond(&keys, &blob);
        // ワンタイムプレキーはハンドシェイク成功時にだけ消費する。
        // 失敗(偽造・送信者鍵の差し替え・改ざん)で消費すると、攻撃者が
        // 偽の初期メッセージで OPK を焼き、別の預け先から届く正規の
        // 初期メッセージを復号不能にできる(プレキー焼失)。
        let ResponderKeys { opk, pqopk, .. } = keys;
        let (session, pt, sender_vk) = match result {
            Ok(r) => r,
            Err(e) => {
                if let (Some(id), Some(k)) = (msg.opk_id, opk) {
                    self.prekeys.opks.push((id, k));
                }
                if let (Some(id), Some(k)) = (msg.pqopk_id, pqopk) {
                    self.prekeys.pqopks.push((id, k));
                }
                return Err(e.into());
            }
        };
        let peer_key = msg.ik_a;
        // 既存の検証済み署名鍵と完全一致しない場合(開始側セッションで未設定の None や
        // 別鍵によるリキーを含む)はアカウント関連付けを解除し、端末リスト再検証を要求する。
        let key_changed_or_unverified = self.session_vks.get(&peer_key) != Some(&sender_vk);
        let became_unassociated = if key_changed_or_unverified {
            self.session_accounts.remove(&peer_key).is_some()
        } else {
            false
        };
        // セッションを登録。新規または関連付け解除で未関連付けとなったセッションは
        // 上限つきで、超過時は最古の未関連付けセッションを追い出す。
        if is_new_stranger || became_unassociated {
            // 既存エントリがいったん未関連付けになると自分自身が追い出し対象に
            // なりうるため、新しいセッションを挿入する前に旧エントリを外してから調整する。
            if became_unassociated {
                self.sessions.remove(&peer_key);
            }
            self.evict_unassociated_if_full();
        }
        self.sessions.insert(peer_key, session);
        self.touch_session(peer_key);
        self.record_session_initial(peer_key, initial_hash);
        self.session_vks.insert(peer_key, sender_vk);
        self.accept_plaintext(peer_key, &pt)
    }

    /// 復号済み平文を会話メッセージとして受け入れる。
    fn accept_plaintext(&mut self, peer_key: [u8; 32], plaintext: &[u8]) -> ClientResult<Received> {
        let content = MessageContent::decode(plaintext)?;
        // 会話 ID は送信者が計算したものに依存しない。
        // セッションに紐づくアカウントが分かっていれば検算する。
        let conv = match self.session_accounts.get(&peer_key) {
            Some(peer_account) => conversation_id(&self.account.account_id(), peer_account),
            None => {
                // 初期メッセージ直後など、アカウント未確定の場合は
                // 会話を受信状態に登録しない。msg 内容の信頼性は
                // セッションの認証に由来する。
                return Ok(Received {
                    peer_key,
                    message: ReceivedMessage {
                        content,
                        duplicate: false,
                        gap: false,
                    },
                });
            }
        };
        let rx = self.receivers.entry(conv).or_default();
        let message = rx.accept(content);
        Ok(Received { peer_key, message })
    }

    /// セッション数(デバッグ・テスト用)。
    /// 公開投稿を署名つきで発行する(§19.2)。
    ///
    /// 返り値は配布用のエンベロープ CBOR。投稿は端末連番と直前投稿の
    /// ハッシュに連鎖し、受信側は欠落・巻き戻し・分岐を検出できる(§19.3)。
    pub fn publish_post(
        &mut self,
        content: &str,
        visibility: &str,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        self.publish_post_with_refs(content, visibility, Vec::new(), now)
    }

    /// 参照(添付・返信先など。形式はアプリが決める)つきで公開投稿を発行する。
    /// 参照は署名対象に含まれ、ハッシュ連鎖も通常の投稿と同じく進む。
    pub fn publish_post_with_refs(
        &mut self,
        content: &str,
        visibility: &str,
        refs: Vec<String>,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        self.publish_post_with_refs_and_cw(content, visibility, refs, None, now)
    }

    /// 参照と CW(閲覧注意テキスト)つきで公開投稿を発行する。
    /// `cw` が `Some` の空でない文字列なら body に "cw" キーを載せる。
    pub fn publish_post_with_refs_and_cw(
        &mut self,
        content: &str,
        visibility: &str,
        refs: Vec<String>,
        cw: Option<&str>,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        self.publish_post_with_refs_cw_poll(content, visibility, refs, cw, None, now)
    }

    /// 参照・CW・投票つきで公開投稿を発行する。投票は制約を満たすものだけ。
    #[allow(clippy::too_many_arguments)]
    pub fn publish_post_with_refs_cw_poll(
        &mut self,
        content: &str,
        visibility: &str,
        refs: Vec<String>,
        cw: Option<&str>,
        poll: Option<kamelio_core::objects::Poll>,
        now: u64,
    ) -> ClientResult<Vec<u8>> {
        let mut post = self.feed.build_post(
            self.account.account_id(),
            content.to_string(),
            visibility,
            now,
        );
        post.attachment_refs = refs;
        post.cw = cw.filter(|text| !text.is_empty()).map(str::to_string);
        post.poll = poll;
        let signed =
            kamelio_core::objects::SignedObject::sign(post, self.account.device().signing_key())?;
        let envelope = signed.encode_envelope()?;
        self.feed.commit(&envelope);
        Ok(envelope)
    }

    /// フィード連鎖の現在の連番と最新ハッシュ(CLI 用)。
    pub fn feed_sequence(&self) -> (u64, [u8; 32]) {
        self.feed.export()
    }

    /// フィード連鎖状態の参照(永続化用)。
    pub(crate) fn feed_publisher(&self) -> &FeedPublisher {
        &self.feed
    }

    /// フィード連鎖状態の復元(永続化用)。
    pub(crate) fn restore_feed(&mut self, sequence: u64, last_hash: [u8; 32]) {
        self.feed = FeedPublisher::import(self.account.device().device_id(), sequence, last_hash);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// 相手アカウントをセッションに関連付ける。
    /// 端末リスト検証(§17)を行ったうえで呼び出すこと。
    pub fn associate_session_account(&mut self, peer_key: [u8; 32], account: AccountId) {
        self.session_accounts.insert(peer_key, account);
    }

    // --- 永続化サポート(snapshot モジュール用)---

    pub(crate) fn from_parts(
        account: Account,
        prekeys: PrekeySecrets,
        spk_id: u32,
        pqspk_id: u32,
    ) -> Self {
        let device_id = account.device().device_id();
        Client {
            feed: FeedPublisher::new(device_id),
            own_mod_list: ModList::empty(),
            account,
            prekeys,
            spk_id,
            pqspk_id,
            sessions: HashMap::new(),
            session_initials: HashMap::new(),
            session_vks: HashMap::new(),
            session_accounts: HashMap::new(),
            session_last_used: HashMap::new(),
            use_clock: 0,
            retired_initials: std::collections::VecDeque::new(),
            retired_initials_set: std::collections::HashSet::new(),
            group_tombstones: HashMap::new(),
            group_tombstone_order: std::collections::VecDeque::new(),
            left_group_tombstones: HashMap::new(),
            left_group_tombstone_order: std::collections::VecDeque::new(),
            profile_version: 0,
            pending_cursor: 0,
            groups: HashMap::new(),
            unassociated_groups: HashMap::new(),
            follows: crate::social::FollowList::default(),
            gate: crate::social::VersionGate::default(),
            send_seqs: HashMap::new(),
            receivers: HashMap::new(),
            pending: Vec::new(),
        }
    }

    pub(crate) fn prekeys(&self) -> &PrekeySecrets {
        &self.prekeys
    }
    pub(crate) fn spk_id(&self) -> u32 {
        self.spk_id
    }
    pub(crate) fn pqspk_id(&self) -> u32 {
        self.pqspk_id
    }
    pub(crate) fn sessions_iter(&self) -> impl Iterator<Item = (&[u8; 32], &Session)> {
        self.sessions.iter()
    }
    pub(crate) fn session_account(&self, peer_key: &[u8; 32]) -> Option<AccountId> {
        self.session_accounts.get(peer_key).copied()
    }

    /// セッションに関連付けられた相手のアカウント(§16)。
    ///
    /// 開始側は確立時に自分で選んだ相手、応答側は端末リスト検証後に
    /// 関連付けられたアカウント。ブロック判定や帰属に使える。
    pub fn session_peer_account(&self, peer_key: &[u8; 32]) -> Option<AccountId> {
        self.session_account(peer_key)
    }
    pub(crate) fn send_seqs_iter(&self) -> impl Iterator<Item = (&ConversationId, &u64)> {
        self.send_seqs.iter()
    }
    pub(crate) fn receivers_iter(
        &self,
    ) -> impl Iterator<Item = (&ConversationId, &ConversationReceiver)> {
        self.receivers.iter()
    }
    pub(crate) fn insert_session(&mut self, peer_key: [u8; 32], session: Session) {
        self.sessions.insert(peer_key, session);
    }
    /// ピアごとに保持する初期メッセージハッシュの上限。
    pub(crate) const MAX_INITIALS_PER_PEER: usize = 64;

    /// 処理済み初期メッセージのハッシュを履歴に追加する(古いものから押し出す)。
    pub(crate) fn record_session_initial(&mut self, peer_key: [u8; 32], initial_hash: [u8; 32]) {
        let seen = self.session_initials.entry(peer_key).or_default();
        if seen.contains(&initial_hash) {
            return;
        }
        let evicted = if seen.len() >= Self::MAX_INITIALS_PER_PEER {
            Some(seen.remove(0))
        } else {
            None
        };
        seen.push(initial_hash);
        // 押し出した記録はリプレイ防止のため退避履歴へ移す。
        if let Some(old) = evicted {
            self.retire_initial(old);
        }
    }
    pub(crate) fn session_initials_of(&self, peer_key: &[u8; 32]) -> &[[u8; 32]] {
        self.session_initials
            .get(peer_key)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }
    pub(crate) fn insert_session_vk(&mut self, peer_key: [u8; 32], vk: Vec<u8>) {
        self.session_vks.insert(peer_key, vk);
    }

    /// セッション相手の端末検証鍵(KIKA で検証済みのもの)。
    /// レスポンダとして確立したセッションでのみ利用可能。
    pub fn session_peer_vk(&self, peer_key: &[u8; 32]) -> Option<Vec<u8>> {
        self.session_vks.get(peer_key).cloned()
    }
    pub(crate) fn insert_send_seq(&mut self, conv: ConversationId, seq: u64) {
        self.send_seqs.insert(conv, seq);
    }
    pub(crate) fn insert_receiver(&mut self, conv: ConversationId, rx: ConversationReceiver) {
        self.receivers.insert(conv, rx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kamelio_core::account::Account;

    fn make_client_pair() -> (Client, Client) {
        let a = Account::create(1000).unwrap();
        let b = Account::create(1000).unwrap();
        (Client::new(a.account, 5, 5), Client::new(b.account, 5, 5))
    }

    fn peer_of(client: &Client) -> PeerDevice {
        let bundle = client.issue_bundle(1, 1000, 99999).unwrap();
        PeerDevice {
            account: client.account().account_id(),
            device_id: client.account().device().device_id(),
            ikx_public: client.account.device().ikx_secret().public_key(),
            bundle,
        }
    }

    #[test]
    fn end_to_end_conversation() {
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        // バンドル検証(§16.2)は送信前に行う。
        bob_peer
            .bundle
            .verify(&bob.account().device().verifying_key(), 1500)
            .unwrap();

        // Alice → Bob: 初回メッセージ。
        let blob = alice.send_text(&bob_peer, "こんにちは", 1500).unwrap();
        let events = bob.receive(&blob, 1500).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].message.content.body, "こんにちは");
        assert!(!events[0].message.duplicate);

        // セッションのアカウントを関連付け(端末リスト検証後、という位置づけ)。
        let alice_account = alice.account().account_id();
        let peer_key = events[0].peer_key;
        bob.associate_session_account(peer_key, alice_account);

        // Bob → Alice: 返信。
        let alice_peer = peer_of(&alice);
        let reply = bob.send_text(&alice_peer, "やあ", 1501).unwrap();
        // ただし alice_peer は新規バンドルなので別セッションになる。
        // 実際は bob は alice との既存セッションを使うべきだが、
        // このテストでは双方向の確立を個別に確認する。
        let events = alice.receive(&reply, 1501).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].message.content.body, "やあ");
    }

    #[test]
    fn dedupe_across_destinations() {
        // §7.2: 複数預け先に送った同じ blob が両方から届いても一度だけ処理する。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let blob = alice.send_text(&bob_peer, "重複テスト", 1500).unwrap();
        let first = bob.receive(&blob, 1500).unwrap();
        assert!(!first[0].message.duplicate);
        // 同じ blob が別預け先から届く。セッション側で既に鍵消費済みなので
        // 復号自体が失敗する(重複検出はセッション層の一意性が保証)。
        assert!(bob.receive(&blob, 1500).is_err());
    }

    #[test]
    fn multi_message_ordering() {
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let b1 = alice.send_text(&bob_peer, "one", 1500).unwrap();
        let b2 = alice.send_text(&bob_peer, "two", 1500).unwrap();
        let b3 = alice.send_text(&bob_peer, "three", 1500).unwrap();

        // 初回メッセージより後続が先に届くと保留される(§7.3 の順序逆転)。
        assert!(bob.receive(&b3, 1500).is_err());
        // 初回メッセージの到着でセッションが確立し、保留分も一緒に復号される。
        let events = bob.receive(&b1, 1500).unwrap();
        let bodies: Vec<&str> = events.iter().map(|e| e.message.content.body.as_str()).collect();
        assert!(bodies.contains(&"one"));
        assert!(bodies.contains(&"three"));

        // 残りも届く。
        let e2 = bob.receive(&b2, 1500).unwrap();
        assert_eq!(e2[0].message.content.body, "two");
    }

    #[test]
    fn unknown_session_rejected() {
        let (alice, mut bob) = make_client_pair();
        let carol = Account::create(1000).unwrap();
        let mut carol_client = Client::new(carol.account, 5, 5);
        let bob_peer = peer_of(&bob);
        // carol の鍵で暗号化したメッセージは bob のセッションでは復号できない。
        let blob = carol_client.send_text(&bob_peer, "wrong recipient", 1500).unwrap();
        // ただしこれは有効な初期メッセージなので bob は受け入れる
        // (受信者のプレキー宛てなので)。ここでは既存セッションへの
        // なりすましではないことを確認するにとどめる。
        let result = bob.receive(&blob, 1500);
        // carol は正規の手順を踏んでいるので受理される。body は読める。
        assert!(result.is_ok());
        let _ = alice;
    }

    #[test]
    fn replayed_initial_message_does_not_roll_back_session() {
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        bob_peer
            .bundle
            .verify(&bob.account().device().verifying_key(), 1500)
            .unwrap();
        // Alice -> Bob: 初期メッセージつき送信。
        let blob = alice.send_text(&bob_peer, "first", 1000).unwrap();
        let received = bob.receive(&blob, 1000).unwrap();
        assert_eq!(received.len(), 1);

        // 攻撃者(配送経路の観測者)が初期メッセージを再送する。
        // セッションが初期状態に巻き戻るとメッセージ鍵が再利用されるため、
        // これは拒否されなければならない。
        let replay = bob.receive(&blob, 1001);
        assert!(
            matches!(replay, Err(ClientError::SessionReplay)),
            "replay must be rejected: {replay:?}"
        );

        // セッションが巻き戻っていないこと: 後続メッセージを正常に往復できる。
        let blob2 = alice.send_text(&bob_peer, "second", 1002).unwrap();
        let received2 = bob.receive(&blob2, 1002).unwrap();
        assert_eq!(received2.len(), 1);
    }

    #[test]
    fn forged_initial_does_not_burn_prekeys_or_bind_attacker_key() {
        // 経路上の攻撃者が送信端末鍵を差し替えた初期メッセージを先に届ける。
        // 応答側は拒否し、OPK を消費せず、後から届く正規の初期メッセージで
        // 正しい送信者鍵が束縛される(UKS + プレキー焼失の回帰テスト)。
        use kamelio_session::kika::Transcript;
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let opks_before = bob.prekeys.remaining();
        let blob = alice.send_text(&bob_peer, "hello", 1000).unwrap();

        let mallory = kamelio_core::hybrid::HybridSigningKey::generate();
        let (kika_bytes, inner) = InitialMessage::unwrap(&blob).unwrap();
        let mut msg = KikaInitialMessage::decode(&kika_bytes).unwrap();
        let mallory_vk = mallory.verifying_key().to_bytes();
        let th = Transcript {
            ik_a: msg.ik_a,
            ik_b: bob.identity_key_public(),
            ek_a: msg.ek_a,
            spk_id: msg.spk_id,
            spk_pub: bob_peer.bundle.spk_public,
            pqspk_id: msg.pqspk_id,
            pqspk_ek: bob_peer.bundle.pqspk_encapsulation.clone(),
            opk: bob_peer.bundle.opks.first().map(|(id, pk)| (*id, *pk)),
            pqopk: bob_peer.bundle.pqopks.first().map(|(id, ek)| (*id, ek.clone())),
            pqspk_ct: msg.pqspk_ct.clone(),
            pqopk_ct: msg.pqopk_ct.clone(),
            sender_vk: mallory_vk.clone(),
        }
        .hash()
        .unwrap();
        msg.sender_signature = mallory
            .sign("kamelio-kika-transcript-v1", &th)
            .unwrap()
            .to_bytes();
        msg.sender_verify_key = mallory_vk;
        let forged = InitialMessage::wrap(&msg.encode().unwrap(), &inner).unwrap();

        assert!(bob.receive(&forged, 1000).is_err(), "forged initial must be rejected");
        assert_eq!(bob.session_count(), 0);
        assert_eq!(bob.prekeys.remaining(), opks_before, "OPKs must not be burned");

        let events = bob.receive(&blob, 1000).unwrap();
        assert_eq!(events[0].message.content.body, "hello");
        let peer_key = events[0].peer_key;
        assert_eq!(
            bob.session_peer_vk(&peer_key).unwrap(),
            alice.account().device().verifying_key().to_bytes(),
            "the genuine sender key must be bound"
        );
        // 正規の初期メッセージでは OPK が消費される。
        assert_ne!(bob.prekeys.remaining(), opks_before);
    }

    #[test]
    fn replay_of_superseded_initial_after_rekey_rejected() {
        // A-1 の変種: 正当なリキー(M1→M2)の後に古い M1 を再送されると、
        // 最新ハッシュだけの照合では素通りし、セッションが S1 の初期状態へ
        // 巻き戻っていた(OPK なしの初期メッセージで成立)。
        let na = Account::create(1000).unwrap();
        let entropy = na.recovery_phrase.to_entropy().unwrap();
        let alice1 = Client::new(na.account, 5, 5);
        // 同じ身元の別インスタンス(再インストール相当)。
        let snap = alice1.export_state(&entropy).unwrap();
        let (mut alice2, _) = Client::import_state(&snap).unwrap();
        let mut alice1 = alice1;
        let b = Account::create(1000).unwrap();
        let mut bob = Client::new(b.account, 5, 5);
        let mut bob_peer = peer_of(&bob);
        // OPK なしのバンドル(OPK 枯渇後の状態)。
        bob_peer.bundle.opks.clear();
        bob_peer.bundle.pqopks.clear();

        let m1 = alice1.send_text(&bob_peer, "first", 1000).unwrap();
        bob.receive(&m1, 1000).unwrap();
        let m2 = alice2.send_text(&bob_peer, "rekeyed", 1001).unwrap();
        bob.receive(&m2, 1001).unwrap();
        // 攻撃者が古い M1 を再送する。
        assert!(
            matches!(bob.receive(&m1, 1002), Err(ClientError::SessionReplay)),
            "superseded initial message must be rejected"
        );
        // セッションは S2 のまま: alice2 の後続メッセージが届く。
        let m3 = alice2.send_text(&bob_peer, "still S2", 1003).unwrap();
        let ev = bob.receive(&m3, 1003).unwrap();
        assert_eq!(ev[0].message.content.body, "still S2");
        // スナップショット経由でも履歴は保たれる。
        let bob_snap = bob.export_state(&b.recovery_phrase.to_entropy().unwrap()).unwrap();
        let (mut bob_restored, _) = Client::import_state(&bob_snap).unwrap();
        assert!(matches!(
            bob_restored.receive(&m1, 1004),
            Err(ClientError::SessionReplay)
        ));
        assert!(matches!(
            bob_restored.receive(&m2, 1004),
            Err(ClientError::SessionReplay)
        ));
    }

    #[test]
    fn initial_history_is_bounded_per_peer() {
        let (_alice, mut bob) = make_client_pair();
        let peer = [7u8; 32];
        for i in 0..(Client::MAX_INITIALS_PER_PEER as u32 + 10) {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_be_bytes());
            bob.record_session_initial(peer, h);
        }
        assert_eq!(bob.session_initials_of(&peer).len(), Client::MAX_INITIALS_PER_PEER);
    }

    #[test]
    fn pending_buffer_is_bounded_and_never_evicts_held_entries() {
        // 保持済みの保留は押し出さない(ack 済みの唯一のコピー)。満杯なら
        // 新しいものを保持せず PendingFull(一時的: ノードに残す)を返す。
        let (_a, mut bob) = make_client_pair();
        let first = 0u32.to_be_bytes();
        for i in 0..(Client::MAX_PENDING as u32) {
            bob.push_pending(&i.to_be_bytes(), 1000).unwrap();
        }
        let r = bob.push_pending(b"one more", 1000);
        assert!(matches!(r, Err(ClientError::PendingFull)));
        assert!(r.unwrap_err().is_retryable());
        assert!(bob.pending_iter().any(|b| b[..] == first[..]), "oldest kept");
        // 重複は成功扱いで追加しない。
        assert!(bob.push_pending(&first, 1000).is_ok());
        assert_eq!(bob.pending_count(), Client::MAX_PENDING);
        // バイト上限。
        let (_a2, mut bob2) = make_client_pair();
        let big = vec![1u8; Client::MAX_PENDING_BYTES / 2 + 1];
        bob2.push_pending(&big, 1000).unwrap();
        let mut big2 = big.clone();
        big2[0] = 2;
        assert!(matches!(bob2.push_pending(&big2, 1000), Err(ClientError::PendingFull)));
        // 期限(ノードの保管期限と同じ)を過ぎたものは捨てられ、空きができる。
        let later = 1000 + Client::PENDING_TTL_SECS;
        assert!(bob2.push_pending(&big2, later).is_ok());
        assert_eq!(bob2.pending_count(), 1);
    }

    #[test]
    fn malformed_blob_is_not_held() {
        let (_a, mut bob) = make_client_pair();
        let r = bob.receive(&[0x55u8; 64], 1000);
        assert!(r.is_err());
        assert_eq!(bob.pending_count(), 0);
    }

    #[test]
    fn pending_survives_snapshot_so_envelopes_can_be_acked() {
        // 後続メッセージが初期メッセージより先に届き保留される。保留分は
        // スナップショットに入るので、アプリはノードで ack してよい。
        let (mut alice, _) = make_client_pair();
        let nb = Account::create(1000).unwrap();
        let entropy = nb.recovery_phrase.to_entropy().unwrap();
        let mut bob = Client::new(nb.account, 5, 5);
        let bob_peer = peer_of(&bob);
        let b1 = alice.send_text(&bob_peer, "one", 1000).unwrap();
        let b2 = alice.send_text(&bob_peer, "two", 1000).unwrap();
        assert!(bob.receive(&b2, 1000).is_err());
        assert_eq!(bob.pending_count(), 1);
        let snap = bob.export_state(&entropy).unwrap();
        let (mut restored, _) = Client::import_state(&snap).unwrap();
        assert_eq!(restored.pending_count(), 1);
        let events = restored.receive(&b1, 1001).unwrap();
        let bodies: Vec<&str> = events.iter().map(|e| e.message.content.body.as_str()).collect();
        assert!(bodies.contains(&"one") && bodies.contains(&"two"), "{bodies:?}");
        assert_eq!(restored.pending_count(), 0);
    }

    #[test]
    fn snapshot_with_full_pending_and_sessions_still_loads() {
        // 回帰テスト: 復号できないごみ(1 MiB 級)で保留バッファを満杯にし、
        // 未関連付けセッションも上限まで作っても、スナップショットは読み戻せる
        // (以前は 4 MiB の CBOR 既定上限を超えて Vault が開けなくなった)。
        let na = Account::create(1000).unwrap();
        let entropy = na.recovery_phrase.to_entropy().unwrap();
        let mut bob = Client::new(na.account, 2, 2);
        for i in 0..8u8 {
            let mut junk = vec![i; Client::MAX_PENDING_BYTES / 4];
            junk[1] = 0xee;
            let _ = bob.push_pending(&junk, 1000);
        }
        let pending_bytes: usize = bob.pending_iter().map(Vec::len).sum();
        assert!(pending_bytes <= Client::MAX_PENDING_BYTES);
        for i in 0..Client::MAX_UNASSOCIATED_SESSIONS {
            let mut stranger = Client::new(Account::create(1000).unwrap().account, 1, 1);
            let b = stranger.send_text(&peer_of(&bob), &format!("s{i}"), 1000).unwrap();
            let _ = bob.receive(&b, 1000);
        }
        let snap = bob.export_state(&entropy).unwrap();
        assert!(snap.len() <= crate::snapshot::MAX_SNAPSHOT_LEN);
        let (restored, _) = Client::import_state(&snap).expect("snapshot must load back");
        assert_eq!(restored.pending_count(), bob.pending_count());
        assert_eq!(restored.session_count(), bob.session_count());
    }

    #[test]
    fn far_ahead_pending_is_retried_after_gap_fills() {
        // 先行しすぎ(MAX_SKIP 超)で保留されたメッセージが、間を埋める受信の
        // 後に復号される。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let first = alice.send_text(&bob_peer, "start", 1000).unwrap();
        bob.receive(&first, 1000).unwrap();
        let mut msgs = Vec::new();
        for i in 0..(kamelio_session::ratchet::MAX_SKIP as usize + 10) {
            msgs.push(alice.send_text(&bob_peer, &format!("m{i}"), 1000).unwrap());
        }
        let last = msgs.pop().unwrap();
        assert!(bob.receive(&last, 1000).is_err(), "too far ahead -> pending");
        assert_eq!(bob.pending_count(), 1);
        // 中間の 1 通で受信チェーンが進み、保留分が射程に入る。
        let mid = msgs.remove(20);
        let ev = bob.receive(&mid, 1000).unwrap();
        let bodies: Vec<String> = ev.iter().map(|e| e.message.content.body.clone()).collect();
        let last_body = format!("m{}", kamelio_session::ratchet::MAX_SKIP as usize + 9);
        assert!(bodies.contains(&last_body), "{bodies:?}");
        assert_eq!(bob.pending_count(), 0);
    }

    #[test]
    fn snapshot_degrades_best_effort_state_instead_of_failing() {
        // ベストエフォートの重複検出記録(seen)が会話数に応じて膨らんでも、
        // エクスポートは古い記録を削って上限内に収め、失敗しない。
        let na = Account::create(1000).unwrap();
        let entropy = na.recovery_phrase.to_entropy().unwrap();
        let mut c = Client::new(na.account, 1, 1);
        let per_conv = 4096usize;
        let convs = (crate::snapshot::MAX_SNAPSHOT_LEN / (per_conv * 34)) + 8;
        for ci in 0..convs as u32 {
            let mut conv = [0u8; 32];
            conv[..4].copy_from_slice(&ci.to_be_bytes());
            let seen: Vec<[u8; 32]> = (0..per_conv as u32)
                .map(|i| {
                    let mut id = [0u8; 32];
                    id[..4].copy_from_slice(&ci.to_be_bytes());
                    id[4..8].copy_from_slice(&i.to_be_bytes());
                    id
                })
                .collect();
            c.insert_receiver(conv, ConversationReceiver::import(0, seen, vec![]));
        }
        let snap = c.export_state(&entropy).expect("export must degrade, not fail");
        assert!(snap.len() <= crate::snapshot::MAX_SNAPSHOT_LEN);
        let (restored, _) = Client::import_state(&snap).unwrap();
        assert_eq!(restored.receivers_iter().count(), convs);
    }

    #[test]
    fn max_groups_with_full_rosters_fit_snapshot_budget() {
        // 招待で参加できるグループ数・名簿サイズの上限まで埋めても、
        // スナップショットは予算内に収まり読み戻せる。
        let na = Account::create(1000).unwrap();
        let entropy = na.recovery_phrase.to_entropy().unwrap();
        let mut c = Client::new(na.account, 1, 1);
        for _ in 0..Client::MAX_GROUPS {
            let gid = c.create_group();
            for _ in 1..kamelio_group::MAX_GROUP_MEMBERS {
                let other = Account::create(1000).unwrap().account;
                c.group_add_member(
                    &gid,
                    kamelio_group::MemberEntry {
                        account: other.account_id(),
                        device: other.device().device_id(),
                        device_vk: other.device().verifying_key().to_bytes(),
                    },
                )
                .unwrap();
            }
        }
        let snap = c.export_state(&entropy).unwrap();
        assert!(
            snap.len() < crate::snapshot::MAX_SNAPSHOT_LEN / 2,
            "groups at cap use {} bytes",
            snap.len()
        );
        let (restored, _) = Client::import_state(&snap).unwrap();
        assert_eq!(restored.groups.len(), Client::MAX_GROUPS);
    }

    #[test]
    fn duplicate_deliveries_are_not_held() {
        // 複数預け先・再送による重複(現チェーン・過去チェーン)は保留に入れない。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let alice_peer = {
            let mut p = peer_of(&alice);
            p.ikx_public = kamelio_crypto::x25519::X25519PublicKey::from_bytes(
                alice.identity_key_public(),
            );
            p
        };
        let m0 = alice.send_text(&bob_peer, "m0", 1000).unwrap();
        bob.receive(&m0, 1000).unwrap();
        let m1 = alice.send_text(&bob_peer, "m1", 1000).unwrap();
        bob.receive(&m1, 1000).unwrap();
        // 現チェーンの重複。
        assert!(matches!(bob.receive(&m1, 1000), Err(ClientError::DuplicateMessage)));
        // ラチェットを進めて m1 を過去チェーンにする。
        let r = bob.send_text(&alice_peer, "reply", 1001).unwrap();
        alice.receive(&r, 1001).unwrap();
        let m2 = alice.send_text(&bob_peer, "m2", 1002).unwrap();
        bob.receive(&m2, 1002).unwrap();
        assert!(matches!(bob.receive(&m1, 1003), Err(ClientError::DuplicateMessage)));
        assert_eq!(bob.pending_count(), 0);
    }

    #[test]
    fn evicted_initial_history_is_retired() {
        let (_a, mut bob) = make_client_pair();
        let peer = [7u8; 32];
        let first = [1u8; 32];
        bob.record_session_initial(peer, first);
        for i in 0..(Client::MAX_INITIALS_PER_PEER as u32) {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&(i + 10).to_be_bytes());
            bob.record_session_initial(peer, h);
        }
        assert!(!bob.session_initials_of(&peer).contains(&first));
        assert!(bob.retired_initials_set.contains(&first));
    }

    #[test]
    fn replay_after_eviction_is_rejected() {
        // 追い出されたセッションの初期メッセージを再送しても作り直されない。
        let (mut alice, mut bob) = make_client_pair();
        let mut bob_peer = peer_of(&bob);
        bob_peer.bundle.opks.clear();
        bob_peer.bundle.pqopks.clear();
        let m1 = alice.send_text(&bob_peer, "first", 1000).unwrap();
        bob.receive(&m1, 1000).unwrap();
        for i in 0..(Client::MAX_UNASSOCIATED_SESSIONS + 2) {
            let mut s = Client::new(Account::create(1000).unwrap().account, 1, 1);
            let b = s.send_text(&peer_of(&bob), &format!("s{i}"), 1000).unwrap();
            bob.receive(&b, 1000).unwrap();
        }
        assert!(matches!(bob.receive(&m1, 1001), Err(ClientError::SessionReplay)));
    }

    #[test]
    fn reply_with_mismatched_device_is_rejected() {
        // 被害者の ikx と別端末 ID を組み合わせた PeerDevice では関連付けない。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let blob = alice.send_text(&bob_peer, "hi", 1000).unwrap();
        let key = bob.receive(&blob, 1000).unwrap()[0].peer_key;
        let mallory = Client::new(Account::create(1000).unwrap().account, 1, 1);
        let mut forged = peer_of(&mallory);
        forged.ikx_public = kamelio_crypto::x25519::X25519PublicKey::from_bytes(key);
        assert!(matches!(
            bob.send_text(&forged, "x", 1001),
            Err(ClientError::ConversationMismatch)
        ));
        assert_eq!(bob.unassociated_session_count(), 1, "must not associate");
    }

    #[test]
    fn invalid_content_is_not_buffered() {
        // 復号できたが内容が不正なメッセージは保留に入れない(鍵は消費済み)。
        let na = Account::create(1000).unwrap();
        let mut alice = Client::new(na.account, 2, 2);
        let mut bob = Client::new(Account::create(1000).unwrap().account, 2, 2);
        let bob_peer = peer_of(&bob);
        let first = alice.send_text(&bob_peer, "hi", 1000).unwrap();
        bob.receive(&first, 1000).unwrap();
        let key = bob_peer.ikx_public.to_bytes();
        let bad = alice.sessions.get_mut(&key).unwrap().encrypt(b"not cbor").unwrap();
        assert!(bob.receive(&bad, 1000).is_err());
        assert_eq!(bob.pending_count(), 0);
    }

    #[test]
    fn junk_cannot_starve_pending_retry() {
        // ごみが保留の多数を占めても、古い正規の保留はいずれ再試行される。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let first = alice.send_text(&bob_peer, "start", 1000).unwrap();
        bob.receive(&first, 1000).unwrap();
        let mut msgs = Vec::new();
        for i in 0..(kamelio_session::ratchet::MAX_SKIP as usize + 10) {
            msgs.push(alice.send_text(&bob_peer, &format!("m{i}"), 1000).unwrap());
        }
        let last = msgs.pop().unwrap();
        assert!(bob.receive(&last, 1000).is_err());
        for i in 0..100u32 {
            // 形式は正しいが復号できないごみ(ランダムなラチェット鍵)。
            let mut dh = [0u8; 32];
            dh[..4].copy_from_slice(&i.to_be_bytes());
            let h = kamelio_session::ratchet::RatchetHeader { dh, pn: 0, n: 0 }.encode().unwrap();
            let junk = kamelio_session::ratchet::encode_message(&h, &[0u8; 32]).unwrap();
            let _ = bob.receive(&junk, 1000);
        }
        let last_body = format!("m{}", kamelio_session::ratchet::MAX_SKIP as usize + 9);
        let mut got = false;
        for m in msgs.iter().skip(20).take(10) {
            for e in bob.receive(m, 1000).unwrap() {
                if e.message.content.body == last_body {
                    got = true;
                }
            }
        }
        assert!(got, "old pending must eventually be retried");
    }

    #[test]
    fn reply_associates_responder_session_and_protects_it() {
        // 応答側で受けたセッションも、返信(検証済み PeerDevice での送信)で
        // アカウントに関連付けられ、未関連付け上限の追い出し対象から外れる。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let blob = alice.send_text(&bob_peer, "hi", 1000).unwrap();
        let key = bob.receive(&blob, 1000).unwrap()[0].peer_key;
        assert_eq!(bob.unassociated_session_count(), 1);
        let mut alice_peer = peer_of(&alice);
        // 既存セッションで返信する(返信は既存セッションを使う)。
        alice_peer.ikx_public = kamelio_crypto::x25519::X25519PublicKey::from_bytes(key);
        let reply = bob.send_text(&alice_peer, "hello back", 1001).unwrap();
        assert_eq!(bob.unassociated_session_count(), 0);
        assert_eq!(alice.receive(&reply, 1001).unwrap()[0].message.content.body, "hello back");
        for i in 0..(Client::MAX_UNASSOCIATED_SESSIONS + 3) {
            let mut stranger = Client::new(Account::create(1000).unwrap().account, 1, 1);
            let b = stranger.send_text(&peer_of(&bob), &format!("spam {i}"), 1000).unwrap();
            bob.receive(&b, 1000).unwrap();
        }
        let m = alice.send_text(&bob_peer, "still talking", 1002).unwrap();
        assert_eq!(bob.receive(&m, 1002).unwrap()[0].message.content.body, "still talking");
        // 別アカウントとして同じ ikx に送ろうとすると取り違えとして拒否。
        let mut wrong = alice_peer.clone();
        wrong.account = [0xAB; 32];
        assert!(matches!(
            bob.send_text(&wrong, "x", 1003),
            Err(ClientError::ConversationMismatch)
        ));
    }

    #[test]
    fn active_unassociated_session_survives_lru_eviction() {
        // 未関連付けでも、直近に使われている会話は追い出されにくい(LRU)。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let first = alice.send_text(&bob_peer, "hi", 1000).unwrap();
        bob.receive(&first, 1000).unwrap();
        for i in 0..(Client::MAX_UNASSOCIATED_SESSIONS * 2) {
            // 攻撃者のハンドシェイクの合間に正規の相手がメッセージを送り続ける。
            let mut stranger = Client::new(Account::create(1000).unwrap().account, 1, 1);
            let b = stranger.send_text(&peer_of(&bob), &format!("spam {i}"), 1000).unwrap();
            bob.receive(&b, 1000).unwrap();
            let m = alice.send_text(&bob_peer, &format!("msg {i}"), 1000).unwrap();
            assert_eq!(
                bob.receive(&m, 1000).unwrap()[0].message.content.body,
                format!("msg {i}")
            );
        }
    }

    #[test]
    fn unassociated_sessions_are_capped() {
        // 公開バンドルさえあれば誰でもセッションを作れる。未関連付けの
        // セッションは上限で抑えられ、関連付け済みのものは追い出されない。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let blob = alice.send_text(&bob_peer, "friend", 1000).unwrap();
        let ev = bob.receive(&blob, 1000).unwrap();
        let friend_key = ev[0].peer_key;
        bob.associate_session_account(friend_key, alice.account().account_id());
        for i in 0..(Client::MAX_UNASSOCIATED_SESSIONS + 5) {
            let mut stranger = Client::new(Account::create(1000).unwrap().account, 1, 1);
            let b = stranger.send_text(&peer_of(&bob), &format!("spam {i}"), 1000).unwrap();
            bob.receive(&b, 1000).unwrap();
        }
        assert_eq!(bob.unassociated_session_count(), Client::MAX_UNASSOCIATED_SESSIONS);
        assert!(bob.session_peer_vk(&friend_key).is_some(), "associated session kept");
        // 友人とのセッションは引き続き使える。
        let m = alice.send_text(&bob_peer, "still here", 1001).unwrap();
        assert_eq!(bob.receive(&m, 1001).unwrap()[0].message.content.body, "still here");
    }

    #[test]
    fn fresh_rekey_replaces_session() {
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        bob_peer
            .bundle
            .verify(&bob.account().device().verifying_key(), 1500)
            .unwrap();
        let blob = alice.send_text(&bob_peer, "first", 1000).unwrap();
        bob.receive(&blob, 1000).unwrap();

        // 新規ハンドシェイク(異なる初期メッセージ)はリプレイではなく
        // リキーなので、セッションの置き換えとして受理される。
        // (端末の再インストール等の正当な回復経路)
        let alice_peer = peer_of(&alice);
        alice_peer
            .bundle
            .verify(&alice.account().device().verifying_key(), 1500)
            .unwrap();
        let rekey = bob.send_text(&alice_peer, "rekey", 1001).unwrap();
        let r = alice.receive(&rekey, 1001).unwrap();
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn high_epoch_tombstones_cannot_wedge_eviction() {
        let (_a, mut bob) = make_client_pair();
        let victim_creator = [0xBBu8; 32];
        // 複数の異なる攻撃者作成者が epoch = u64::MAX の墓標で上限まで埋める。
        for i in 0..Client::MAX_GROUP_TOMBSTONES {
            let mut gid = [0u8; 32];
            gid[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut attacker = [0xAAu8; 32];
            attacker[..8].copy_from_slice(&((i / 16) as u64).to_be_bytes());
            bob.add_group_tombstone(gid, attacker, u64::MAX);
        }
        // 新しい低エポック墓標を追加 -> 最古の i=0 が FIFO で追い出され、新墓標は残る。
        let user_gid = [0xFFu8; 32];
        bob.add_group_tombstone(user_gid, victim_creator, 0);
        assert!(bob.group_tombstones.contains_key(&user_gid));
        assert!(!bob.group_tombstones.contains_key(&[0u8; 32]));
        // さらに高エポック墓標が来ても直近の低エポック墓標は追い出されない。
        let another_gid = [0xEEu8; 32];
        bob.add_group_tombstone(another_gid, [0xCCu8; 32], u64::MAX);
        assert!(bob.group_tombstones.contains_key(&user_gid));
        assert_eq!(bob.group_tombstones.len(), Client::MAX_GROUP_TOMBSTONES);
    }

    #[test]
    fn initiator_session_rekey_with_unverified_vk_clears_account_association() {
        // 開始側セッション(session_vks 未設定、session_accounts 設定済み)に対して
        // 同じ ik_a から KIKA リキーが届いた場合、未検証の sender_vk にアカウントが
        // 自動束縛されないよう session_accounts が解除されること。
        let (mut alice, mut bob) = make_client_pair();
        let bob_peer = peer_of(&bob);
        let _m1 = alice.send_text(&bob_peer, "init", 1000).unwrap();
        let bob_ik = bob.identity_key_public();

        assert!(alice.session_account(&bob_ik).is_some());

        // bob 側(未確立なので KIKA 初期メッセージを送信)からリキーが届く。
        // alice は bob の検証鍵を session_vks に持っていないため、
        // 受信後は未関連付けになり、端末リストでの再検証が必要になる。
        let alice_peer = peer_of(&alice);
        let rekey = bob.send_text(&alice_peer, "rekey", 1001).unwrap();
        alice.receive(&rekey, 1001).unwrap();
        assert!(
            alice.session_account(&bob_ik).is_none(),
            "rekey with unverified sender_vk must clear account association"
        );
    }
}

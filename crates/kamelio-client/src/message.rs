//! DM メッセージ内容形式と会話状態(概要書 §7.3 / §19)。
//!
//! セッション層が暗号化する平文の中身。会話ごとのメッセージ識別子と
//! 送信シーケンスによって、欠落・重複・順序変更を検出する(§7.3)。

use kamelio_cbor::Value;
use kamelio_core::error::{CoreError, CoreResult};
use std::collections::HashSet;

/// 会話識別子。1-to-1 では両者のアカウント ID から決定的に導出する。
pub type ConversationId = [u8; 32];
/// メッセージ識別子。送信側が生成する乱数。重複検出に使う(§7.2)。
pub type MessageId = [u8; 32];

/// 2 者間の会話 ID を導出する。順序に依らず同じ値になるよう、
/// 小さい方を先にしてハッシュする。
pub fn conversation_id(a: &[u8; 32], b: &[u8; 32]) -> ConversationId {
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let mut v = Vec::with_capacity(64 + 24);
    v.extend_from_slice(b"kamelio-conv-v1");
    v.extend_from_slice(first);
    v.extend_from_slice(second);
    kamelio_crypto::hash::sha256(&v)
}

/// DM のメッセージ内容(暗号化前の平文)。
#[derive(Clone, Debug, PartialEq)]
pub struct MessageContent {
    pub msg_id: MessageId,
    pub seq: u64,
    pub created_at: u64,
    /// 本文。現行はテキストのみ。タイプ分離は将来の拡張。
    pub body: String,
    /// 自動削除(§22):受信からこの秒数で消去する。None は永続。
    pub expire_after_secs: Option<u64>,
    /// View-Once(§22):一度だけ表示し、即座に消去する。
    pub view_once: bool,
    /// 撤回制御メッセージ(§22)。Some のとき本文は空で、
    /// 値は署名済み MessageRevoke オブジェクトのエンベロープ CBOR。
    /// 撤回信号も E2EE チャネル内を通るため盗聴・偽造できない。
    pub revoke_envelope: Option<Vec<u8>>,
    /// グループ制御メッセージ(§20, ADR 0004)。署名済み配布メッセージ。
    /// E2EE チャネル内を流れるため、ノードはグループの存在自体を知りえない。
    pub group_control: Option<Vec<u8>>,
    /// グループメッセージのペイロード(Sender Keys 暗号文)。
    /// 内側は Sender Keys で1回だけ暗号化され、外側の 1対1 チャネルが
    /// 配送ごとの秘匿性と PQ 保護を提供する(Signal と同じ二重構造)。
    pub group_payload: Option<Vec<u8>>,
    /// アプリケーション層のメタ情報(添付の参照・自分の別端末への同期など)。
    /// 本文と同じく E2EE チャネル内を流れる。値の形式はアプリが決める。
    /// None のときはエンコードに現れない(旧形式とバイト単位で同一)。旧クライアントは
    /// 未知のキーを無視するので、本文だけが表示される。
    pub app: Option<Vec<u8>>,
}

/// `app` フィールドの上限(添付参照が数件入る程度)。
pub const MAX_APP_META_LEN: usize = 64 * 1024;
/// 本文のバイト数上限。送信側の書記素上限(1000)とは別に、受信側でも
/// 8192 バイトを超える本文を拒否する(旧クライアントの 1000 文字超は読める)。
pub const MAX_BODY_BYTES: usize = 8192;

impl Drop for MessageContent {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.body.zeroize();
        for field in [
            &mut self.revoke_envelope,
            &mut self.group_control,
            &mut self.group_payload,
            &mut self.app,
        ] {
            if let Some(bytes) = field.as_mut() {
                bytes.zeroize();
            }
        }
    }
}

impl MessageContent {
    /// エンコードする。平文(本文・グループ制御のシード等)を含むため、
    /// 値ツリー・出力ともにゼロ化つきで扱う。
    pub fn encode(&self) -> CoreResult<zeroize::Zeroizing<Vec<u8>>> {
        // 失敗しうる検査は平文の複製を作る前に済ませる。以前は app 上限の
        // 検査が他フィールドの Value 構築後だったため、上限超過の Err 経路で
        // 本文・制御・ペイロードの平文クローンがゼロ化されずに破棄されていた。
        if let Some(app) = &self.app {
            if app.len() > MAX_APP_META_LEN {
                return Err(CoreError::MalformedObject("app meta too large"));
            }
        }
        // 構築中から Zeroizing で保持し、途中で破棄されても平文を残さない。
        let mut fields: zeroize::Zeroizing<Vec<(String, Value)>> =
            zeroize::Zeroizing::new(Vec::with_capacity(11));
        fields.push(("v".into(), Value::Uint(1)));
        fields.push(("msg_id".into(), Value::bytes(self.msg_id.to_vec())));
        fields.push(("seq".into(), Value::Uint(self.seq)));
        fields.push(("created_at".into(), Value::Uint(self.created_at)));
        fields.push(("body".into(), Value::text(self.body.clone())));
        fields.push((
            "expire".into(),
            match self.expire_after_secs {
                Some(x) => Value::Uint(x),
                None => Value::Uint(0),
            },
        ));
        fields.push(("view_once".into(), Value::Uint(self.view_once as u64)));
        fields.push((
            "revoke".into(),
            match &self.revoke_envelope {
                Some(b) => Value::bytes(b.clone()),
                None => Value::bytes(Vec::new()),
            },
        ));
        fields.push((
            "gctl".into(),
            match &self.group_control {
                Some(b) => Value::bytes(b.clone()),
                None => Value::bytes(Vec::new()),
            },
        ));
        fields.push((
            "gpay".into(),
            match &self.group_payload {
                Some(b) => Value::bytes(b.clone()),
                None => Value::bytes(Vec::new()),
            },
        ));
        if let Some(app) = &self.app {
            fields.push(("app".into(), Value::bytes(app.clone())));
        }
        let value = zeroize::Zeroizing::new(Value::map(std::mem::take(&mut *fields)));
        Ok(kamelio_cbor::encode_secret(&value)?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("message content");
        // メッセージ内容はピア(ネットワーク)由来の未信頼入力。信頼済みの
        // Vault デコードと同じ密なノード予算を使わず、厳格な予算で読む。
        let v = kamelio_cbor::decode_secret_strict_with_limits(
            bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let id = v.get_bytes("msg_id").ok_or_else(err)?;
        if id.len() != 32 {
            return Err(err());
        }
        let mut msg_id = [0u8; 32];
        msg_id.copy_from_slice(id);
        // 失敗しうる検査を先に済ませ、機微な平文 Vec(revoke/gctl/gpay)を
        // 確保した後に失敗してゼロ化されずに破棄される経路を作らない。
        let seq = v.get_uint("seq").ok_or_else(err)?;
        let created_at = v.get_uint("created_at").ok_or_else(err)?;
        let expire_after_secs = match v.get_uint("expire") {
            Some(0) | None => None,
            other => other,
        };
        let view_once = v.get_uint("view_once") == Some(1);
        let body = v.get_text("body").ok_or_else(err)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(err());
        }
        let revoke_envelope = match v.get_bytes("revoke") {
            Some(b) if !b.is_empty() => Some(b.to_vec()),
            _ => None,
        };
        let group_control = match v.get_bytes("gctl") {
            Some(b) if !b.is_empty() => Some(b.to_vec()),
            _ => None,
        };
        let group_payload = match v.get_bytes("gpay") {
            Some(b) if !b.is_empty() => Some(b.to_vec()),
            _ => None,
        };
        // 上限を超えるメタ情報は無視する(本文は読める)。
        let app = match v.get_bytes("app") {
            Some(b) if !b.is_empty() && b.len() <= MAX_APP_META_LEN => Some(b.to_vec()),
            _ => None,
        };
        Ok(MessageContent {
            msg_id,
            seq,
            created_at,
            body: body.to_string(),
            expire_after_secs,
            view_once,
            revoke_envelope,
            group_control,
            group_payload,
            app,
        })
    }
}

/// 受信メッセージ。検出結果つき(§7.3)。
#[derive(Clone, Debug)]
pub struct ReceivedMessage {
    pub content: MessageContent,
    /// 重複受信(複数預け先からの到達など)。UI では表示しない。
    pub duplicate: bool,
    /// 欠落の疑い(期待 seq より大きいものが届いた)。
    pub gap: bool,
}

/// 会話の受信状態。重複・欠落・順序変更を検出する(§7.3)。
pub struct ConversationReceiver {
    /// 相手から受信した連続 seq の次期待値。
    next_seq: u64,
    /// 受信済み msg_id(重複排除)。上限を設けてメモリを抑える。
    seen: HashSet<MessageId>,
    /// seen の挿入順(古い順)。上限到達時に最古から押し出す。
    seen_order: std::collections::VecDeque<MessageId>,
    /// 将来の欠落穴埋め用: 先に届いた大きい seq。
    received_ahead: HashSet<u64>,
}

/// seen セットの上限(会話ごと)。重複検出はベストエフォート(正しさは
/// セッション層が保証)なので、上限に達したら最古の記録から押し出す。
/// 悪意あるピアの大量メッセージで成長し、スナップショットを肥大化させる
/// 枯渇攻撃を防ぐ(1 会話あたり約 140 KB に収まる)。
const MAX_SEEN: usize = 4096;

/// 先行受信 seq セットの上限。巨大 seq のばらまきによる枯渇を防ぐ。
const MAX_AHEAD: usize = 4096;

impl ConversationReceiver {
    pub fn new() -> Self {
        ConversationReceiver {
            next_seq: 0,
            seen: HashSet::new(),
            seen_order: std::collections::VecDeque::new(),
            received_ahead: HashSet::new(),
        }
    }

    /// 受信メッセージを処理する。
    pub fn accept(&mut self, content: MessageContent) -> ReceivedMessage {
        // 上限に達したら最古の記録から押し出す(メモリ上限の執行)。
        let duplicate = if self.seen.contains(&content.msg_id) {
            true
        } else {
            while self.seen.len() >= MAX_SEEN {
                match self.seen_order.pop_front() {
                    Some(old) => {
                        self.seen.remove(&old);
                    }
                    None => {
                        self.seen.clear();
                    }
                }
            }
            self.seen.insert(content.msg_id);
            self.seen_order.push_back(content.msg_id);
            false
        };
        let mut gap = false;
        if !duplicate {
            if content.seq == self.next_seq {
                self.next_seq += 1;
                // 穴埋め: 先に届いていた分を連続化する。
                while self.received_ahead.remove(&self.next_seq) {
                    self.next_seq += 1;
                }
            } else if content.seq > self.next_seq {
                gap = true;
                if self.received_ahead.len() < MAX_AHEAD {
                    self.received_ahead.insert(content.seq);
                }
            }
            // content.seq < next_seq は重複 seq(別 msg_id)の可能性。
            // msg_id での重複検出が主なのでここでは扱わない。
        }
        ReceivedMessage {
            content,
            duplicate,
            gap,
        }
    }

    /// seen セットのサイズ(テスト・診断用)。
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }

    /// 現在の受信欠落状態。欠落している seq 数の下限を返す。
    pub fn pending_gap(&self) -> usize {
        self.received_ahead.len()
    }

    /// 永続化用にエクスポートする。
    pub fn export(&self) -> (u64, Vec<MessageId>, Vec<u64>) {
        (
            self.next_seq,
            // 古い順(復元後も押し出し順を保つ)。
            self.seen_order
                .iter()
                .filter(|m| self.seen.contains(*m))
                .copied()
                .collect(),
            self.received_ahead.iter().copied().collect(),
        )
    }

    /// 復元する。
    /// 上限を超える記録は新しい側を残して切り詰める。
    pub fn import(next_seq: u64, seen: Vec<MessageId>, ahead: Vec<u64>) -> Self {
        let skip = seen.len().saturating_sub(MAX_SEEN);
        let mut seen_order = std::collections::VecDeque::new();
        let mut seen_set = HashSet::new();
        for m in seen.into_iter().skip(skip) {
            if seen_set.insert(m) {
                seen_order.push_back(m);
            }
        }
        let ahead_skip = ahead.len().saturating_sub(MAX_AHEAD);
        ConversationReceiver {
            next_seq,
            seen: seen_set,
            seen_order,
            received_ahead: ahead.into_iter().skip(ahead_skip).collect(),
        }
    }
}

impl Default for ConversationReceiver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(seq: u64, id_byte: u8) -> MessageContent {
        MessageContent {
            msg_id: [id_byte; 32],
            seq,
            created_at: 1000,
            body: format!("m{seq}"),
            expire_after_secs: None,
            view_once: false,
            revoke_envelope: None,
            group_control: None,
            group_payload: None,
            app: None,
        }
    }

    #[test]
    fn content_roundtrip() {
        let m = msg(5, 1);
        let decoded = MessageContent::decode(&m.encode().unwrap()).unwrap();
        assert_eq!(decoded, m);
    }

    #[test]
    fn conversation_id_order_independent() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(conversation_id(&a, &b), conversation_id(&b, &a));
    }

    #[test]
    fn in_order_no_flags() {
        let mut rx = ConversationReceiver::new();
        for i in 0..5 {
            let r = rx.accept(msg(i, i as u8 + 1));
            assert!(!r.duplicate && !r.gap);
        }
    }

    #[test]
    fn duplicate_detected() {
        // §7.2: 複数預け先から同じ暗号文が届くケース。
        let mut rx = ConversationReceiver::new();
        let m = msg(0, 1);
        assert!(!rx.accept(m.clone()).duplicate);
        assert!(rx.accept(m).duplicate);
    }

    #[test]
    fn gap_detected_and_filled() {
        let mut rx = ConversationReceiver::new();
        rx.accept(msg(0, 1));
        // seq 1 を飛ばして 2 が届く → 欠落。
        let r = rx.accept(msg(2, 3));
        assert!(r.gap);
        assert_eq!(rx.pending_gap(), 1);
        // 後から 1 が届く → 穴埋め。gap フラグは立たない(seq は小さい)。
        let r = rx.accept(msg(1, 2));
        assert!(!r.gap && !r.duplicate);
        assert_eq!(rx.pending_gap(), 0);
    }
}

#[cfg(test)]
mod cap_tests {
    use super::*;

    fn content(seq: u64, id_byte: u8) -> MessageContent {
        MessageContent {
            msg_id: [id_byte; 32],
            seq,
            created_at: 0,
            body: String::new(),
            expire_after_secs: None,
            view_once: false,
            revoke_envelope: None,
            group_control: None,
            group_payload: None,
            app: None,
        }
    }

    #[test]
    fn app_meta_roundtrips_and_is_absent_by_default() {
        let mut c = content(3, 9);
        c.body = "hi".into();
        let plain = c.encode().unwrap();
        // app が無いときは旧形式と同じキー集合(app キーが現れない)。
        let v = kamelio_cbor::decode(&plain).unwrap();
        assert!(v.get("app").is_none());
        assert_eq!(MessageContent::decode(&plain).unwrap().app, None);
        c.app = Some(vec![1, 2, 3]);
        let back = MessageContent::decode(&c.encode().unwrap()).unwrap();
        assert_eq!(back.app, Some(vec![1, 2, 3]));
        assert_eq!(back.body, "hi");
        // 上限超えはエンコードできない。
        c.app = Some(vec![0u8; MAX_APP_META_LEN + 1]);
        assert!(c.encode().is_err());
    }

    #[test]
    fn seen_set_bounded() {
        let mut r = ConversationReceiver::new();
        for i in 0..(MAX_SEEN + 100) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let mut c = content(i as u64, 0);
            c.msg_id = id;
            r.accept(c);
        }
        assert!(r.seen_len() <= MAX_SEEN, "seen must be bounded");
        // 押し出し後も直近の id の重複は検出される。
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&((MAX_SEEN + 99) as u64).to_le_bytes());
        let mut c = content(0, 0);
        c.msg_id = id;
        assert!(r.accept(c).duplicate);
        // 復元時も上限を超えない。
        let (n, seen, ahead) = r.export();
        let mut big = seen.clone();
        big.extend(seen);
        big.push([0xEE; 32]);
        let restored = ConversationReceiver::import(n, big, ahead);
        assert!(restored.seen_len() <= MAX_SEEN);
    }

    #[test]
    fn ahead_set_bounded() {
        let mut r = ConversationReceiver::new();
        for i in 1..(MAX_AHEAD + 100) {
            let mut c = content((i * 1000) as u64, 0);
            c.msg_id = {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_le_bytes());
                id
            };
            r.accept(c);
        }
        assert!(r.pending_gap() <= MAX_AHEAD, "ahead must be bounded");
    }

    #[test]
    fn sensitive_fields_decode_and_missing_metadata_rejected() {
        let mut c = content(4, 7);
        c.body = "hello".into();
        c.revoke_envelope = Some(vec![1, 2, 3]);
        c.group_control = Some(vec![4, 5, 6]);
        c.group_payload = Some(vec![7, 8, 9]);
        let back = MessageContent::decode(&c.encode().unwrap()).unwrap();
        assert_eq!(back.revoke_envelope, c.revoke_envelope);
        assert_eq!(back.group_control, c.group_control);
        assert_eq!(back.group_payload, c.group_payload);
        // seq / created_at が欠けた不正な CBOR は、機微なフィールドがあっても拒否する
        // (検証を先に行い、機微な Vec を確保してから失敗しない)。
        for omitted in ["seq", "created_at"] {
            let mut fields = vec![
                ("v", Value::Uint(1)),
                ("msg_id", Value::bytes(vec![0u8; 32])),
                ("seq", Value::Uint(1)),
                ("created_at", Value::Uint(1000)),
                ("body", Value::text("x")),
                ("revoke", Value::bytes(vec![1, 2, 3])),
                ("gctl", Value::bytes(vec![4, 5, 6])),
                ("gpay", Value::bytes(vec![7, 8, 9])),
            ];
            fields.retain(|(k, _)| *k != omitted);
            let bytes = kamelio_cbor::encode(&Value::map(fields)).unwrap();
            assert!(MessageContent::decode(&bytes).is_err(), "missing {omitted}");
        }
    }

    #[test]
    fn oversized_app_meta_fails_before_building_value_and_normal_encoding_still_works() {
        // 上限超過の app は、他の機微フィールドの Value を組み立てる前に
        // 同じエラーで拒否する(以前は構築後の Err で平文クローンが漏れた)。
        let mut c = content(6, 8);
        c.body = "secret body".into();
        c.revoke_envelope = Some(vec![1, 2, 3]);
        c.group_control = Some(vec![4, 5, 6]);
        c.group_payload = Some(vec![7, 8, 9]);
        c.app = Some(vec![0x55; MAX_APP_META_LEN + 1]);
        let err = c.encode().unwrap_err();
        assert!(
            matches!(err, CoreError::MalformedObject("app meta too large")),
            "unexpected error: {err:?}"
        );
        // 上限ちょうどは従来どおり往復でき、機微フィールドも保たれる。
        c.app = Some(vec![0x55; MAX_APP_META_LEN]);
        let encoded = c.encode().unwrap();
        let back = MessageContent::decode(&encoded).unwrap();
        assert_eq!(back, c);
        let mut plain = content(0, 1);
        plain.body = "hello".into();
        let back = MessageContent::decode(&plain.encode().unwrap()).unwrap();
        assert_eq!(back, plain);
    }

    #[test]
    fn oversized_body_is_rejected_on_decode() {
        let mut c = content(0, 1);
        c.body = "a".repeat(MAX_BODY_BYTES);
        let ok = c.encode().unwrap();
        assert_eq!(MessageContent::decode(&ok).unwrap().body.len(), MAX_BODY_BYTES);
        // 受信側は 8192 バイトを超える本文を拒否する(送信側の上限と二重に守る)。
        c.body = "a".repeat(MAX_BODY_BYTES + 1);
        let too_big = c.encode().unwrap();
        assert!(MessageContent::decode(&too_big).is_err());
    }

    #[test]
    fn dense_unknown_cbor_array_is_rejected_on_decode() {
        // 未知キーに詰め込んだ密な CBOR 配列は信頼済みの Vault 予算なら読めるが、
        // ネットワーク由来のメッセージ内容は未信頼の厳格なノード予算で拒否する。
        let bytes = kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("msg_id", Value::bytes(vec![1u8; 32])),
            ("seq", Value::Uint(1)),
            ("created_at", Value::Uint(1000)),
            ("body", Value::text("hello")),
            (
                "unknown_dense",
                Value::Array((1000u64..5096).map(Value::Uint).collect()),
            ),
        ]))
        .unwrap();
        assert!(kamelio_cbor::decode_secret_with_limits(
            &bytes,
            kamelio_cbor::DEFAULT_MAX_SIZE,
            kamelio_cbor::DEFAULT_MAX_DEPTH,
        )
        .is_ok());
        assert!(MessageContent::decode(&bytes).is_err());

        // 通常のメッセージは引き続きデコードできる。
        let mut normal = content(1, 1);
        normal.body = "ok".into();
        assert_eq!(
            MessageContent::decode(&normal.encode().unwrap())
                .unwrap()
                .body,
            "ok"
        );
    }
}

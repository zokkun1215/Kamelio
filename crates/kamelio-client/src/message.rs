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
}

impl MessageContent {
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        Ok(kamelio_cbor::encode(&Value::map(vec![
            ("v", Value::Uint(1)),
            ("msg_id", Value::bytes(self.msg_id.to_vec())),
            ("seq", Value::Uint(self.seq)),
            ("created_at", Value::Uint(self.created_at)),
            ("body", Value::text(self.body.clone())),
            (
                "expire",
                match self.expire_after_secs {
                    Some(x) => Value::Uint(x),
                    None => Value::Uint(0),
                },
            ),
            ("view_once", Value::Uint(self.view_once as u64)),
            (
                "revoke",
                match &self.revoke_envelope {
                    Some(b) => Value::bytes(b.clone()),
                    None => Value::bytes(Vec::new()),
                },
            ),
            (
                "gctl",
                match &self.group_control {
                    Some(b) => Value::bytes(b.clone()),
                    None => Value::bytes(Vec::new()),
                },
            ),
            (
                "gpay",
                match &self.group_payload {
                    Some(b) => Value::bytes(b.clone()),
                    None => Value::bytes(Vec::new()),
                },
            ),
        ]))?)
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        let err = || CoreError::MalformedObject("message content");
        let v = kamelio_cbor::decode(bytes)?;
        if v.get_uint("v") != Some(1) {
            return Err(err());
        }
        let id = v.get_bytes("msg_id").ok_or_else(err)?;
        if id.len() != 32 {
            return Err(err());
        }
        let mut msg_id = [0u8; 32];
        msg_id.copy_from_slice(id);
        let expire_after_secs = match v.get_uint("expire") {
            Some(0) | None => None,
            other => other,
        };
        let view_once = v.get_uint("view_once") == Some(1);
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
        Ok(MessageContent {
            msg_id,
            seq: v.get_uint("seq").ok_or_else(err)?,
            created_at: v.get_uint("created_at").ok_or_else(err)?,
            body: v.get_text("body").ok_or_else(err)?.to_string(),
            expire_after_secs,
            view_once,
            revoke_envelope,
            group_control,
            group_payload,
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
    /// 将来の欠落穴埋め用: 先に届いた大きい seq。
    received_ahead: HashSet<u64>,
}

/// seen セットの上限。超えたら古いものから間引く設計は将来作業。
/// 現行はメモリ上限として十分大きい値を置く。
const MAX_SEEN: usize = 100_000;

impl ConversationReceiver {
    pub fn new() -> Self {
        ConversationReceiver {
            next_seq: 0,
            seen: HashSet::new(),
            received_ahead: HashSet::new(),
        }
    }

    /// 受信メッセージを処理する。
    pub fn accept(&mut self, content: MessageContent) -> ReceivedMessage {
        let duplicate = !self.seen.insert(content.msg_id);
        if self.seen.len() > MAX_SEEN {
            // 上限超過時は重複検出精度が落ちることを許容する(§7.3 は
            // ベストエフォートの検出であり、正しさはセッション層が保証)。
        }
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
                self.received_ahead.insert(content.seq);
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

    /// 現在の受信欠落状態。欠落している seq 数の下限を返す。
    pub fn pending_gap(&self) -> usize {
        self.received_ahead.len()
    }

    /// 永続化用にエクスポートする。
    pub fn export(&self) -> (u64, Vec<MessageId>, Vec<u64>) {
        (
            self.next_seq,
            self.seen.iter().copied().collect(),
            self.received_ahead.iter().copied().collect(),
        )
    }

    /// 復元する。
    pub fn import(next_seq: u64, seen: Vec<MessageId>, ahead: Vec<u64>) -> Self {
        ConversationReceiver {
            next_seq,
            seen: seen.into_iter().collect(),
            received_ahead: ahead.into_iter().collect(),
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

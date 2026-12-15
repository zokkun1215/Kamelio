//! 通信モード(概要書 §5)。
//!
//! onion(Tor)は廃止した(2026-12)。旧 Onion / Strict は読み込み時に Standard へ
//! 読み替える。残るモードは Standard / Relay の 2 つ。

/// 通信モード(§5)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommMode {
    /// 直接通信 + 通常リレー(§5.1)。
    Standard,
    /// 通常リレー経由のみ。直接通信を無効化(§5.2)。
    Relay,
}

impl CommMode {
    /// 相手端末との直接通信を許可するか(§5.2: リレーモードでは無効)。
    ///
    /// v1 のメールボックス配送では全通信がノード経由なので、
    /// この判定は将来の P2P 直接接続のためのポリシー。
    pub fn allows_direct_peer(&self) -> bool {
        matches!(self, CommMode::Standard)
    }

    /// 送信遅延の強度(§5/§10「モード別に強度を設定」)。
    pub fn delay_level(&self) -> DelayLevel {
        match self {
            CommMode::Standard => DelayLevel::Off,
            CommMode::Relay => DelayLevel::Weak,
        }
    }
}

/// ランダム遅延の強度(§10)。
///
/// パディングとランダム遅延は帯域とバッテリーを消費するため、
/// モード別に強度を設定する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayLevel {
    /// 遅延なし(スタンダード既定)。
    Off,
    /// 弱め(リレー): 最大 500ms。
    Weak,
}

impl DelayLevel {
    /// 遅延の最大値(ミリ秒)。実際の遅延は 0..=max の一様乱数とする。
    pub fn max_millis(&self) -> u64 {
        match self {
            DelayLevel::Off => 0,
            DelayLevel::Weak => 500,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_peer_only_in_standard() {
        assert!(CommMode::Standard.allows_direct_peer());
        assert!(!CommMode::Relay.allows_direct_peer());
    }

    #[test]
    fn delay_levels_ordered() {
        assert_eq!(CommMode::Standard.delay_level(), DelayLevel::Off);
        assert_eq!(CommMode::Relay.delay_level(), DelayLevel::Weak);
        assert!(CommMode::Standard.delay_level().max_millis() < CommMode::Relay.delay_level().max_millis());
    }
}

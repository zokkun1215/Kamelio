//! 通信モード(概要書 §5)。
//!
//! 利用者は 4 つの通信モードから選択する。モードは接続経路・通知方式・
//! 送信遅延・接続先に関する既定設定を決める。

/// 通信モード(§5)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommMode {
    /// 直接通信 + 通常リレー。Tor は必須としない(§5.1)。
    Standard,
    /// 通常リレー経由のみ。直接通信を無効化(§5.2)。
    Relay,
    /// Tor 経由で Onion Service へ接続。IP 直通禁止(§5.3)。
    Onion,
    /// Tor 以外の通信を禁止。許可リストの .onion のみ(§5.4)。
    Strict,
}

impl CommMode {
    /// Tor(内蔵 Arti)を必要とするモードか。
    pub fn requires_tor(&self) -> bool {
        matches!(self, CommMode::Onion | CommMode::Strict)
    }

    /// 通常の IP 直通接続(clearnet)を許可するか。
    ///
    /// §5.3: 「通常のIP直通を禁止する」「Tor接続に失敗した場合は通信を停止し、
    /// 通常経路には切り替えません」— フェイルクローズであって、
    /// フォールバックは存在しない。
    pub fn allows_clearnet(&self) -> bool {
        matches!(self, CommMode::Standard | CommMode::Relay)
    }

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
            CommMode::Onion => DelayLevel::Medium,
            CommMode::Strict => DelayLevel::Strong,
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
    /// 中(オニオン): 最大 2s。
    Medium,
    /// 強め(ストリクト): 最大 5s。
    Strong,
}

impl DelayLevel {
    /// 遅延の最大値(ミリ秒)。実際の遅延は 0..=max の一様乱数とする。
    pub fn max_millis(&self) -> u64 {
        match self {
            DelayLevel::Off => 0,
            DelayLevel::Weak => 500,
            DelayLevel::Medium => 2000,
            DelayLevel::Strong => 5000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_and_strict_require_tor() {
        assert!(!CommMode::Standard.requires_tor());
        assert!(!CommMode::Relay.requires_tor());
        assert!(CommMode::Onion.requires_tor());
        assert!(CommMode::Strict.requires_tor());
    }

    #[test]
    fn clearnet_matrix() {
        assert!(CommMode::Standard.allows_clearnet());
        assert!(CommMode::Relay.allows_clearnet());
        // §5.3/§5.4: オニオン・ストリクトは IP 直通禁止。例外なし。
        assert!(!CommMode::Onion.allows_clearnet());
        assert!(!CommMode::Strict.allows_clearnet());
    }

    #[test]
    fn delay_levels_ordered() {
        assert_eq!(CommMode::Standard.delay_level(), DelayLevel::Off);
        assert!(CommMode::Relay.delay_level().max_millis() < CommMode::Onion.delay_level().max_millis());
        assert!(CommMode::Onion.delay_level().max_millis() < CommMode::Strict.delay_level().max_millis());
    }
}

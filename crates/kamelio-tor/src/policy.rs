//! 通信ポリシー(§5 / §6.3)。モードとアドレス種別から接続可否を決定する。
//!
//! このモジュールは Tor 実装に依存しない純粋ロジックで、
//! フェイルクローズ(§5.3/§5.4)を型レベルで強制する。
//!
//! 重要な設計判断: オニオン/ストリクトモードで Tor が使えない場合、
//! clearnet へのフォールバックは「存在しない」。`decide` が `Deny` を
//! 返すだけでなく、`TorUnavailable` 状態を明示して呼び出し側に
//! 通信停止を強制する。

use crate::addr::NodeAddr;
use crate::mode::{CommMode, DelayLevel};

/// 接続可否の判定結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// clearnet で直接接続してよい(スタンダード/リレー)。
    AllowClearnet,
    /// Tor 経由でのみ接続してよい。
    AllowTor,
    /// 接続禁止。理由を含む。
    Deny(DenyReason),
}

/// 禁止理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// モードが clearnet 接続を許可しない(§5.3/§5.4)。
    ClearnetForbidden,
    /// モードは Onion Service 宛てのみ許可する(§5.3)。
    OnionRequired,
    /// 許可リストにない .onion(§5.4)。
    NotInAllowlist,
}

impl std::fmt::Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DenyReason::ClearnetForbidden => write!(f, "clearnet connection forbidden in this mode"),
            DenyReason::OnionRequired => write!(f, "mode requires onion service destinations"),
            DenyReason::NotInAllowlist => write!(f, "onion address not in allowlist"),
        }
    }
}

/// 通信ポリシー。モードと許可リストの組。
///
/// §6.2「通信の一元管理」: DM・公開フィード・プロフィール・添付等の
/// 全通信が同じポリシーを通る。ポリシーオブジェクトを通信層の入口に
/// 置き、判定を経ない接続を構造的に排除する。
#[derive(Debug, Clone)]
pub struct CommPolicy {
    mode: CommMode,
    /// ストリクトモードの許可 .onion リスト(§5.4)。
    /// ホスト部分(ポートなし、小文字)を保持する。
    allowlist: Vec<String>,
}

impl CommPolicy {
    pub fn new(mode: CommMode) -> Self {
        CommPolicy {
            mode,
            allowlist: Vec::new(),
        }
    }

    /// ストリクトモード用の許可リストつきポリシー。
    ///
    /// `.onion` ホスト(ポートなし)のリストを取り、小文字に正規化する。
    pub fn strict_with_allowlist<I, S>(allowlist: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        CommPolicy {
            mode: CommMode::Strict,
            allowlist: allowlist
                .into_iter()
                .map(|s| s.as_ref().to_ascii_lowercase())
                .collect(),
        }
    }

    pub fn mode(&self) -> CommMode {
        self.mode
    }

    /// 送信遅延の強度(§10)。モードから導かれる。
    pub fn delay_level(&self) -> DelayLevel {
        self.mode.delay_level()
    }

    /// アドレスへの接続可否を判定する。
    ///
    /// 判定はアドレス種別のみに依存し、Tor の起動状態には依存しない。
    /// Tor の利用可能性は `TorStatus` と組み合わせて呼び出し側が扱う
    /// (`connect_decision` 参照)。
    pub fn decide(&self, addr: &NodeAddr) -> Decision {
        match self.mode {
            CommMode::Standard | CommMode::Relay => {
                // §5.1/§5.2: clearnet 可。onion 宛ては Tor が必要。
                if addr.is_onion() {
                    Decision::AllowTor
                } else {
                    Decision::AllowClearnet
                }
            }
            CommMode::Onion => {
                // §5.3: 通信先は原則 Onion Service。通常 IP 直通は禁止。
                // clearnet アドレスへの接続は Tor 経由でもしない
                // (「原則としてOnion Serviceとする」+ 出口ノード経由の
                // clearnet 接続はオニオンモードの脅威モデルに反する)。
                if addr.is_onion() {
                    Decision::AllowTor
                } else {
                    Decision::Deny(DenyReason::OnionRequired)
                }
            }
            CommMode::Strict => {
                // §5.4: 許可リストに含まれる .onion 宛てだけ。
                match addr {
                    NodeAddr::Onion { host, .. } => {
                        if self.allowlist.iter().any(|h| h == host) {
                            Decision::AllowTor
                        } else {
                            Decision::Deny(DenyReason::NotInAllowlist)
                        }
                    }
                    NodeAddr::Clearnet { .. } => Decision::Deny(DenyReason::ClearnetForbidden),
                }
            }
        }
    }

    /// Tor の状態を考慮した最終判定(§5.3/§5.4 フェイルクローズ)。
    ///
    /// Tor が必要なのに利用できない場合は `Err(TorUnavailable)` —
    /// clearnet に切り替える経路は存在しない。
    pub fn connect_decision(
        &self,
        addr: &NodeAddr,
        tor: TorStatus,
    ) -> Result<ConnectPlan, ConnectError> {
        match self.decide(addr) {
            Decision::AllowClearnet => Ok(ConnectPlan::Clearnet),
            Decision::AllowTor => match tor {
                TorStatus::Available => Ok(ConnectPlan::Tor),
                TorStatus::Unavailable => Err(ConnectError::TorUnavailable),
            },
            Decision::Deny(reason) => Err(ConnectError::Denied(reason)),
        }
    }
}

/// Tor の利用可能状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorStatus {
    Available,
    Unavailable,
}

/// 接続計画。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectPlan {
    /// clearnet 直接接続。
    Clearnet,
    /// Tor 経由接続。
    Tor,
}

/// 接続エラー。フェイルクローズの対象。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    /// ポリシー上の禁止。
    Denied(DenyReason),
    /// Tor が必要だが利用できない。通信を停止する(§5.3)。
    TorUnavailable,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Denied(r) => write!(f, "connection denied: {r}"),
            ConnectError::TorUnavailable => write!(
                f,
                "tor unavailable: stopping communication (fail-closed, no clearnet fallback)"
            ),
        }
    }
}

impl std::error::Error for ConnectError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn onion() -> NodeAddr {
        NodeAddr::parse("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:9711")
            .unwrap()
    }

    fn clearnet() -> NodeAddr {
        NodeAddr::parse("203.0.113.10:9711").unwrap()
    }

    #[test]
    fn standard_allows_clearnet_directly() {
        let p = CommPolicy::new(CommMode::Standard);
        assert_eq!(p.decide(&clearnet()), Decision::AllowClearnet);
        assert_eq!(
            p.connect_decision(&clearnet(), TorStatus::Unavailable),
            Ok(ConnectPlan::Clearnet)
        );
    }

    #[test]
    fn standard_uses_tor_for_onion() {
        let p = CommPolicy::new(CommMode::Standard);
        assert_eq!(p.decide(&onion()), Decision::AllowTor);
    }

    #[test]
    fn onion_mode_denies_clearnet_addresses() {
        // §5.3: 通信先は原則 Onion Service。IP 宛ては拒否。
        let p = CommPolicy::new(CommMode::Onion);
        assert_eq!(
            p.decide(&clearnet()),
            Decision::Deny(DenyReason::OnionRequired)
        );
        assert_eq!(p.decide(&onion()), Decision::AllowTor);
    }

    #[test]
    fn onion_mode_fail_closed_when_tor_down() {
        // §5.3: 「Tor接続に失敗した場合は通信を停止し、通常経路には
        // 切り替えません」
        let p = CommPolicy::new(CommMode::Onion);
        assert_eq!(
            p.connect_decision(&onion(), TorStatus::Unavailable),
            Err(ConnectError::TorUnavailable)
        );
    }

    #[test]
    fn strict_requires_allowlist() {
        let host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        let p = CommPolicy::strict_with_allowlist([host]);
        // 許可リストにある → 許可。
        assert_eq!(p.decide(&onion()), Decision::AllowTor);
        // clearnet は一律禁止。
        assert_eq!(
            p.decide(&clearnet()),
            Decision::Deny(DenyReason::ClearnetForbidden)
        );
    }

    #[test]
    fn strict_denies_unlisted_onion() {
        let p = CommPolicy::strict_with_allowlist(["other.onion"]);
        assert_eq!(
            p.decide(&onion()),
            Decision::Deny(DenyReason::NotInAllowlist)
        );
    }

    #[test]
    fn strict_empty_allowlist_denies_everything_onion() {
        let p = CommPolicy::strict_with_allowlist(Vec::<String>::new());
        assert_eq!(
            p.decide(&onion()),
            Decision::Deny(DenyReason::NotInAllowlist)
        );
    }

    #[test]
    fn strict_fail_closed() {
        let host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        let p = CommPolicy::strict_with_allowlist([host]);
        assert_eq!(
            p.connect_decision(&onion(), TorStatus::Unavailable),
            Err(ConnectError::TorUnavailable)
        );
    }

    #[test]
    fn relay_mode_policy() {
        // §5.2: リレーは clearnet のノード経由通信。Tor は必須でない。
        let p = CommPolicy::new(CommMode::Relay);
        assert_eq!(p.decide(&clearnet()), Decision::AllowClearnet);
        assert!(!p.mode().allows_direct_peer());
    }
}

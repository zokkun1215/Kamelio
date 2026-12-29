//! ノードの健康状態と自動発見(PEX)。
//!
//! - 接続の成否と所要時間をノードごとに記録し(Vault に保存)、続けて失敗したノードは
//!   間隔を空けるまで接続しない(落ちたノードで受信・投稿を毎回待たせない)。
//! - 実効ノードは「手動 → 公式・発見(健康な順)」に並べ、長く死んでいる発見ノードは外す。
//! - 自動発見は告知・収集・確認を並行で行い、候補は複数のノードが教えたものを優先して、
//!   確かめられなかった候補はしばらく覚えて当たり直さない(偽のアドレスで探索を詰まらせない)。

use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// ノード 1 つの接続の記録。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeHealth {
    pub addr: String,
    /// 最後につながった時刻(0 = 記録なし)。
    pub last_ok: u64,
    /// 最後につながらなかった時刻(0 = 記録なし)。
    pub last_fail: u64,
    /// 続けてつながらなかった回数(ネットワーク自体がつながっていたときだけ数える)。
    pub fails: u32,
    /// 今続いている失敗の最初の時刻(0 = 失敗が続いていない)。
    pub fail_since: u64,
    /// 接続にかかった時間(ミリ秒、移動平均。0 = 未計測)。
    pub rtt_ms: u32,
    /// つながった後に応答しなかった(受け付けるだけで答えないノード)。応答があるまで、
    /// 接続できたことでは失敗の数を戻さない。
    pub hung: bool,
    /// 接続失敗(中継の一時的な混雑・タイムアウト等)による短い再接続待ちの期限(秒、0 = なし)。
    /// 1 回の散発的な 502 で長時間の間隔待ち(60 秒)には入れず、かつ全ノード不通の間も
    /// 14 秒級の中継タイムアウトを毎回連打しないようにするために使う。
    pub cfail_until: u64,
}

/// 記録する出来事。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// 接続できた(ミリ秒)。ブラウザ版は接続が通信を伴わないので記録しない。
    Connected(u64),
    /// 接続できなかった。
    ConnectFailed,
    /// 要求に応答した(ノードのエラー応答 — 未登録のメールボックスなど — も含む)。
    Answered,
    /// つながったが応答しなかった・壊れた応答だった。
    NoAnswer,
}

/// 記録するノードの上限。
pub(crate) const MAX_HEALTH: usize = 64;
/// 間隔の上限(落ちたノードも 5 分に 1 回は確かめ直す。長いバックオフが残ると
/// 回復後も「繋がらない」状態が続くため)。
const BACKOFF_MAX_SECS: u64 = 300;
/// 応答なし(hung)だけのノードの待機上限(60 秒)。
const HUNG_ONLY_BACKOFF_MAX_SECS: u64 = 60;
/// 接続失敗(中継の一時的な 502 等)1 回目の短い再接続間隔(秒)。散発的な中継混雑で
/// 60 秒の間隔待ちに入れず、直後の定期処理からの連打だけを防ぐ。
const CONNECT_FAIL_SHORT_SECS: u64 = 5;
/// ネットワーク全体が不通とみなされる間の接続失敗の基本再試行間隔(秒)。
/// 1 回の巡回が複数の不通ノードの中継タイムアウト(各約 4 秒)で数十秒かかるため、
/// これより短い待機だと巡回の途中で先頭ノードの待機が明け、直列スイープが途切れず
/// 続いて単一 Worker を占有し続ける。ノードごとの固定ジッタで再試行時刻を散らす。
const OFFLINE_CONNECT_FAIL_SECS: u64 = 45;
/// これより前に何もつながっていなければ、失敗はネットワーク自体の不通とみなして数えない
/// (オフラインの間に全ノードの間隔が伸び、復帰後もつながらなくなるのを防ぐ)。
const NETWORK_UP_WINDOW: u64 = 120;
/// 発見ノードを外すまでの、つながらない期間と失敗回数。
const DEAD_AFTER_SECS: u64 = 7 * 86400;
const DEAD_MIN_FAILS: u32 = 6;

/// 最後にどこかのノードにつながった時刻(プロセス内)。
static LAST_ANY_OK: AtomicU64 = AtomicU64::new(0);

/// 続けて `fails` 回つながらなかったノードに次に接続するまでの秒数(2 回目から倍々)。
pub(crate) fn backoff_secs(fails: u32) -> u64 {
    if fails < 2 {
        0
    } else {
        (60u64 << (fails - 2).min(6)).min(BACKOFF_MAX_SECS)
    }
}

pub(crate) fn health<'a>(d: &'a AppData, addr: &str) -> Option<&'a NodeHealth> {
    d.node_health.iter().find(|h| h.addr == addr)
}

/// 今は接続しない(続けてつながらず、間隔が明けていない)。
/// 接続後に応答が無かった(hung)ノードは 1 回でも間隔を空ける。待ち時間が長く、
/// 毎回試すとブラウザ版の単一 Worker がその間止まるため。
pub(crate) fn backed_off(d: &AppData, addr: &str, now: u64) -> bool {
    backoff_remaining(d, addr, now) > 0
}

/// バックオフの残り秒数(0 = 間隔待ちではない)。
pub(crate) fn backoff_remaining(d: &AppData, addr: &str, now: u64) -> u64 {
    health(d, addr).map_or(0, |h| {
        // 応答なし(hung)は 1 回でも間隔を空ける。ただし hung だけ(fails < 2)の
        // 待機は短く抑え、恒久的な間隔待ちにしない。
        let regular = if h.fails >= 2 {
            h.last_fail
                .saturating_add(backoff_secs(h.fails))
                .saturating_sub(now)
        } else if h.hung {
            h.last_fail
                .saturating_add(HUNG_ONLY_BACKOFF_MAX_SECS)
                .saturating_sub(now)
        } else {
            0
        };
        regular.max(h.cfail_until.saturating_sub(now))
    })
}

/// 並べる順の鍵: (区分, 速さ)。区分 0 = 最近つながった、1 = 記録なし・数えない失敗だけ・
/// 1 回だけの失敗、2 = 続けて(2 回以上)つながらない(間隔待ちと同じしきい値。1 回の
/// タイムアウトで入れ替えの対象にしない)。
pub(crate) fn rank(d: &AppData, addr: &str) -> (u8, u32) {
    match health(d, addr) {
        None => (1, u32::MAX),
        Some(h) if h.fails == 0 && h.last_ok > 0 && h.last_ok >= h.last_fail => {
            (0, if h.rtt_ms == 0 { u32::MAX - 1 } else { h.rtt_ms })
        }
        Some(h) if h.fails < 2 => (1, u32::MAX),
        Some(h) => (2, h.fails),
    }
}

/// 長くつながらない発見ノード(外す): 続けてつながらない状態が 7 日以上続き、その間に
/// 6 回以上失敗した。
fn dead(d: &AppData, addr: &str, now: u64) -> bool {
    health(d, addr).is_some_and(|h| {
        h.fails >= DEAD_MIN_FAILS && h.fail_since > 0 && now.saturating_sub(h.fail_since) >= DEAD_AFTER_SECS
    })
}

/// 記録の対象(利用者の設定・公式シード・配信元シード・発見・探索専用のノード)。
/// 候補のプローブは記録しない(ごみで記録の枠を埋めない)。`seeds` は `seed_addrs()`。
fn tracked(d: &AppData, seeds: &[String], addr: &str) -> bool {
    d.nodes.iter().any(|a| a == addr)
        || d.discovered_nodes.iter().any(|a| a == addr)
        || d.lookup_nodes.iter().any(|a| a == addr)
        || seeds.iter().any(|a| a == addr)
}

/// 出来事を記録する。`network_up` はネットワーク自体がつながっているか(失敗を数えるか)。
pub(crate) fn update(d: &mut AppData, addr: &str, ev: Event, now: u64, network_up: bool) {
    let seeds = seed_addrs();
    if !tracked(d, &seeds, addr) {
        return;
    }
    let i = match d.node_health.iter().position(|h| h.addr == addr) {
        Some(i) => i,
        None => {
            if d.node_health.len() >= MAX_HEALTH {
                // 対象から外れたもの、なければ最も古い記録を捨てる。
                let victim = d
                    .node_health
                    .iter()
                    .position(|h| !tracked(d, &seeds, &h.addr))
                    .or_else(|| {
                        d.node_health
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, h)| h.last_ok.max(h.last_fail))
                            .map(|(i, _)| i)
                    });
                if let Some(v) = victim {
                    d.node_health.remove(v);
                }
            }
            d.node_health.push(NodeHealth { addr: addr.to_string(), ..NodeHealth::default() });
            d.node_health.len() - 1
        }
    };
    let h = &mut d.node_health[i];
    let ok = |h: &mut NodeHealth| {
        h.last_ok = now;
        h.fails = 0;
        h.fail_since = 0;
        h.hung = false;
        h.cfail_until = 0;
    };
    let record_rtt = |h: &mut NodeHealth, ms: u64| {
        if ms > 0 {
            let ms = u32::try_from(ms).unwrap_or(u32::MAX);
            h.rtt_ms = if h.rtt_ms == 0 { ms } else { ((u64::from(h.rtt_ms) * 3 + u64::from(ms)) / 4) as u32 };
        }
    };
    let fail = |h: &mut NodeHealth| {
        // ネットワーク自体が落ちている間の失敗は数えない。既存のバックオフ期限も
        // 延ばさない(オフライン中に試すたびに期限が後ろへずれ続け、復帰直後も
        // 待たされるのを防ぐ)。
        if network_up {
            h.last_fail = now;
            if h.fails == 0 {
                h.fail_since = now;
            }
            h.fails = h.fails.saturating_add(1);
        }
    };
    match ev {
        Event::Connected(ms) => {
            record_rtt(h, ms);
            // 応答しないノードは、接続できただけでは戻さない(戻すと失敗が 0 と 1 を往復して
            // 間隔が空かない)。
            if !h.hung {
                ok(h);
            }
        }
        Event::Answered => {
            // ブラウザ版は接続が遅延評価で Connected(ms) を記録しないため、実際に応答した
            // RPC の所要時間から応答時間を記録する(診断の「応答時間」と健康順の並び替えに使う)。
            if let Some(ms) = crate::platform::last_rpc_rtt_ms() {
                record_rtt(h, u64::from(ms));
            }
            ok(h);
        }
        Event::ConnectFailed => {
            let already_waiting = now < h.cfail_until
                || (h.fails >= 2
                    && now < h.last_fail.saturating_add(backoff_secs(h.fails)))
                || (h.hung
                    && now < h.last_fail.saturating_add(HUNG_ONLY_BACKOFF_MAX_SECS));
            if network_up {
                fail(h);
                // 1 回目の接続失敗(中継の散発的な 502 等)は失敗回数を 2 回未満に保って
                // 長い間隔待ちには入れず、短い間隔(5 秒)だけ空けて連打を防ぐ。
                if h.fails < 2 && !already_waiting {
                    h.cfail_until = now.saturating_add(CONNECT_FAIL_SHORT_SECS);
                }
            } else if !already_waiting {
                // 全ノード不通などでネットワーク全体がつながっていない間も、試すたびに
                // 中継タイムアウト(各数秒〜14 秒)を払い続けないよう待機を入れる。
                // 失敗回数・fail_since は増やさず、既存のバックオフ期限も延ばさない。
                // ノードごとに固定のずらし(0〜29 秒)を入れ、複数ノードの再試行が
                // 同時に解禁されて毎回まとめて長時間スイープになるのを防ぐ。
                let jitter = addr.as_bytes().iter().fold(0u64, |a, &b| (a.wrapping_mul(31).wrapping_add(u64::from(b))) % 30);
                h.last_fail = now;
                h.cfail_until = now.saturating_add(OFFLINE_CONNECT_FAIL_SECS + jitter);
            }
        },
        Event::NoAnswer => {
            if network_up {
                fail(h);
                h.hung = true;
            } else {
                // 回線全体の不通なのか、対象ノード(群)が死んでいるのか区別できない
                // ため失敗回数は増やさない。ただし応答なしを放置すると死んだノードに
                // 毎回フルタイムアウトを払う(Web は単一 Worker の同期 XHR で固まる)
                // ので、既に間隔待ちの途中なら期限を動かさず、待機が明けて試した
                // 分にだけ次の待機(既定 60 秒)を設定する。
                let waiting = if h.fails >= 2 {
                    now < h.last_fail.saturating_add(backoff_secs(h.fails))
                } else {
                    h.hung
                        && now < h.last_fail.saturating_add(HUNG_ONLY_BACKOFF_MAX_SECS)
                };
                if !waiting {
                    h.last_fail = now;
                    h.hung = true;
                }
            }
        }
    }
}

/// 出来事を手元のデータに記録する(永続化は次の保存に任せる)。
pub(crate) fn record(state: &AppState, addr: &str, ev: Event) {
    // バックグラウンドのタブでは回線やタイマーが止まりやすく、その通信失敗を
    // ノードの障害として記録すると、復帰直後にバックオフで「接続できない」状態になる。
    // 非表示中に始まった呼び出しの失敗は記録せず、可視に戻ってから改めて判定する。
    if crate::platform::invocation_hidden()
        && !matches!(ev, Event::Connected(_) | Event::Answered)
    {
        return;
    }
    let now = now();
    let reached = matches!(ev, Event::Connected(_) | Event::Answered);
    // 通信経路自体が構成されていない(ブラウザ版でゲートウェイ未確定など)間の失敗は
    // ノードの障害ではないので記録しない。ゲートウェイ準備完了後に解除処理を呼ばなくても
    // 余計なバックオフが残らない。
    if !reached && !crate::platform::node_route_available(addr) {
        return;
    }
    if reached {
        LAST_ANY_OK.store(now, Ordering::Relaxed);
    }
    let network_up = reached || now.saturating_sub(LAST_ANY_OK.load(Ordering::Relaxed)) <= NETWORK_UP_WINDOW;
    if let Ok(mut d) = state.app_data.lock() {
        update(&mut d, addr, ev, now, network_up);
    }
}

/// 通信エラーをノード健康記録の出来事に変換する。
/// - `None` を返す場合はノードの失敗として記録しない(ゲートウェイが中継を拒否した等、
///   ノード本体の障害ではないため)。
/// - 中継経路の一時的な混雑・接続失敗は `ConnectFailed` にする(`hung` を立てないので
///   散発的な 502/503 では 1 回で 60 秒の間隔待ちに入らず、応答があればすぐ戻る)。
/// - それ以外の通信失敗・壊れた応答は従来どおり `NoAnswer`。
pub(crate) fn net_error_event(err: &kamelio_net::client::NetError) -> Option<Event> {
    use kamelio_net::client::{relay_denied, relay_transient, NetError};
    match err {
        NetError::NodeError(_) => Some(Event::Answered),
        e if relay_denied(e) => None,
        e if relay_transient(e) => Some(Event::ConnectFailed),
        _ => Some(Event::NoAnswer),
    }
}

/// 手動の再確認プローブの結果を記録する。対象ノードの以前の失敗・バックオフは解除し、
/// 結果を新しい 1 回分として数え直す。ネットワーク全体の応答状況(LAST_ANY_OK)に
/// 関係なく、明示的に試した失敗を無視しない。
/// 応答なし(NoAnswer)は 1 回でも間隔を空けるが、接続失敗(ConnectFailed: 中継混雑など)は
/// 1 回では間隔待ちを入れない(60 秒待たずに再試行できるようにする)。
pub(crate) fn record_probe(state: &AppState, addr: &str, ev: Event) {
    if crate::platform::invocation_hidden() {
        return;
    }
    if !matches!(ev, Event::Answered | Event::Connected(_))
        && !crate::platform::node_route_available(addr)
    {
        return;
    }
    let now = now();
    let Ok(mut d) = state.app_data.lock() else {
        return;
    };
    forgive(&mut d, addr);
    let reps = match ev {
        Event::NoAnswer => 2,
        _ => 1,
    };
    if matches!(ev, Event::Answered | Event::Connected(_)) {
        LAST_ANY_OK.store(now, Ordering::Relaxed);
    }
    for _ in 0..reps {
        update(&mut d, addr, ev, now, true);
    }
}

/// OS がネットワーク復帰を検知したとき、全ノードの失敗記録とバックオフを解除し、
/// ネットワークが上がっているものとして失敗計数をやり直せるようにする。
/// スマホの Wi-Fi / モバイル切替で長時間のバックオフが残るのを防ぐ。変化があれば true。
pub(crate) fn note_network_restored(d: &mut AppData, now: u64) -> bool {
    let mut changed = false;
    for h in &mut d.node_health {
        if h.fails != 0 || h.fail_since != 0 || h.hung || h.cfail_until > now {
            h.fails = 0;
            h.fail_since = 0;
            h.hung = false;
            h.cfail_until = 0;
            changed = true;
        }
    }
    // LAST_ANY_OK は「実際にノードへ届いた最終時刻」なので、復帰通知だけで進めると
    // 回線がまだ戻っていないのに network_up と判定されて失敗が積み上がる。
    changed
}

/// 利用者が明示的に設定したノードは、記録に関係なくすぐに試す。
pub(crate) fn forgive(d: &mut AppData, addr: &str) {
    if let Some(h) = d.node_health.iter_mut().find(|h| h.addr == addr) {
        h.fails = 0;
        h.fail_since = 0;
        h.hung = false;
        h.last_fail = 0;
        h.cfail_until = 0;
    }
}

/// 実効ノードを並べる。手動設定は利用者の順のまま先頭に置き、それ以外(公式・発見)は
/// 健康な順(同じ区分なら公式を先、速い順)。
///
/// 上限を超えるときに残す顔ぶれは接続の記録で変えない(手動 → 公式 → 採用した順)。
/// 実効ノードはメールボックスの登録先・受信先・配送先でもあるので、具合の揺れで顔ぶれが
/// 入れ替わると、外れたノードに届いたメッセージを取りに行かなくなる。落ちたノードは
/// 間隔を空けて当たる(`backed_off`)だけにし、長く死んでいるものは発見の一覧から外す
/// (`adopt_discovered`)。
pub(crate) fn order_effective(d: &AppData, manual: Vec<String>, seeds: Vec<String>, discovered: Vec<String>, max: usize) -> Vec<String> {
    // onion(Tor)は廃止した(サーバー志向への転換)。手動設定・シード・発見のいずれに
    // 残っていても実効ノードには入れない(.onion には接続経路が無い)。
    let mut out: Vec<String> = manual.into_iter().filter(|a| !is_onion_node_addr(a)).collect();
    let m = out.len().min(max);
    out.extend(seeds.into_iter().filter(|a| !is_onion_node_addr(a)));
    out.extend(discovered.into_iter().filter(|a| !is_onion_node_addr(a)));
    out.truncate(max);
    let seed_set = seed_addrs();
    out[m..].sort_by_key(|a| {
        let (class, rtt) = rank(d, a);
        (class, !seed_set.contains(a), rtt)
    });
    out
}

// ---------------------------------------------------------------------------
// Vault への保存
// ---------------------------------------------------------------------------

pub(crate) fn encode(d: &AppData) -> kamelio_cbor::Value {
    use kamelio_cbor::Value;
    Value::Array(
        d.node_health
            .iter()
            .map(|h| {
                Value::map(vec![
                    ("a", Value::text(h.addr.clone())),
                    ("ok", Value::Uint(h.last_ok)),
                    ("fl", Value::Uint(h.last_fail)),
                    ("f", Value::Uint(u64::from(h.fails))),
                    ("fs", Value::Uint(h.fail_since)),
                    ("r", Value::Uint(u64::from(h.rtt_ms))),
                    ("h", Value::Uint(u64::from(h.hung))),
                    ("cu", Value::Uint(h.cfail_until)),
                ])
            })
            .collect(),
    )
}

pub(crate) fn decode(v: &kamelio_cbor::Value, out: &mut AppData) {
    if let Some(kamelio_cbor::Value::Array(items)) = v.get("nh") {
        for i in items.iter().take(MAX_HEALTH) {
            let Some(addr) = i.get_text("a") else { continue };
            if !valid_node_addr(addr) || out.node_health.iter().any(|h| h.addr == addr) {
                continue;
            }
            out.node_health.push(NodeHealth {
                addr: addr.to_string(),
                last_ok: i.get_uint("ok").unwrap_or(0),
                last_fail: i.get_uint("fl").unwrap_or(0),
                fails: u32::try_from(i.get_uint("f").unwrap_or(0)).unwrap_or(u32::MAX),
                fail_since: i.get_uint("fs").unwrap_or(0),
                rtt_ms: u32::try_from(i.get_uint("r").unwrap_or(0)).unwrap_or(u32::MAX),
                hung: i.get_uint("h").unwrap_or(0) != 0,
                cfail_until: i.get_uint("cu").unwrap_or(0),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 並行処理
// ---------------------------------------------------------------------------

/// 各要素に `f` を並行して当て、結果を同じ順で返す(ブラウザ版は逐次)。スレッドを作れ
/// なかった要素はその場で処理し、処理中に panic した要素は `R::default()` にする(同じ
/// 処理をやり直さない)。
pub(crate) fn par_map<T: Sync, R: Send + Default>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    #[cfg(kamelio_web)]
    {
        items.iter().map(f).collect()
    }
    #[cfg(not(kamelio_web))]
    {
        let f = &f;
        std::thread::scope(|s| {
            let handles: Vec<_> = items
                .iter()
                .map(|item| (item, std::thread::Builder::new().spawn_scoped(s, move || f(item))))
                .collect();
            handles
                .into_iter()
                .map(|(item, h)| match h {
                    Ok(h) => h.join().unwrap_or_default(),
                    Err(_) => f(item),
                })
                .collect()
        })
    }
}

// ---------------------------------------------------------------------------
// 自動発見(PEX)
// ---------------------------------------------------------------------------

/// 発見の試行間隔(秒)。ポーリングごとに時刻を見て、この間隔を超えたら走る。
const DISCOVERY_INTERVAL: u64 = 600;
/// 1 回の発見でプローブする候補の上限(並行して確かめる)。
const DISCOVERY_PROBES: usize = 6;
/// 告知・収集に使う既知ノードの上限。
const DISCOVERY_FANOUT: usize = 8;
/// 1 つのノードの一覧から候補として見る件数(長い一覧で手元の処理を重くしない)。
const PER_SOURCE: usize = 128;
/// 確かめられなかった候補を当たり直さない期間と、覚える件数。
const PROBE_FAIL_TTL: u64 = 6 * 3600;
const MAX_PROBE_FAILS: usize = 1024;

static LAST_DISCOVERY: AtomicU64 = AtomicU64::new(0);
static DISCOVERY_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn probe_failures() -> &'static std::sync::Mutex<HashMap<String, u64>> {
    static M: std::sync::OnceLock<std::sync::Mutex<HashMap<String, u64>>> = std::sync::OnceLock::new();
    M.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn recently_failed(addr: &str, now: u64) -> bool {
    probe_failures()
        .lock()
        .ok()
        .and_then(|m| m.get(addr).copied())
        .is_some_and(|at| now.saturating_sub(at) < PROBE_FAIL_TTL)
}

fn remember_probe_failure(addr: &str, now: u64) {
    if let Ok(mut m) = probe_failures().lock() {
        if m.len() >= MAX_PROBE_FAILS {
            m.retain(|_, at| now.saturating_sub(*at) < PROBE_FAIL_TTL);
            if m.len() >= MAX_PROBE_FAILS {
                m.clear();
            }
        }
        m.insert(addr.to_string(), now);
    }
}

/// 候補を選ぶ: 教えてくれたノードの数が多い順、同じなら一覧の前の方(確かめた時刻が新しい)、
/// それも同じなら無作為。`lists` は各ノードの一覧、`seeds` は利用者のシード(最優先)。
pub(crate) fn rank_candidates(lists: &[Vec<String>], seeds: &[String], exclude: impl Fn(&str) -> bool, take: usize) -> Vec<String> {
    let mut score: HashMap<String, (usize, usize)> = HashMap::new();
    for s in seeds {
        let e = score.entry(s.clone()).or_insert((0, 0));
        e.0 += 1000;
    }
    for list in lists {
        let mut seen_here: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (i, a) in list.iter().take(PER_SOURCE).enumerate() {
            if !seen_here.insert(a.as_str()) {
                continue;
            }
            let e = score.entry(a.clone()).or_insert((0, usize::MAX));
            e.0 += 1;
            e.1 = e.1.min(i);
        }
    }
    let mut cands: Vec<(usize, usize, u64, String)> = score
        .into_iter()
        .filter(|(a, _)| kamelio_delivery::routable_discovered_addr(a) && !exclude(a))
        .map(|(a, (n, pos))| (n, pos, u64::from_le_bytes(kamelio_crypto::rng::random_bytes::<8>()), a))
        .collect();
    cands.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)).then(x.2.cmp(&y.2)));
    cands.into_iter().take(take).map(|(_, _, _, a)| a).collect()
}

/// 発見したノードを取り込む: 長く死んでいるものを外し、新しいものを足す。満杯なら
/// 続けてつながらないものと入れ替える。変わったら true。
pub(crate) fn adopt_discovered(d: &mut AppData, live: &[String], now: u64) -> bool {
    let before = d.discovered_nodes.clone();
    let dead_now: Vec<String> = d.discovered_nodes.iter().filter(|a| dead(d, a, now)).cloned().collect();
    d.discovered_nodes.retain(|a| !dead_now.contains(a));
    for a in live {
        if d.discovered_nodes.contains(a) || d.nodes.contains(a) {
            continue;
        }
        if d.discovered_nodes.len() < MAX_DISCOVERED {
            d.discovered_nodes.push(a.clone());
            // 確かめてつながった(長く死んでいるかの起点にする)。
            update(d, a, Event::Answered, now, true);
            continue;
        }
        // 満杯: 最も具合の悪い(続けてつながらない)ものと入れ替える。健康なものは入れ替えない。
        let worst = d
            .discovered_nodes
            .iter()
            .enumerate()
            .filter(|(_, x)| rank(d, x).0 == 2)
            .max_by_key(|(_, x)| rank(d, x).1)
            .map(|(i, _)| i);
        if let Some(i) = worst {
            d.discovered_nodes[i] = a.clone();
            update(d, a, Event::Answered, now, true);
        }
    }
    let nodes = d.nodes.clone();
    let discovered = d.discovered_nodes.clone();
    let lookup = d.lookup_nodes.clone();
    let seeds = seed_addrs();
    d.node_health
        .retain(|h| nodes.contains(&h.addr) || discovered.contains(&h.addr) || lookup.contains(&h.addr) || seeds.contains(&h.addr));
    d.discovered_nodes != before
}

/// ノード自動発見(PEX)。既知ノードに告知しつつ相手の一覧を集め、未知のアドレスは実際に
/// 接続してプロトコルを話せたものだけを採用する。採用したものは Vault に永続化する。
/// 間隔内なら何もしない。
///
/// 設計上の注意: 内容はベストエフォート(可用性レベル)。悪意あるノードが嘘のアドレスを
/// 教えることはできるが、オブジェクトの検証はすべてクライアント側の暗号検証で閉じるため、
/// 真正性には影響しない。
pub(crate) fn discover_nodes_maybe(app: &tauri::AppHandle, _state: &AppState) {
    let now = now();
    let last = LAST_DISCOVERY.load(Ordering::Relaxed);
    if now.saturating_sub(last) < DISCOVERY_INTERVAL {
        return;
    }
    if DISCOVERY_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    // 同時走行を防ぐため先に時刻を進める(失敗しても次は間隔後)。
    LAST_DISCOVERY.store(now, Ordering::Relaxed);
    let app_bg = app.clone();
    let spawned = crate::platform::spawn("kamelio-discover-nodes", move || {
        use tauri::Manager;
        struct DiscoveryGuard;
        impl Drop for DiscoveryGuard {
            fn drop(&mut self) {
                DISCOVERY_RUNNING.store(false, Ordering::SeqCst);
            }
        }
        let _guard = DiscoveryGuard;
        let state = app_bg.state::<AppState>();
        discover_nodes_run(&state, now);
    });
    if !spawned {
        DISCOVERY_RUNNING.store(false, Ordering::SeqCst);
    }
}

fn discover_nodes_run(state: &AppState, now: u64) {
    let own = own_node_addrs(state);
    let Some((gen, known, announce, all_known, route)) = (|| {
        let _persist = state.persist_lock.lock().ok()?;
        if !state.client.lock().map(|c| c.is_some()).unwrap_or(false) {
            return None;
        }
        let gen = state.session_gen.load(Ordering::SeqCst);
        let d = state.app_data.lock().ok()?;
        let known = effective_nodes(&d, &own);
        // 告知するのは公式と、発見して最近つながったノードだけ。手動で設定したノードは
        // 出さない(利用者の私的なノードを全ノードに配らない)。
        let mut announce: Vec<String> = builtin_seeds();
        for a in &d.discovered_nodes {
            if rank(&d, a).0 == 0
                && !announce.contains(a)
                && !is_own_node(a, &own)
                && !is_onion_node_addr(a)
                && kamelio_delivery::routable_discovered_addr(a)
            {
                announce.push(a.clone());
            }
        }
        let mut all: Vec<String> = d.nodes.clone();
        all.extend(d.discovered_nodes.iter().cloned());
        all.extend(d.lookup_nodes.iter().cloned());
        all.extend(known.iter().cloned());
        Some((gen, known, announce, all, NetRoute::from_data(&d)))
    })() else {
        return;
    };
    let same_session = || state.session_gen.load(Ordering::SeqCst) == gen;

    let fanout: Vec<String> = known.iter().take(DISCOVERY_FANOUT).cloned().collect();
    let query = |targets: &[String]| -> Vec<Vec<String>> {
        par_map(targets, |addr| {
            if !same_session() {
                return Vec::new();
            }
            let Ok(mut conn) = connect_node(state, addr, route) else { return Vec::new() };
            if !announce.is_empty() {
                let _ = conn.announce_nodes(&announce);
            }
            conn.list_nodes().unwrap_or_default()
        })
    };
    let mut lists = query(&fanout);
    if !same_session() {
        return;
    }

    // 2. 候補を選ぶ。利用者のシード(seeds.txt)は最優先、それ以外は複数のノードが教えた
    //    ものを優先し、最近確かめられなかったものは除く。
    let seeds = read_seed_file(state);
    let cands = rank_candidates(
        &lists,
        &seeds,
        |a| {
            all_known.iter().any(|k| k == a)
                || is_own_node(a, &own)
                || recently_failed(a, now)
        },
        DISCOVERY_PROBES,
    );
    lists.clear();
    if cands.is_empty() {
        prune_only(state, gen, now);
        return;
    }

    // 3. 並行して確かめる。接続して list_nodes を話せたものだけ採用。
    let ok: Vec<bool> = par_map(&cands, |c| {
        if !same_session() {
            return false;
        }
        connect_node(state, c, route)
            .ok()
            .is_some_and(|mut conn| conn.list_nodes().is_ok())
    });
    if !same_session() {
        return;
    }
    let mut live: Vec<String> = Vec::new();
    for (c, ok) in cands.iter().zip(ok) {
        if ok {
            live.push(c.clone());
        } else {
            remember_probe_failure(c, now);
        }
    }
    let Ok(_persist) = state.persist_lock.lock() else { return };
    if !same_session() || !state.client.lock().map(|c| c.is_some()).unwrap_or(false) {
        return;
    }
    if let Ok(true) = with_app_data(state, |d| adopt_discovered(d, &live, now)) {
        let _ = crate::persist_vault_locked(state);
    }
}

/// 候補が無い回も、長く死んでいる発見ノードは外す。
fn prune_only(state: &AppState, gen: u64, now: u64) {
    let Ok(_persist) = state.persist_lock.lock() else { return };
    if state.session_gen.load(Ordering::SeqCst) != gen
        || !state.client.lock().map(|c| c.is_some()).unwrap_or(false)
    {
        return;
    }
    if let Ok(true) = with_app_data(state, |d| adopt_discovered(d, &[], now)) {
        let _ = crate::persist_vault_locked(state);
    }
}

#[cfg(all(test, not(kamelio_web)))]
mod tests {
    use super::*;

    fn data() -> AppData {
        let mut d = AppData::new();
        d.nodes = vec!["1.1.1.1:1".into()];
        d.discovered_nodes = vec!["2.2.2.2:1".into(), "3.3.3.3:1".into(), "4.4.4.4:1".into()];
        d
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        assert_eq!(backoff_secs(0), 0);
        assert_eq!(backoff_secs(1), 0);
        assert_eq!(backoff_secs(2), 60);
        assert_eq!(backoff_secs(3), 120);
        assert_eq!(backoff_secs(50), BACKOFF_MAX_SECS);
    }

    #[test]
    fn failures_count_only_while_the_network_is_up() {
        let mut d = data();
        let a = "2.2.2.2:1";
        update(&mut d, a, Event::ConnectFailed, 100, false);
        update(&mut d, a, Event::ConnectFailed, 101, false);
        // オフライン中も失敗回数・fail_since は数えず失敗ノード扱い(rank 降格)にしないが、
        // 中継タイムアウトを毎回連打しないよう短い待機(cfail_until)だけは入れる。
        assert_eq!(health(&d, a).map(|h| h.fails), Some(0));
        assert_eq!(health(&d, a).map(|h| h.fail_since), Some(0));
        assert_eq!(rank(&d, a), (1, u32::MAX));
        assert!(backed_off(&d, a, 115));
        assert!(!backed_off(&d, a, 175), "オフライン中の待機は最大でも 74 秒で明ける");
        update(&mut d, a, Event::ConnectFailed, 200, true);
        update(&mut d, a, Event::ConnectFailed, 201, true);
        assert!(backed_off(&d, a, 202));
        assert!(!backed_off(&d, a, 201 + 60));
        assert_eq!(health(&d, a).map(|h| h.fail_since), Some(200));
        // オフライン中の失敗は既存のバックオフ期限を後ろへずらさない。
        assert!(backed_off(&d, a, 202));
        update(&mut d, a, Event::ConnectFailed, 230, false);
        assert!(!backed_off(&d, a, 262), "オフライン失敗で期限を延長しない");
        update(&mut d, a, Event::Connected(40), 300, true);
        assert!(!backed_off(&d, a, 301));
        assert_eq!(rank(&d, a), (0, 40));
        assert_eq!(health(&d, a).map(|h| h.fail_since), Some(0));
        // つながっても応答しないノードは、接続できたことで失敗の数を戻さない。
        let b = "3.3.3.3:1";
        update(&mut d, b, Event::Connected(5), 400, true);
        update(&mut d, b, Event::NoAnswer, 400, true);
        assert!(backed_off(&d, b, 401), "応答なしは 1 回でも間隔を空ける");
        assert!(!backed_off(&d, b, 460));
        for t in 401..403 {
            update(&mut d, b, Event::Connected(5), t, true);
            update(&mut d, b, Event::NoAnswer, t, true);
        }
        assert!(backed_off(&d, b, 403));
        update(&mut d, b, Event::Answered, 500, true);
        assert!(!backed_off(&d, b, 501));
        update(&mut d, b, Event::Connected(5), 502, true);
        assert_eq!(rank(&d, b).0, 0);
        // 記録の対象でないアドレス(候補)は記録しない。
        update(&mut d, "9.9.9.9:1", Event::ConnectFailed, 300, true);
        assert!(health(&d, "9.9.9.9:1").is_none());
    }

    #[test]
    fn no_answer_while_offline_bounds_retries_without_extending_existing_backoff() {
        let mut d = data();
        let b = "3.3.3.3:1";
        // 一度も応答が無い(Web のように接続確認の通信自体が無い)状態でも、応答なしを
        // 60 秒の間隔待ちにして死んだノードへ毎回フルタイムアウトを払わない。
        update(&mut d, b, Event::NoAnswer, 1000, false);
        assert_eq!(health(&d, b).map(|h| h.hung), Some(true));
        assert_eq!(health(&d, b).map(|h| h.fails), Some(0), "オフライン中は失敗回数を増やさない");
        assert!(backed_off(&d, b, 1001));
        assert!(!backed_off(&d, b, 1060));
        // オンライン中の応答なしは失敗回数を数え、短い間隔(60 秒)で空ける。
        update(&mut d, b, Event::NoAnswer, 1060, true);
        assert_eq!(health(&d, b).map(|h| h.hung), Some(true));
        assert_eq!(health(&d, b).map(|h| h.fails), Some(1));
        assert!(backed_off(&d, b, 1061));
        assert!(!backed_off(&d, b, 1120));
        // 待機中に届いたオフライン中の再失敗は期限を延ばさない。
        update(&mut d, b, Event::NoAnswer, 1080, false);
        assert!(!backed_off(&d, b, 1120));
        assert_eq!(health(&d, b).map(|h| h.last_fail), Some(1060));
        // 待機が明けてから試した応答なしには次の 60 秒を設定する。
        update(&mut d, b, Event::NoAnswer, 1120, false);
        assert_eq!(health(&d, b).map(|h| h.last_fail), Some(1120));
        assert!(backed_off(&d, b, 1121));
        assert!(!backed_off(&d, b, 1180));
    }

    #[test]
    fn network_restore_clears_backoff_immediately() {
        let mut d = data();
        let a = "2.2.2.2:1";
        update(&mut d, a, Event::ConnectFailed, 100, true);
        update(&mut d, a, Event::ConnectFailed, 101, true);
        assert!(backed_off(&d, a, 102));
        assert!(note_network_restored(&mut d, 103));
        assert!(!backed_off(&d, a, 103), "復帰後はバックオフを待たずに再接続できる");
        assert_eq!(health(&d, a).map(|h| h.fails), Some(0));
        // 実際の応答が無いのに LAST_ANY_OK は進まない(次の失敗が network_up 扱いで積まれないように)。
        assert_ne!(LAST_ANY_OK.load(Ordering::Relaxed), 103);
        // 失敗記録が無ければ変化なし(余分な Vault 書き込みを避ける)。
        assert!(!note_network_restored(&mut d, 104));
    }

    #[test]
    fn effective_order_puts_healthy_nodes_first_and_keeps_manual_first() {
        let mut d = data();
        update(&mut d, "2.2.2.2:1", Event::ConnectFailed, 10, true);
        update(&mut d, "2.2.2.2:1", Event::ConnectFailed, 11, true);
        update(&mut d, "3.3.3.3:1", Event::Connected(80), 12, true);
        update(&mut d, "4.4.4.4:1", Event::Connected(20), 13, true);
        update(&mut d, "1.1.1.1:1", Event::ConnectFailed, 14, true);
        let out = order_effective(&d, d.nodes.clone(), Vec::new(), d.discovered_nodes.clone(), 16);
        assert_eq!(out, vec!["1.1.1.1:1", "4.4.4.4:1", "3.3.3.3:1", "2.2.2.2:1"]);
        // 上限で残す顔ぶれは接続の記録で変えない(採用した順)。
        let out = order_effective(&d, d.nodes.clone(), Vec::new(), d.discovered_nodes.clone(), 3);
        assert_eq!(out, vec!["1.1.1.1:1", "3.3.3.3:1", "2.2.2.2:1"]);
    }

    #[test]
    fn dead_discovered_nodes_are_pruned_and_replaced() {
        let mut d = data();
        let now = 30 * 86400;
        update(&mut d, "2.2.2.2:1", Event::Connected(10), 1, true);
        for i in 0..DEAD_MIN_FAILS {
            update(&mut d, "2.2.2.2:1", Event::ConnectFailed, now - 86400 + u64::from(i), true);
        }
        // 失敗が 7 日続くまでは外さない(一度もつながった記録が無くても)。
        update(&mut d, "3.3.3.3:1", Event::ConnectFailed, now - 86400, true);
        for _ in 0..DEAD_MIN_FAILS {
            update(&mut d, "3.3.3.3:1", Event::ConnectFailed, now, true);
        }
        assert!(!adopt_discovered(&mut d, &[], now));
        assert!(adopt_discovered(&mut d, &[], now - 86400 + DEAD_AFTER_SECS));
        assert!(!d.discovered_nodes.contains(&"2.2.2.2:1".to_string()));
        assert!(health(&d, "2.2.2.2:1").is_none());
        // 満杯なら、続けてつながらないものとだけ入れ替える。
        d.discovered_nodes = (0..MAX_DISCOVERED).map(|i| format!("5.5.5.{i}:1")).collect();
        assert!(!adopt_discovered(&mut d, &["6.6.6.6:1".to_string()], now));
        // 1 回のタイムアウトでは入れ替えない(配送先から外れて届いたメッセージを取り逃さない)。
        update(&mut d, "5.5.5.3:1", Event::ConnectFailed, now, true);
        assert_eq!(rank(&d, "5.5.5.3:1").0, 1);
        assert!(!adopt_discovered(&mut d, &["6.6.6.6:1".to_string()], now));
        update(&mut d, "5.5.5.3:1", Event::ConnectFailed, now, true);
        assert!(adopt_discovered(&mut d, &["6.6.6.6:1".to_string()], now));
        assert_eq!(d.discovered_nodes[3], "6.6.6.6:1");
    }

    #[test]
    fn multiple_seeds_stay_effective_and_healthy_ones_sort_first() {
        let mut d = data();
        d.nodes.clear();
        d.discovered_nodes.clear();
        let seeds = vec![
            "8.8.8.8:1".to_string(),
            "9.9.9.9:1".to_string(),
            "1.0.0.1:1".to_string(),
        ];
        // テストでは builtin_seeds() が空なので、健康記録の対象として発見ノードにも入れておく。
        d.discovered_nodes = seeds.clone();
        // 9.9.9.9 が落ちていて 1.0.0.1 が速く、8.8.8.8 は未計測でも残る。
        update(&mut d, "9.9.9.9:1", Event::ConnectFailed, 10, true);
        update(&mut d, "9.9.9.9:1", Event::ConnectFailed, 11, true);
        update(&mut d, "1.0.0.1:1", Event::Connected(20), 12, true);
        let out = order_effective(&d, Vec::new(), seeds, Vec::new(), 16);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], "1.0.0.1:1");
        assert_eq!(out[1], "8.8.8.8:1");
        assert_eq!(out[2], "9.9.9.9:1");
    }

    #[test]
    fn onion_is_dropped_from_effective_nodes() {
        let mut d = data();
        let manual_onion = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:9393";
        d.nodes.push(manual_onion.into());
        d.discovered_nodes.push("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9393".into());
        let seeds = vec!["eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.onion:9393".to_string()];
        let out = order_effective(&d, d.nodes.clone(), seeds, d.discovered_nodes.clone(), 16);
        assert!(!out.iter().any(|a| a.contains(".onion:")), "onion は実効に入れない");
        assert_eq!(out.len(), 4);
        // clearnet が 1 つも無くても onion には接続できないので実効ノードは空。
        d.nodes = Vec::new();
        d.discovered_nodes = vec!["dddddddddddddddddddddddddddddddddddddddddddddddddddddd.onion:9393".into()];
        assert!(order_effective(&d, d.nodes.clone(), Vec::new(), d.discovered_nodes.clone(), 16).is_empty());
    }

    #[test]
    fn candidates_prefer_addresses_reported_by_more_nodes() {
        let lists = vec![
            vec!["7.7.7.1:1".to_string(), "7.7.7.2:1".to_string(), "127.0.0.1:1".to_string()],
            vec!["7.7.7.2:1".to_string(), "7.7.7.3:1".to_string()],
            vec!["7.7.7.2:1".to_string(), "7.7.7.2:1".to_string(), "7.7.7.3:1".to_string()],
        ];
        let seeds = vec!["8.8.8.8:1".to_string()];
        let got = rank_candidates(&lists, &seeds, |a| a == "7.7.7.1:1", 10);
        assert_eq!(got, vec!["8.8.8.8:1", "7.7.7.2:1", "7.7.7.3:1"]);
    }

    #[test]
    fn relay_error_classification_does_not_mark_node_hung() {
        use kamelio_net::client::{NetError, RELAY_DENIED_MSG, RELAY_TRANSIENT_MSG};
        let transient = NetError::Io(std::io::Error::other(RELAY_TRANSIENT_MSG));
        let denied = NetError::Io(std::io::Error::other(RELAY_DENIED_MSG));
        let dead = NetError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert_eq!(net_error_event(&NetError::NodeError("x".into())), Some(Event::Answered));
        assert_eq!(net_error_event(&transient), Some(Event::ConnectFailed));
        assert_eq!(net_error_event(&denied), None);
        assert_eq!(net_error_event(&dead), Some(Event::NoAnswer));

        let mut d = data();
        let a = "2.2.2.2:1";
        // 散発的な中継の一時失敗が 1 回だけでは hung にならず、60 秒の長いバックオフにも
        // 入らない(直後の連打だけを防ぐ 5 秒の短い間隔のみ)。
        update(&mut d, a, Event::ConnectFailed, 100, true);
        assert!(backed_off(&d, a, 101));
        assert!(!backed_off(&d, a, 105));
        assert!(!health(&d, a).unwrap().hung);
        update(&mut d, a, Event::Answered, 106, true);
        assert_eq!(health(&d, a).map(|h| h.fails), Some(0));
    }

    #[test]
    fn connect_failed_offline_backs_off_hammering_without_counting_node_failures() {
        let mut d = data();
        let a = "2.2.2.2:1";
        let b = "3.3.3.3:1";
        // ネットワーク全体が不通(1 度も応答成功なし)の状態で中継が 502/タイムアウトを返し続けても、
        // 45〜74 秒の間隔で再試行し、fails は 0 のままなのでノード自体の評価(rank)は下がらない。
        for t in 1000..1010 {
            update(&mut d, a, Event::ConnectFailed, t, false);
            update(&mut d, b, Event::ConnectFailed, t, false);
        }
        assert_eq!(health(&d, a).map(|h| h.fails), Some(0));
        assert!(backed_off(&d, a, 1044), "45〜74 秒のジッタ付き待機中は試さない");
        assert!(backed_off(&d, b, 1010));
        // ネットワーク復帰通知ですぐに解除できる。
        assert!(note_network_restored(&mut d, 1011));
        assert!(!backed_off(&d, a, 1011));
        assert!(!backed_off(&d, b, 1011));
    }
}

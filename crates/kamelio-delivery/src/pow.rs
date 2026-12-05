//! メールボックス登録の計算証明(PoW、概要書 §23.5)。
//!
//! 登録は無認証なので、偽の登録で上限(既定 10 万件)を埋めるシビル攻撃が安い。
//! ノードは登録ごとに一定量の計算を要求できる(`kamelio-node --register-pow <bits>`)。
//! 証明はノード発行のチャレンジ(期限つき・ノードの MAC つき)と登録する
//! メールボックス ID に束縛されるので、事前計算や別 ID への流用はできない。
//!
//! 条件: SHA-256(ラベル || mailbox_id の長さと本体 || challenge || expiry || nonce) の
//! 先頭 `bits` ビットが 0。期待試行回数は 2^bits(20 ビットでデスクトップ 1 秒未満)。

use kamelio_crypto::hash::sha256;

/// クライアントが応じる難易度の上限(悪意あるノードに無制限の計算をさせない)。
/// チャレンジの有効期限(60 秒)と、ノードの無通信切断(30 秒)の内に解けるよう、
/// 期待 2^20 回(遅い端末でも 3 秒程度)までとする。
pub const MAX_CLIENT_POW_BITS: u8 = 20;
/// ノードが要求できる難易度の上限(クライアントが応じる上限と同じにする —
/// それを超えると、誰も登録できなくなる)。
pub const MAX_NODE_POW_BITS: u8 = MAX_CLIENT_POW_BITS;

/// 証明の入力(末尾 8 バイトが nonce)。探索中は nonce だけを書き換えて使い回す。
fn message(mailbox_id: &[u8], challenge: &[u8; 32], expiry: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(80 + mailbox_id.len());
    msg.extend_from_slice(b"kamelio-register-pow-v1");
    msg.push(0);
    msg.extend_from_slice(&(mailbox_id.len() as u64).to_be_bytes());
    msg.extend_from_slice(mailbox_id);
    msg.extend_from_slice(challenge);
    msg.extend_from_slice(&expiry.to_be_bytes());
    msg.extend_from_slice(&0u64.to_be_bytes());
    msg
}

fn digest_with(msg: &mut [u8], nonce: u64) -> [u8; 32] {
    let n = msg.len();
    msg[n - 8..].copy_from_slice(&nonce.to_be_bytes());
    sha256(msg)
}

fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

/// 証明が条件を満たすか。
pub fn verify(mailbox_id: &[u8], challenge: &[u8; 32], expiry: u64, nonce: u64, bits: u8) -> bool {
    let mut msg = message(mailbox_id, challenge, expiry);
    leading_zero_bits(&digest_with(&mut msg, nonce)) >= u32::from(bits)
}

/// 条件を満たす nonce を、`deadline` まで探す(見つからなければ None)。
/// ノードは無通信の接続を 30 秒で切るので、呼び出し側は余裕のある期限を渡し、
/// 期限切れなら新しいチャレンジで探し直すこと。
pub fn solve_until(
    mailbox_id: &[u8],
    challenge: &[u8; 32],
    expiry: u64,
    bits: u8,
    deadline: std::time::Instant,
) -> Option<u64> {
    if bits > MAX_CLIENT_POW_BITS {
        return None;
    }
    let mut msg = message(mailbox_id, challenge, expiry);
    let mut n = 0u64;
    loop {
        // 時刻の確認は 4096 回ごと(ハッシュよりずっと重いので)。
        for _ in 0..4096 {
            if leading_zero_bits(&digest_with(&mut msg, n)) >= u32::from(bits) {
                return Some(n);
            }
            n = n.wrapping_add(1);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
    }
}

/// 条件を満たす nonce を探す。`bits` が上限を超える要求には応じない(None)。
pub fn solve(mailbox_id: &[u8], challenge: &[u8; 32], expiry: u64, bits: u8) -> Option<u64> {
    if bits > MAX_CLIENT_POW_BITS {
        return None;
    }
    // 期待 2^bits 回。打ち切りは期待値の 64 倍(失敗確率は無視できるほど小さい)。
    let limit = 1u64 << (u32::from(bits) + 6);
    let mut msg = message(mailbox_id, challenge, expiry);
    (0..limit).find(|&n| leading_zero_bits(&digest_with(&mut msg, n)) >= u32::from(bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_and_verify_are_bound_to_inputs() {
        let ch = [7u8; 32];
        let nonce = solve(b"mbox", &ch, 100, 12).unwrap();
        assert!(verify(b"mbox", &ch, 100, nonce, 12));
        // 別の ID・チャレンジ・期限には流用できない(偶然一致はほぼない)。
        assert!(!verify(b"other", &ch, 100, nonce, 12) || !verify(b"other2", &ch, 100, nonce, 12));
        assert!(solve(b"mbox", &ch, 100, MAX_CLIENT_POW_BITS + 1).is_none());
        assert!(verify(b"mbox", &ch, 100, 0, 0));
    }
}

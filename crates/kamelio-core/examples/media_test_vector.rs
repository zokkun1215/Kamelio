// メディア復号の JS/wasm 側路(ui/src/web)を検証するためのテストベクトルを出す。
// 参照・断片サイズ・暗号文 blob を 1 組印刷する(実行のたびに鍵が変わるので、
// テストには出力を固定で埋め込む)。
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    // PNG のマジックを持つ平文(sniff_mime が image/png と判定する形)。
    let mut plain = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    plain.extend((0..300u32).map(|i| (i * 7 + 3) as u8));
    let (blob, manifest) = kamelio_core::attachment::encrypt_attachment(&plain).unwrap();
    let pieces: Vec<&[u8]> = blob.chunks(200 * 1024).collect();
    let mut index = Vec::new();
    for p in &pieces {
        index.extend_from_slice(&kamelio_crypto::hash::sha256(p));
    }
    let index_hash = kamelio_crypto::hash::sha256(&index);
    println!("ref=km1|image/png|{}|{}|{}|{}|{}", manifest.plaintext_len, manifest.chunk_count, hex(&index_hash), hex(&manifest.key[..]), hex(&manifest.plaintext_hash));
    println!("plain={}", hex(&plain));
    println!("blob={}", hex(&blob));
}

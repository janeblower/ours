//! Xray uses arbitrary bytes as the BLAKE3 derive-key context. The upstream Rust
//! API accepts UTF-8 only. This bounded context-hash implementation follows the
//! BLAKE3 reference compression; key material hashing stays in the upstream crate.
use blake3::hazmat::HasherExt;
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}
fn compress(cv: [u32; 8], mut m: [u32; 16], counter: u64, len: u32, flags: u32) -> [u32; 8] {
    let mut s = [0; 16];
    s[..8].copy_from_slice(&cv);
    s[8..12].copy_from_slice(&IV[..4]);
    s[12] = counter as u32;
    s[13] = (counter >> 32) as u32;
    s[14] = len;
    s[15] = flags;
    for _ in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        m = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8].map(|i| m[i]);
    }
    std::array::from_fn(|i| s[i] ^ s[i + 8])
}
fn context(data: &[u8], counter: u64, root: bool) -> [u32; 8] {
    let flags = 32 | if root { 8 } else { 0 };
    if data.len() > 1024 {
        let chunks = data.len().div_ceil(1024);
        let split = chunks.next_power_of_two() / 2 * 1024;
        let mut block = [0; 16];
        block[..8].copy_from_slice(&context(&data[..split], counter, false));
        block[8..].copy_from_slice(&context(
            &data[split..],
            counter + (split / 1024) as u64,
            false,
        ));
        return compress(IV, block, 0, 64, flags | 4);
    }
    let mut cv = IV;
    let count = data.len().div_ceil(64).max(1);
    for i in 0..count {
        let chunk = &data[(i * 64).min(data.len())..((i + 1) * 64).min(data.len())];
        let mut bytes = [0; 64];
        bytes[..chunk.len()].copy_from_slice(chunk);
        let m = std::array::from_fn(|j| {
            u32::from_le_bytes(bytes[j * 4..j * 4 + 4].try_into().unwrap())
        });
        let f = 32 | if i == 0 { 1 } else { 0 } | if i + 1 == count { 2 | (flags & 8) } else { 0 };
        cv = compress(cv, m, counter, chunk.len() as u32, f);
    }
    cv
}
pub fn derive(ctx: &[u8], key: &[u8]) -> [u8; 32] {
    let words = context(ctx, 0, true);
    let mut context_key = [0; 32];
    for (chunk, w) in context_key.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&w.to_le_bytes());
    }
    let mut h = blake3::Hasher::new_from_context_key(&context_key);
    h.update(key);
    *h.finalize().as_bytes()
}
#[cfg(test)]
mod tests {
    #[test]
    fn upstream_vectors() {
        for n in [
            0, 1, 63, 64, 65, 1023, 1024, 1025, 1216, 2048, 4097, 16384, 16645, 32769,
        ] {
            let ctx = "a".repeat(n);
            assert_eq!(
                super::derive(ctx.as_bytes(), b"key"),
                blake3::derive_key(&ctx, b"key"),
                "context length {n}"
            );
        }
    }
}

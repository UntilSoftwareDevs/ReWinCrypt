//! Pure-Rust RFC 7914 SCrypt + WinCrypt key derivation.

/// Hardcoded 64-byte SCrypt salt extracted from `WinCrypt.exe`
/// (`<PrivateImplementationDetails>::$$method0x600008b-1`).
pub const WINCRYPT_SCRYPT_SALT: [u8; 64] = [
    0x34, 0xC6, 0xE3, 0x28, 0x3F, 0xDA, 0xBC, 0x13,
    0xD2, 0xB5, 0x32, 0x96, 0x91, 0x46, 0x85, 0xDB,
    0x96, 0x3F, 0x9C, 0x69, 0x9D, 0xCA, 0x40, 0x58,
    0x6D, 0x87, 0x94, 0x00, 0x0F, 0xAD, 0x78, 0x9C,
    0x98, 0xCC, 0xEA, 0x4E, 0x56, 0xEE, 0x6C, 0xCC,
    0xFA, 0x99, 0x11, 0x6D, 0x81, 0xC9, 0x67, 0xC9,
    0xB7, 0x74, 0xBC, 0x23, 0x9D, 0x25, 0xEA, 0xCE,
    0xD0, 0x68, 0x0C, 0xB3, 0xF8, 0x72, 0x3F, 0x47,
];

pub const WINCRYPT_SCRYPT_N: usize = 0x40000; // 262,144
pub const WINCRYPT_SCRYPT_R: usize = 8;
pub const WINCRYPT_SCRYPT_P: usize = 1;
pub const WINCRYPT_KEY_LEN: usize = 32;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_H0,
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

#[inline(always)]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Pre-padded HMAC-SHA256 state for fast repeated calls with the same key.
struct HmacSha256 {
    inner_base: Sha256,
    outer_base: Sha256,
}

impl HmacSha256 {
    fn new(key: &[u8]) -> Self {
        let mut k_pad = [0u8; 64];
        if key.len() > 64 {
            let hashed = Sha256::digest(key);
            k_pad[..32].copy_from_slice(&hashed);
        } else {
            k_pad[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k_pad[i];
            opad[i] ^= k_pad[i];
        }

        let mut inner_base = Sha256::new();
        inner_base.update(&ipad);
        let mut outer_base = Sha256::new();
        outer_base.update(&opad);
        Self { inner_base, outer_base }
    }

    fn compute_with_counter(&self, salt: &[u8], counter: u32) -> [u8; 32] {
        let mut inner = self.inner_base.clone();
        inner.update(salt);
        inner.update(&counter.to_be_bytes());
        let inner_hash = inner.finalize();

        let mut outer = self.outer_base.clone();
        outer.update(&inner_hash);
        outer.finalize()
    }
}

/// 1-iteration PBKDF2-HMAC-SHA256 used by SCrypt.
pub fn pbkdf2_hmac_sha256_iter1(password: &[u8], salt: &[u8], out: &mut [u8]) {
    let hmac = HmacSha256::new(password);
    let mut offset = 0usize;
    let mut block_idx = 1u32;
    while offset < out.len() {
        let u = hmac.compute_with_counter(salt, block_idx);
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&u[..take]);
        offset += take;
        block_idx += 1;
    }
}

#[inline(always)]
fn salsa20_8_core(b: &mut [u32; 16]) {
    let mut x = *b;
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$b] ^= x[$a].wrapping_add(x[$d]).rotate_left(7);
            x[$c] ^= x[$b].wrapping_add(x[$a]).rotate_left(9);
            x[$d] ^= x[$c].wrapping_add(x[$b]).rotate_left(13);
            x[$a] ^= x[$d].wrapping_add(x[$c]).rotate_left(18);
        };
    }
    for _ in 0..4 {
        // Column round
        qr!(0, 4, 8, 12);
        qr!(5, 9, 13, 1);
        qr!(10, 14, 2, 6);
        qr!(15, 3, 7, 11);
        // Row round
        qr!(0, 1, 2, 3);
        qr!(5, 6, 7, 4);
        qr!(10, 11, 8, 9);
        qr!(15, 12, 13, 14);
    }
    for i in 0..16 {
        b[i] = b[i].wrapping_add(x[i]);
    }
}

#[inline(always)]
fn block_mix(b: &[u32], y: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    let last_offset = (2 * r - 1) * 16;
    x.copy_from_slice(&b[last_offset..last_offset + 16]);

    for i in 0..(2 * r) {
        let src = &b[i * 16..i * 16 + 16];
        for k in 0..16 {
            x[k] ^= src[k];
        }
        salsa20_8_core(&mut x);
        let dst_idx = if i & 1 == 0 { i / 2 } else { r + i / 2 };
        y[dst_idx * 16..dst_idx * 16 + 16].copy_from_slice(&x);
    }
}

fn romix(b: &mut [u32], n: usize, r: usize) {
    assert!(n.is_power_of_two() && n > 1);
    let len = 32 * r;
    let mut v = vec![0u32; n * len];
    let mut y = vec![0u32; len];

    for i in 0..n {
        v[i * len..(i + 1) * len].copy_from_slice(b);
        block_mix(b, &mut y, r);
        b.copy_from_slice(&y);
    }

    let mask = n - 1;
    let int_word_idx = (2 * r - 1) * 16;
    for _ in 0..n {
        let j = (b[int_word_idx] as usize) & mask;
        let vj = &v[j * len..(j + 1) * len];
        for k in 0..len {
            b[k] ^= vj[k];
        }
        block_mix(b, &mut y, r);
        b.copy_from_slice(&y);
    }
}

/// RFC 7914 SCrypt key derivation function.
pub fn scrypt(password: &[u8], salt: &[u8], n: usize, r: usize, p: usize, dk_len: usize) -> Vec<u8> {
    assert!(n.is_power_of_two() && n > 1);
    assert!(r >= 1 && p >= 1);

    let block_bytes = 128 * r;
    let mut b = vec![0u8; p * block_bytes];
    pbkdf2_hmac_sha256_iter1(password, salt, &mut b);

    let block_words = 32 * r;
    let mut x = vec![0u32; block_words];
    for chunk in b.chunks_exact_mut(block_bytes) {
        for (i, word_bytes) in chunk.chunks_exact(4).enumerate() {
            x[i] = u32::from_le_bytes([word_bytes[0], word_bytes[1], word_bytes[2], word_bytes[3]]);
        }
        romix(&mut x, n, r);
        for (i, word) in x.iter().enumerate() {
            chunk[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    let mut dk = vec![0u8; dk_len];
    pbkdf2_hmac_sha256_iter1(password, &b, &mut dk);
    dk
}

/// Derives the 256-bit Twofish key using WinCrypt's default SCrypt parameters
/// (`Encoding.Unicode` UTF-16LE password, 64-byte hardcoded salt, N=262144, r=8, p=1).
pub fn derive_wincrypt_key(password: &str) -> [u8; WINCRYPT_KEY_LEN] {
    let mut pw_utf16le = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        pw_utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let dk = scrypt(
        &pw_utf16le,
        &WINCRYPT_SCRYPT_SALT,
        WINCRYPT_SCRYPT_N,
        WINCRYPT_SCRYPT_R,
        WINCRYPT_SCRYPT_P,
        WINCRYPT_KEY_LEN,
    );
    let mut key = [0u8; WINCRYPT_KEY_LEN];
    key.copy_from_slice(&dk);
    key
}

/// Derives a 128/192/256-bit Twofish key using WinCrypt's legacy `-altkeyexpansion` mode
/// (ASCII encoding, truncated or space-padded to 16, 24, or 32 bytes).
pub fn derive_legacy_key(password: &str) -> Vec<u8> {
    let utf16_len = password.encode_utf16().count();
    let mut bits = 128usize;
    while utf16_len * 8 > bits && bits < 256 {
        bits += 64;
    }
    let byte_len = bits / 8;

    let mut key = Vec::with_capacity(byte_len);
    for unit in password.encode_utf16().take(byte_len) {
        key.push(if unit <= 0x7f { unit as u8 } else { b'?' });
    }
    while key.len() < byte_len {
        key.push(b' ');
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rfc7914_scrypt_vector() {
        let dk = scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 64);
        assert_eq!(
            to_hex(&dk),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2\
             d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn wincrypt_sample_key_vector() {
        let key = derive_wincrypt_key("123456");
        assert_eq!(
            to_hex(&key),
            "c482797b5987cfb21d6b348c2866fa503c8cd2b40e5b16918693873c003bd58d"
        );
    }

    #[test]
    fn legacy_key_sizes() {
        assert_eq!(derive_legacy_key("abc"), b"abc             ");
        assert_eq!(derive_legacy_key("1234567890123456"), b"1234567890123456");
        assert_eq!(
            derive_legacy_key("12345678901234567"),
            b"12345678901234567       "
        );
        assert_eq!(
            derive_legacy_key("1234567890123456789012345"),
            b"1234567890123456789012345       "
        );
        assert_eq!(
            derive_legacy_key("12345678901234567890123456789012extra"),
            b"12345678901234567890123456789012"
        );
    }
}

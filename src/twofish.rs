//! WinCrypt-compatible Twofish-NET implementation (128/192/256-bit keys, CBC mode).
//!
//! IMPORTANT: `Twofish_NET.TwofishBase` in `WinCrypt.exe` omits the final
//! `(x0, x1) <-> (x2, x3)` swap before output whitening in `blockEncrypt`
//! (and omits the initial swap in `blockDecrypt`). This implementation
//! reproduces that exact quirk so vaults are 100% binary-compatible.

const Q0_T: [[u8; 16]; 4] = [
    [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
    [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
    [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
    [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA],
];

const Q1_T: [[u8; 16]; 4] = [
    [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
    [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
    [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
    [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA],
];

const MDS: [[u8; 4]; 4] = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
];

const fn q_perm(x: u8, t: &[[u8; 16]; 4]) -> u8 {
    let a0 = (x >> 4) as usize;
    let b0 = (x & 0x0F) as usize;
    let a1 = a0 ^ b0;
    let b1 = a0 ^ ((b0 >> 1) | ((b0 & 1) << 3)) ^ ((8 * a0) & 0x0F);
    let a2 = t[0][a1] as usize;
    let b2 = t[1][b1] as usize;
    let a3 = a2 ^ b2;
    let b3 = a2 ^ ((b2 >> 1) | ((b2 & 1) << 3)) ^ ((8 * a2) & 0x0F);
    let a4 = t[2][a3];
    let b4 = t[3][b3];
    (b4 << 4) | a4
}

const fn build_q_table(t: &[[u8; 16]; 4]) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        table[i] = q_perm(i as u8, t);
        i += 1;
    }
    table
}

const Q: [[u8; 256]; 2] = [build_q_table(&Q0_T), build_q_table(&Q1_T)];

const fn gf_mul(mut a: u8, mut b: u8, poly: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= poly;
        }
        b >>= 1;
        i += 1;
    }
    res
}

const fn mds_col(col: usize, x: u8) -> u32 {
    let b0 = gf_mul(MDS[0][col], x, 0x69) as u32;
    let b1 = gf_mul(MDS[1][col], x, 0x69) as u32;
    let b2 = gf_mul(MDS[2][col], x, 0x69) as u32;
    let b3 = gf_mul(MDS[3][col], x, 0x69) as u32;
    b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

const fn build_mds_table(col: usize) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = mds_col(col, i as u8);
        i += 1;
    }
    t
}

const MDS_TABLE: [[u32; 256]; 4] = [
    build_mds_table(0),
    build_mds_table(1),
    build_mds_table(2),
    build_mds_table(3),
];

#[inline(always)]
fn mds_mul(y: [u8; 4]) -> u32 {
    MDS_TABLE[0][y[0] as usize]
        ^ MDS_TABLE[1][y[1] as usize]
        ^ MDS_TABLE[2][y[2] as usize]
        ^ MDS_TABLE[3][y[3] as usize]
}

#[inline(always)]
fn rs_rem(x: u32) -> u32 {
    let b = ((x >> 24) & 0xFF) as u8;
    let g2 = ((b as u32) << 1) ^ if (b & 0x80) != 0 { 0x14D } else { 0 };
    let g2 = g2 & 0xFF;
    let g3 = (((b as u32) >> 1) & 0x7F)
        ^ if (b & 1) != 0 { 0x14D >> 1 } else { 0 }
        ^ g2;
    (x << 8) ^ (g3 << 24) ^ (g2 << 16) ^ (g3 << 8) ^ (b as u32)
}

fn rs_mds_encode(k0: u32, k1: u32) -> u32 {
    let mut r = 0u32;
    for i in 0..2 {
        r ^= if i == 0 { k1 } else { k0 };
        for _ in 0..4 {
            r = rs_rem(r);
        }
    }
    r
}

fn h_func(x: u32, l: &[u32]) -> u32 {
    let k = l.len();
    let mut b = [
        (x & 0xFF) as u8,
        ((x >> 8) & 0xFF) as u8,
        ((x >> 16) & 0xFF) as u8,
        ((x >> 24) & 0xFF) as u8,
    ];
    if k == 4 {
        b[0] = Q[1][b[0] as usize] ^ (l[3] & 0xFF) as u8;
        b[1] = Q[0][b[1] as usize] ^ ((l[3] >> 8) & 0xFF) as u8;
        b[2] = Q[0][b[2] as usize] ^ ((l[3] >> 16) & 0xFF) as u8;
        b[3] = Q[1][b[3] as usize] ^ ((l[3] >> 24) & 0xFF) as u8;
    }
    if k >= 3 {
        b[0] = Q[1][b[0] as usize] ^ (l[2] & 0xFF) as u8;
        b[1] = Q[1][b[1] as usize] ^ ((l[2] >> 8) & 0xFF) as u8;
        b[2] = Q[0][b[2] as usize] ^ ((l[2] >> 16) & 0xFF) as u8;
        b[3] = Q[0][b[3] as usize] ^ ((l[2] >> 24) & 0xFF) as u8;
    }
    b[0] = Q[1][(Q[0][(Q[0][b[0] as usize] ^ (l[1] & 0xFF) as u8) as usize] ^ (l[0] & 0xFF) as u8) as usize];
    b[1] = Q[0][(Q[0][(Q[1][b[1] as usize] ^ ((l[1] >> 8) & 0xFF) as u8) as usize] ^ ((l[0] >> 8) & 0xFF) as u8) as usize];
    b[2] = Q[1][(Q[1][(Q[0][b[2] as usize] ^ ((l[1] >> 16) & 0xFF) as u8) as usize] ^ ((l[0] >> 16) & 0xFF) as u8) as usize];
    b[3] = Q[0][(Q[1][(Q[1][b[3] as usize] ^ ((l[1] >> 24) & 0xFF) as u8) as usize] ^ ((l[0] >> 24) & 0xFF) as u8) as usize];
    mds_mul(b)
}

/// WinCrypt-compatible Twofish block cipher (128/192/256-bit key).
#[derive(Clone)]
pub struct TwofishNet {
    subkeys: [u32; 40],
    sbox: [[u32; 256]; 4],
}

impl TwofishNet {
    pub fn new(key: &[u8]) -> Result<Self, String> {
        let k = match key.len() {
            16 => 2,
            24 => 3,
            32 => 4,
            other => return Err(format!("Invalid Twofish key length: {other} bytes (expected 16, 24, or 32)")),
        };

        let mut me = [0u32; 4];
        let mut mo = [0u32; 4];
        let mut s_keys = [0u32; 4];
        for i in 0..k {
            let base = i * 8;
            me[i] = u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
            mo[i] = u32::from_le_bytes([key[base + 4], key[base + 5], key[base + 6], key[base + 7]]);
            s_keys[k - 1 - i] = rs_mds_encode(me[i], mo[i]);
        }

        let mut subkeys = [0u32; 40];
        for i in 0..20usize {
            let p = (i as u32).wrapping_mul(0x0202_0202);
            let a = h_func(p, &me[..k]);
            let b = h_func(p.wrapping_add(0x0101_0101), &mo[..k]).rotate_left(8);
            subkeys[2 * i] = a.wrapping_add(b);
            subkeys[2 * i + 1] = a.wrapping_add(b.wrapping_mul(2)).rotate_left(9);
        }

        let s = &s_keys[..k];
        let mut sbox = [[0u32; 256]; 4];
        for x in 0..256usize {
            let mut y0 = x as u8;
            let mut y1 = x as u8;
            let mut y2 = x as u8;
            let mut y3 = x as u8;

            if k == 4 {
                y0 = Q[1][y0 as usize] ^ (s[3] & 0xFF) as u8;
                y1 = Q[0][y1 as usize] ^ ((s[3] >> 8) & 0xFF) as u8;
                y2 = Q[0][y2 as usize] ^ ((s[3] >> 16) & 0xFF) as u8;
                y3 = Q[1][y3 as usize] ^ ((s[3] >> 24) & 0xFF) as u8;
            }
            if k >= 3 {
                y0 = Q[1][y0 as usize] ^ (s[2] & 0xFF) as u8;
                y1 = Q[1][y1 as usize] ^ ((s[2] >> 8) & 0xFF) as u8;
                y2 = Q[0][y2 as usize] ^ ((s[2] >> 16) & 0xFF) as u8;
                y3 = Q[0][y3 as usize] ^ ((s[2] >> 24) & 0xFF) as u8;
            }
            y0 = Q[1][(Q[0][(Q[0][y0 as usize] ^ (s[1] & 0xFF) as u8) as usize] ^ (s[0] & 0xFF) as u8) as usize];
            y1 = Q[0][(Q[0][(Q[1][y1 as usize] ^ ((s[1] >> 8) & 0xFF) as u8) as usize] ^ ((s[0] >> 8) & 0xFF) as u8) as usize];
            y2 = Q[1][(Q[1][(Q[0][y2 as usize] ^ ((s[1] >> 16) & 0xFF) as u8) as usize] ^ ((s[0] >> 16) & 0xFF) as u8) as usize];
            y3 = Q[0][(Q[1][(Q[1][y3 as usize] ^ ((s[1] >> 24) & 0xFF) as u8) as usize] ^ ((s[0] >> 24) & 0xFF) as u8) as usize];

            sbox[0][x] = MDS_TABLE[0][y0 as usize];
            sbox[1][x] = MDS_TABLE[1][y1 as usize];
            sbox[2][x] = MDS_TABLE[2][y2 as usize];
            sbox[3][x] = MDS_TABLE[3][y3 as usize];
        }

        Ok(Self { subkeys, sbox })
    }

    #[inline(always)]
    fn g(&self, x: u32) -> u32 {
        self.sbox[0][(x & 0xFF) as usize]
            ^ self.sbox[1][((x >> 8) & 0xFF) as usize]
            ^ self.sbox[2][((x >> 16) & 0xFF) as usize]
            ^ self.sbox[3][((x >> 24) & 0xFF) as usize]
    }

    #[inline(always)]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut r0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) ^ self.subkeys[0];
        let mut r1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) ^ self.subkeys[1];
        let mut r2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) ^ self.subkeys[2];
        let mut r3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) ^ self.subkeys[3];

        for rnd in 0..16usize {
            let t0 = self.g(r0);
            let t1 = self.g(r1.rotate_left(8));
            r3 = r3.rotate_left(1);
            r2 ^= t0.wrapping_add(t1).wrapping_add(self.subkeys[2 * rnd + 8]);
            r3 ^= t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.subkeys[2 * rnd + 9]);
            r2 = r2.rotate_right(1);
            if rnd < 15 {
                core::mem::swap(&mut r0, &mut r2);
                core::mem::swap(&mut r1, &mut r3);
            }
        }

        // Twofish_NET quirk: no final swap before output whitening.
        r0 ^= self.subkeys[4];
        r1 ^= self.subkeys[5];
        r2 ^= self.subkeys[6];
        r3 ^= self.subkeys[7];

        block[0..4].copy_from_slice(&r0.to_le_bytes());
        block[4..8].copy_from_slice(&r1.to_le_bytes());
        block[8..12].copy_from_slice(&r2.to_le_bytes());
        block[12..16].copy_from_slice(&r3.to_le_bytes());
    }

    #[inline(always)]
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        // Twofish_NET quirk: no initial swap before output whitening undo.
        let mut r0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) ^ self.subkeys[4];
        let mut r1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) ^ self.subkeys[5];
        let mut r2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) ^ self.subkeys[6];
        let mut r3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) ^ self.subkeys[7];

        for rnd in (0..16usize).rev() {
            let t0 = self.g(r0);
            let t1 = self.g(r1.rotate_left(8));
            r2 = r2.rotate_left(1) ^ t0.wrapping_add(t1).wrapping_add(self.subkeys[2 * rnd + 8]);
            r3 = (r3 ^ t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.subkeys[2 * rnd + 9]))
                .rotate_right(1);
            if rnd > 0 {
                core::mem::swap(&mut r0, &mut r2);
                core::mem::swap(&mut r1, &mut r3);
            }
        }

        r0 ^= self.subkeys[0];
        r1 ^= self.subkeys[1];
        r2 ^= self.subkeys[2];
        r3 ^= self.subkeys[3];

        block[0..4].copy_from_slice(&r0.to_le_bytes());
        block[4..8].copy_from_slice(&r1.to_le_bytes());
        block[8..12].copy_from_slice(&r2.to_le_bytes());
        block[12..16].copy_from_slice(&r3.to_le_bytes());
    }
}

/// CBC-mode streaming encryptor for `TwofishNet`.
pub struct CbcEncryptor {
    cipher: TwofishNet,
    iv: [u8; 16],
}

impl CbcEncryptor {
    pub fn new(cipher: TwofishNet, iv: [u8; 16]) -> Self {
        Self { cipher, iv }
    }

    /// Encrypts `buf` in-place. `buf.len()` must be a multiple of 16.
    pub fn process_blocks(&mut self, buf: &mut [u8]) {
        assert_eq!(buf.len() % 16, 0);
        for chunk in buf.chunks_exact_mut(16) {
            for i in 0..16 {
                chunk[i] ^= self.iv[i];
            }
            let block: &mut [u8; 16] = chunk.try_into().unwrap();
            self.cipher.encrypt_block(block);
            self.iv = *block;
        }
    }
}

/// CBC-mode streaming decryptor for `TwofishNet`.
pub struct CbcDecryptor {
    cipher: TwofishNet,
    iv: [u8; 16],
}

impl CbcDecryptor {
    pub fn new(cipher: TwofishNet, iv: [u8; 16]) -> Self {
        Self { cipher, iv }
    }

    /// Decrypts `buf` in-place. `buf.len()` must be a multiple of 16.
    pub fn process_blocks(&mut self, buf: &mut [u8]) {
        assert_eq!(buf.len() % 16, 0);
        for chunk in buf.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = chunk.try_into().unwrap();
            let ct = *block;
            self.cipher.decrypt_block(block);
            for i in 0..16 {
                block[i] ^= self.iv[i];
            }
            self.iv = ct;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_key_sizes() {
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(17).wrapping_add(3)).collect();
            let iv = [0x11u8; 16];
            let original = b"0123456789abcdefHello, WinCrypt!Twofish_NET test".to_vec();
            assert_eq!(original.len() % 16, 0);

            let mut buf = original.clone();
            let mut enc = CbcEncryptor::new(TwofishNet::new(&key).unwrap(), iv);
            enc.process_blocks(&mut buf);
            assert_ne!(buf, original);

            let mut dec = CbcDecryptor::new(TwofishNet::new(&key).unwrap(), iv);
            dec.process_blocks(&mut buf);
            assert_eq!(buf, original);
        }
    }

    #[test]
    fn invalid_key_length_rejected() {
        assert!(TwofishNet::new(&[0u8; 15]).is_err());
        assert!(TwofishNet::new(&[0u8; 20]).is_err());
        assert!(TwofishNet::new(&[0u8; 33]).is_err());
    }
}

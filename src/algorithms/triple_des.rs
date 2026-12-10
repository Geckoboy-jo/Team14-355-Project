use super::Algorithm;
use super::helpers::{cbc_decrypt, cbc_encrypt, parse_key, to_hex};
use crate::random::random_bytes;

pub(super) struct TripleDes;

impl Algorithm for TripleDes {
    fn id(&self) -> u32 {
        4
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
        let key = triple_des_generate_key();
        Ok((triple_des_encrypt(content, &key)?, key))
    }

    fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
        triple_des_decrypt(content, key)
    }
}

// ---------------------------------------------------------------------
// Triple DES (FIPS 46-3 / NIST SP 800-67), 3-key, Encrypt-Decrypt-Encrypt
// DES splits a 64-bit block into halves and runs 16 Feistel rounds:
//     left, right = right, left ^ f(right, round_key)
// Decryption is identical with the round keys reversed. Triple DES runs
// DES three times:  C = E_k3(D_k2(E_k1(P)))  and  P = D_k1(E_k2(D_k3(C))).
// Table entries are bit positions, counted from 1 at the most significant bit.
// ---------------------------------------------------------------------

pub fn triple_des_generate_key() -> String {
    to_hex(&random_bytes(24))
}

pub fn triple_des_encrypt(content: &str, key: &str) -> Result<String, String> {
    let keys = triple_des_round_keys(key)?;
    Ok(cbc_encrypt(content.as_bytes(), 8, |block| {
        triple_des_block(block, &keys, false)
    }))
}

pub fn triple_des_decrypt(content: &str, key: &str) -> Result<String, String> {
    let keys = triple_des_round_keys(key)?;
    cbc_decrypt(content, 8, |block| triple_des_block(block, &keys, true))
}

/// Splits the 24-byte key into three DES keys and expands each one.
fn triple_des_round_keys(key: &str) -> Result<[[u64; 16]; 3], String> {
    let key = parse_key(key, 24, "Triple DES")?;
    Ok([0, 1, 2].map(|i| {
        des_round_keys(u64::from_be_bytes(
            key[8 * i..8 * i + 8].try_into().unwrap(),
        ))
    }))
}

fn triple_des_block(block: &mut [u8], keys: &[[u64; 16]; 3], decrypt: bool) {
    let mut b = u64::from_be_bytes(block.try_into().unwrap());
    if decrypt {
        b = des_block(b, &keys[2], true);
        b = des_block(b, &keys[1], false);
        b = des_block(b, &keys[0], true);
    } else {
        b = des_block(b, &keys[0], false);
        b = des_block(b, &keys[1], true);
        b = des_block(b, &keys[2], false);
    }
    block.copy_from_slice(&b.to_be_bytes());
}

/// One DES pass over a 64-bit block.
fn des_block(block: u64, round_keys: &[u64; 16], decrypt: bool) -> u64 {
    let block = des_permute(block, 64, &DES_IP);
    let (mut left, mut right) = ((block >> 32) as u32, block as u32);
    for i in 0..16 {
        let key = if decrypt {
            round_keys[15 - i]
        } else {
            round_keys[i]
        };
        (left, right) = (right, left ^ des_f(right, key));
    }
    des_permute(((right as u64) << 32) | left as u64, 64, &DES_FP)
}

/// The round function: expand to 48 bits, XOR the key, shrink back to
/// 32 bits through the eight S-boxes, then permute.
fn des_f(right: u32, key: u64) -> u32 {
    let bits = des_permute(right as u64, 32, &DES_E) ^ key;
    let mut out = 0u64;
    for (i, sbox) in DES_SBOXES.iter().enumerate() {
        let six = (bits >> (42 - 6 * i)) & 0x3f;
        let row = ((six & 0x20) >> 4) | (six & 1); // outer two bits
        let col = (six >> 1) & 0xf; // middle four bits
        out = (out << 4) | sbox[(row * 16 + col) as usize] as u64;
    }
    des_permute(out, 32, &DES_P) as u32
}

/// Builds the 16 48-bit round keys from one 64-bit DES key.
fn des_round_keys(key: u64) -> [u64; 16] {
    let key = des_permute(key, 64, &DES_PC1);
    let (mut c, mut d) = (key >> 28, key & 0x0fff_ffff);
    let rotate = |half: u64, n: u32| ((half << n) | (half >> (28 - n))) & 0x0fff_ffff;
    let mut keys = [0u64; 16];
    for (i, &shift) in DES_SHIFTS.iter().enumerate() {
        c = rotate(c, shift);
        d = rotate(d, shift);
        keys[i] = des_permute((c << 28) | d, 56, &DES_PC2);
    }
    keys
}

/// Picks bits out of `input` (which is `width` bits wide) in table order.
fn des_permute(input: u64, width: u32, table: &[u8]) -> u64 {
    table.iter().fold(0, |out, &pos| {
        (out << 1) | ((input >> (width - pos as u32)) & 1)
    })
}

/// Initial permutation.
const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// Final permutation (inverse of IP).
const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// Expansion: 32-bit half-block -> 48 bits.
const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// Permutation applied to the S-box output.
const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// Permuted choice 1: 64-bit key -> 56 bits (drops the parity bits).
const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2: 56-bit key state -> 48-bit round subkey.
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// How far the two 28-bit key halves rotate left in each round.
const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// The eight S-boxes, each 4 rows x 16 columns.
const DES_SBOXES: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::helpers::to_hex;

    #[test]
    fn des_known_answer() {
        let keys = des_round_keys(0x133457799BBCDFF1);
        assert_eq!(
            des_block(0x0123456789ABCDEF, &keys, false),
            0x85E813540F0AB405
        );
        assert_eq!(
            des_block(0x85E813540F0AB405, &keys, true),
            0x0123456789ABCDEF
        );
    }

    #[test]
    fn triple_des_matches_nist_sp_800_67() {
        let keys =
            triple_des_round_keys("0123456789abcdef23456789abcdef01456789abcdef0123").unwrap();
        let mut block = b"The qufc".to_vec();
        triple_des_block(&mut block, &keys, false);
        assert_eq!(to_hex(&block), "a826fd8ce53b855f");
    }

    #[test]
    fn round_trip_through_the_algorithm_trait() {
        for text in ["", "hi", "exactly16bytes!!", "Hello, CPTS 355! 🦀 Ünïcode"] {
            let (encrypted, key) = TripleDes.encrypt(text).unwrap();
            assert_eq!(TripleDes.decrypt(&encrypted, &key).unwrap(), text);
        }
    }

    #[test]
    fn malformed_ciphertext_is_an_error() {
        assert!(triple_des_decrypt("zz", &triple_des_generate_key()).is_err());
    }
}

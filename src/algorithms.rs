//Caesar, Vigenère, repeating-key XOR, SHA-256, HMAC, AES-GCM

// Some of these can be done by hand, others are more modern and it may be better to just use a
// crate for them rather than write them by hand.

use crate::random::random_u32;

pub trait Algorithm: Sync {
    fn id(&self) -> u32;
    fn encrypt(&self, content: &str) -> Result<(String, String), String>;
    fn decrypt(&self, content: &str, key: &str) -> Result<String, String>;
}

pub const RESERVED_ALGORITHM_ID: u32 = 1;
// IDs: 0 = Caesar, 1 = reserved, 2 = Vigenère, 3 = AES, 4 = Triple DES, 5 = Transposition
pub static ALGORITHMS: &[&dyn Algorithm] = &[&Caesar, &Vigenere, &Aes, &TripleDes, &Transposition];

struct Caesar;

impl Algorithm for Caesar {
    fn id(&self) -> u32 {
        0
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
        let shift = random_u32(0, 25);
        Ok((caesar_encrypt(content, shift), shift.to_string()))
    }

    fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
        let shift = key
            .parse::<u32>()
            .map_err(|_| "Caesar operation key must be an unsigned integer")?;
        Ok(caesar_decrypt(content, shift))
    }
}

struct Vigenere;

impl Algorithm for Vigenere {
    fn id(&self) -> u32 {
        2 // 1 is RESERVED_ALGORITHM_ID
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
        // random_u32 returns u32 and b'0' is u8; cast so the types match
        let key = (0..10)
            .map(|_| (b'0' + random_u32(0, 9) as u8) as char)
            .collect::<String>();
        Ok((vigenere_encrypt(key.clone(), content.to_string()), key))
    }

    fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
        // Check here so a bad key returns an Err instead of hitting the
        // assert! in vigenere_decrypt and crashing the caller.
        if key.is_empty() || !key.bytes().all(|digit| digit.is_ascii_digit()) {
            return Err("Vigenère key must contain one or more digits".to_string());
        }
        Ok(vigenere_decrypt(key.to_string(), content.to_string()))
    }
}

struct Transposition;

impl Algorithm for Transposition {
    fn id(&self) -> u32 {
        5
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
        let key = (0..5)
            .map(|_| (b'a' + random_u32(0, 25) as u8) as char)
            .collect::<String>();
        Ok((transposition_encrypt(key.clone(), content.to_string()), key))
    }

    fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
        Ok(transposition_decrypt(key.to_string(), content.to_string()))
    }
}

pub fn caesar_encrypt(content: &str, shift: u32) -> String {
    let shift = shift % 26;
    let mut encrypted = String::with_capacity(content.len());

    for c in content.chars() {
        encrypted.push(match c {
            'A'..='Z' => ((c as u32 - 'A' as u32 + shift) % 26 + 'A' as u32) as u8 as char,
            'a'..='z' => ((c as u32 - 'a' as u32 + shift) % 26 + 'a' as u32) as u8 as char,
            _ => c,
        });
    }

    encrypted
}

pub fn caesar_decrypt(content: &str, shift: u32) -> String {
    let shift = shift % 26;
    content
        .chars()
        .map(|c| match c {
            'A'..='Z' => ((c as u32 - 'A' as u32 + 26 - shift) % 26 + 'A' as u32) as u8 as char,
            'a'..='z' => ((c as u32 - 'a' as u32 + 26 - shift) % 26 + 'a' as u32) as u8 as char,
            _ => c,
        })
        .collect()
}

pub fn vigenere_encrypt(key: String, text: String) -> String {
    //Make sure the key isnt empty and only contains acii digits
    assert!(
        !key.is_empty() && key.bytes().all(|digit| digit.is_ascii_digit()),
        "Vigenère key must contain one or more digits"
    );

    let key = key.as_bytes();
    let mut key_index = 0;

    text.chars()
        .map(|character| match character {
            'A'..='Z' | 'a'..='z' => {
                let shift = (key[key_index % key.len()] - b'0') as u32;
                key_index += 1;
                let base = if character.is_ascii_uppercase() {
                    'A'
                } else {
                    'a'
                };
                ((character as u32 - base as u32 + shift) % 26 + base as u32) as u8 as char
            }
            _ => character,
        })
        .collect()
}

pub fn vigenere_decrypt(key: String, text: String) -> String {
    //Make sure the key isnt empty and only contains acii digits
    assert!(
        !key.is_empty() && key.bytes().all(|digit| digit.is_ascii_digit()),
        "Vigenère key must contain one or more digits"
    );

    let key = key.as_bytes();
    let mut key_index = 0;

    text.chars()
        .map(|character| match character {
            'A'..='Z' | 'a'..='z' => {
                let shift = (key[key_index % key.len()] - b'0') as u32;
                key_index += 1;
                let base = if character.is_ascii_uppercase() {
                    'A'
                } else {
                    'a'
                };
                ((character as u32 - base as u32 + 26 - shift) % 26 + base as u32) as u8 as char
            }
            _ => character,
        })
        .collect()
}

pub fn transposition_encrypt(key: String, text: String) -> String {
    let key: Vec<char> = key.chars().collect();
    let text: Vec<char> = text.chars().collect();
    if key.is_empty() {
        return text.into_iter().collect();
    }

    let mut column_order: Vec<usize> = (0..key.len()).collect();
    column_order.sort_by_key(|&column| (key[column], column));

    let mut encrypted = String::with_capacity(text.len());
    for column in column_order {
        for index in (column..text.len()).step_by(key.len()) {
            encrypted.push(text[index]);
        }
    }
    encrypted
}

pub fn transposition_decrypt(key: String, text: String) -> String {
    let key: Vec<char> = key.chars().collect();
    let text: Vec<char> = text.chars().collect();
    if key.is_empty() {
        return text.into_iter().collect();
    }

    let mut column_order: Vec<usize> = (0..key.len()).collect();
    column_order.sort_by_key(|&column| (key[column], column));

    let full_rows = text.len() / key.len();
    let extra_columns = text.len() % key.len();
    let mut columns = vec![Vec::new(); key.len()];
    let mut offset = 0;
    for column in column_order {
        let column_len = full_rows + if column < extra_columns { 1 } else { 0 };
        columns[column].extend_from_slice(&text[offset..offset + column_len]);
        offset += column_len;
    }

    let mut decrypted = String::with_capacity(text.len());
    for row in 0..=full_rows {
        for column in 0..key.len() {
            if let Some(&character) = columns[column].get(row) {
                decrypted.push(character);
            }
        }
    }
    decrypted
}

#[cfg(test)]
mod tests {
    use super::{
        ALGORITHMS, caesar_decrypt, caesar_encrypt, transposition_decrypt,
        transposition_encrypt,
    };

    #[test]
    fn every_registered_algorithm_round_trips() {
        let original = "Hello, CPTS 355 Class! ";
        for algorithm in ALGORITHMS {
            let (encrypted, key) = algorithm.encrypt(original).unwrap();
            assert_eq!(
                algorithm.decrypt(&encrypted, &key).unwrap(),
                original,
                "id {}",
                algorithm.id()
            );
        }
    }

    #[test]
    fn caesar_round_trips_letters_and_preserves_other_characters() {
        let original = "Rust, 2026! Zz";
        let encrypted = caesar_encrypt(original, 29);
        assert_eq!(encrypted, "Uxvw, 2026! Cc");
        assert_eq!(caesar_decrypt(&encrypted, 29), original);
    }

    #[test]
    fn transposition_uses_key_order_and_round_trips_uneven_columns() {
        let key = "cab".to_string();
        let original = "abcdefg".to_string();
        let encrypted = transposition_encrypt(key.clone(), original.clone());

        assert_eq!(encrypted, "becfadg");
        assert_eq!(transposition_decrypt(key, encrypted), original);
    }

    #[test]
    fn transposition_handles_duplicate_key_characters_and_unicode() {
        let key = "aab".to_string();
        let original = "你好, Rust!".to_string();
        let encrypted = transposition_encrypt(key.clone(), original.clone());

        assert_eq!(transposition_decrypt(key, encrypted), original);
    }

    #[test]
    fn transposition_with_empty_key_preserves_text() {
        assert_eq!(
            transposition_encrypt(String::new(), "plain text".to_string()),
            "plain text"
        );
        assert_eq!(
            transposition_decrypt(String::new(), "plain text".to_string()),
            "plain text"
        );
    }
}

// =====================================================================
// AES-128 and Triple DES (written by hand, no crates)
//
// Both plug into the Algorithm trait like Caesar does. Their keys are hex
// strings (AES: 32 chars, Triple DES: 48 chars), and their output is a hex
// string: a random IV followed by the ciphertext, so the same text
// encrypts differently every time.
// =====================================================================

struct Aes;

impl Algorithm for Aes {
    fn id(&self) -> u32 {
        3
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
        let key = aes_generate_key();
        Ok((aes_encrypt(content, &key)?, key))
    }

    fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
        aes_decrypt(content, key)
    }
}

struct TripleDes;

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
// Shared helpers: hex, random bytes, and CBC mode with PKCS#7 padding.
// A block cipher only scrambles one fixed-size block (AES: 16 bytes,
// DES: 8 bytes). CBC chains the blocks together so a whole string can
// be encrypted, and padding fills out the last block.
// ---------------------------------------------------------------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// Turns a hex key into bytes, or explains what's wrong with it.
fn parse_key(key: &str, length: usize, name: &str) -> Result<Vec<u8>, String> {
    from_hex(key)
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| format!("{name} key must be {} hex characters", length * 2))
}

/// Random bytes for keys and IVs. `RandomState` is seeded by the OS, so it
/// beats a time-based seed, but it is not a cryptographically secure RNG.
fn random_bytes(count: usize) -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    (0..count)
        .map(|i| {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_usize(i);
            hasher.finish() as u8
        })
        .collect()
}

/// Pads the text, XORs each block with the previous ciphertext block
/// (the IV for the first one), encrypts it, and returns hex(IV + ciphertext).
fn cbc_encrypt(text: &[u8], block_size: usize, encrypt_block: impl Fn(&mut [u8])) -> String {
    let pad = block_size - text.len() % block_size;
    let mut data = text.to_vec();
    data.extend(std::iter::repeat_n(pad as u8, pad));

    let iv = random_bytes(block_size);
    let mut previous = iv.clone();
    for block in data.chunks_mut(block_size) {
        for (byte, prev) in block.iter_mut().zip(&previous) {
            *byte ^= prev;
        }
        encrypt_block(block);
        previous = block.to_vec();
    }
    to_hex(&iv) + &to_hex(&data)
}

/// Reverses `cbc_encrypt`. Fails on malformed input or a wrong key.
fn cbc_decrypt(
    hex: &str,
    block_size: usize,
    decrypt_block: impl Fn(&mut [u8]),
) -> Result<String, String> {
    let mut data = from_hex(hex).ok_or("ciphertext must be a hex string")?;
    if data.len() < 2 * block_size || data.len() % block_size != 0 {
        return Err("ciphertext has the wrong length".to_string());
    }
    let mut previous = data[..block_size].to_vec(); // the IV
    let mut text = Vec::new();
    for block in data[block_size..].chunks_mut(block_size) {
        let ciphertext_block = block.to_vec();
        decrypt_block(block);
        for (byte, prev) in block.iter_mut().zip(&previous) {
            *byte ^= prev;
        }
        text.extend_from_slice(block);
        previous = ciphertext_block;
    }

    // Remove the padding; bad padding almost always means a wrong key.
    let pad = text[text.len() - 1] as usize;
    if pad == 0 || pad > block_size || !text.ends_with(&vec![pad as u8; pad]) {
        return Err("decryption failed (wrong key?)".to_string());
    }
    text.truncate(text.len() - pad);
    String::from_utf8(text).map_err(|_| "decryption failed (wrong key?)".to_string())
}

// ---------------------------------------------------------------------
// AES-128 (FIPS-197)
// The 16-byte block is a 4x4 grid filled column by column. Each of the
// 10 rounds does SubBytes, ShiftRows, MixColumns (skipped in the last
// round), and AddRoundKey. Decryption runs the inverse steps backwards.
// ---------------------------------------------------------------------

pub fn aes_generate_key() -> String {
    to_hex(&random_bytes(16))
}

pub fn aes_encrypt(content: &str, key: &str) -> Result<String, String> {
    let round_keys = aes_round_keys(&parse_key(key, 16, "AES")?);
    Ok(cbc_encrypt(content.as_bytes(), 16, |block| {
        aes_encrypt_block(block, &round_keys)
    }))
}

pub fn aes_decrypt(content: &str, key: &str) -> Result<String, String> {
    let round_keys = aes_round_keys(&parse_key(key, 16, "AES")?);
    cbc_decrypt(content, 16, |block| aes_decrypt_block(block, &round_keys))
}

fn aes_encrypt_block(state: &mut [u8], round_keys: &[u8]) {
    aes_add_round_key(state, round_keys, 0);
    for round in 1..=10 {
        aes_sub_bytes(state, false);
        aes_shift_rows(state, false);
        if round != 10 {
            aes_mix_columns(state, false);
        }
        aes_add_round_key(state, round_keys, round);
    }
}

fn aes_decrypt_block(state: &mut [u8], round_keys: &[u8]) {
    aes_add_round_key(state, round_keys, 10);
    for round in (0..10).rev() {
        aes_shift_rows(state, true);
        aes_sub_bytes(state, true);
        aes_add_round_key(state, round_keys, round);
        if round != 0 {
            aes_mix_columns(state, true);
        }
    }
}

/// Expands the 16-byte key into 11 round keys (176 bytes, back to back).
fn aes_round_keys(key: &[u8]) -> Vec<u8> {
    let mut keys = key.to_vec();
    let mut rcon = 1u8;
    while keys.len() < 176 {
        let n = keys.len();
        let mut word = [keys[n - 4], keys[n - 3], keys[n - 2], keys[n - 1]];
        if n % 16 == 0 {
            // Rotate left by one byte, run through the S-box, mix in rcon.
            word = [
                AES_SBOX[word[1] as usize] ^ rcon,
                AES_SBOX[word[2] as usize],
                AES_SBOX[word[3] as usize],
                AES_SBOX[word[0] as usize],
            ];
            rcon = xtime(rcon);
        }
        for byte in word {
            keys.push(keys[keys.len() - 16] ^ byte);
        }
    }
    keys
}

fn aes_add_round_key(state: &mut [u8], round_keys: &[u8], round: usize) {
    for (byte, key) in state
        .iter_mut()
        .zip(&round_keys[16 * round..16 * round + 16])
    {
        *byte ^= key;
    }
}

fn aes_sub_bytes(state: &mut [u8], inverse: bool) {
    let table = if inverse { &AES_INV_SBOX } else { &AES_SBOX };
    for byte in state.iter_mut() {
        *byte = table[*byte as usize];
    }
}

/// Row r rotates left by r (right by r when inverting).
fn aes_shift_rows(state: &mut [u8], inverse: bool) {
    let old = state.to_vec();
    for row in 1..4 {
        let shift = if inverse { 4 - row } else { row };
        for col in 0..4 {
            state[row + 4 * col] = old[row + 4 * ((col + shift) % 4)];
        }
    }
}

/// Multiplies each column by a fixed matrix in GF(2^8).
fn aes_mix_columns(state: &mut [u8], inverse: bool) {
    let m = if inverse {
        [14, 11, 13, 9]
    } else {
        [2, 3, 1, 1]
    };
    for col in state.chunks_mut(4) {
        let a = [col[0], col[1], col[2], col[3]];
        for i in 0..4 {
            col[i] = (0..4).fold(0, |sum, j| sum ^ gmul(a[j], m[(j + 4 - i) % 4]));
        }
    }
}

/// Multiply by 2 in GF(2^8), reducing by the AES polynomial.
fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

/// General multiplication in GF(2^8).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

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
mod block_cipher_tests {
    use super::*;

    #[test]
    fn aes_matches_fips_197() {
        let round_keys = aes_round_keys(&from_hex("000102030405060708090a0b0c0d0e0f").unwrap());
        let mut block = from_hex("00112233445566778899aabbccddeeff").unwrap();
        aes_encrypt_block(&mut block, &round_keys);
        assert_eq!(to_hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
        aes_decrypt_block(&mut block, &round_keys);
        assert_eq!(to_hex(&block), "00112233445566778899aabbccddeeff");
    }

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
            for algorithm in [&Aes as &dyn Algorithm, &TripleDes] {
                let (encrypted, key) = algorithm.encrypt(text).unwrap();
                assert_eq!(algorithm.decrypt(&encrypted, &key).unwrap(), text);
            }
        }
    }

    #[test]
    fn wrong_or_malformed_key_is_an_error() {
        let (encrypted, _) = Aes.encrypt("secret").unwrap();
        assert_ne!(
            aes_decrypt(&encrypted, &aes_generate_key()).ok().as_deref(),
            Some("secret")
        );
        assert!(
            aes_encrypt("hi", "not hex")
                .unwrap_err()
                .contains("32 hex characters")
        );
        assert!(triple_des_decrypt("zz", &triple_des_generate_key()).is_err());
    }
}

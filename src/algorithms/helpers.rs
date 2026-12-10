use crate::random::random_bytes;

// =====================================================================
// AES-128 and Triple DES (written by hand, no crates)
//
// Both plug into the Algorithm trait like Caesar does. Their keys are hex
// strings (AES: 32 chars, Triple DES: 48 chars), and their output is a hex
// string: a random IV followed by the ciphertext, so the same text
// encrypts differently every time.
// =====================================================================

// ---------------------------------------------------------------------
// Shared helpers: hex, key parsing, and CBC mode with PKCS#7 padding.
// A block cipher only scrambles one fixed-size block (AES: 16 bytes,
// DES: 8 bytes). CBC chains the blocks together so a whole string can
// be encrypted, and padding fills out the last block.
// ---------------------------------------------------------------------

pub(super) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// Turns a hex key into bytes, or explains what's wrong with it.
pub(super) fn parse_key(key: &str, length: usize, name: &str) -> Result<Vec<u8>, String> {
    from_hex(key)
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| format!("{name} key must be {} hex characters", length * 2))
}

/// Pads the text, XORs each block with the previous ciphertext block
/// (the IV for the first one), encrypts it, and returns hex(IV + ciphertext).
pub(super) fn cbc_encrypt(
    text: &[u8],
    block_size: usize,
    encrypt_block: impl Fn(&mut [u8]),
) -> String {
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
pub(super) fn cbc_decrypt(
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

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
pub static ALGORITHMS: &[&dyn Algorithm] = &[&Caesar];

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
        1
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
<<<<<<< Updated upstream
        let key = random_u32(0, 9).to_string();
=======
        let key = (0..10)
            .map(|_| (random_u32(0, 9) + b'0') as char)
            .collect::<String>();
>>>>>>> Stashed changes
        Ok((vigenere_encrypt(key.clone(), content.to_string()), key))
    }

    fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
<<<<<<< Updated upstream
        if key.is_empty() || !key.bytes().all(|digit| digit.is_ascii_digit()) {
            return Err("Vigenère key must contain one or more digits".to_string());
        }
=======
>>>>>>> Stashed changes
        Ok(vigenere_decrypt(key.to_string(), content.to_string()))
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

pub fn transposition_encrypt(key: String, text: String) -> String{
    ///todo
}

pub fn transposition_decrypt(key: String, text: String) -> String{
    ///todo
}

#[cfg(test)]
mod tests {
    use super::{caesar_decrypt, caesar_encrypt};

    #[test]
    fn caesar_round_trips_letters_and_preserves_other_characters() {
        let original = "Rust, 2026! Zz";
        let encrypted = caesar_encrypt(original, 29);
        assert_eq!(encrypted, "Uxvw, 2026! Cc");
        assert_eq!(caesar_decrypt(&encrypted, 29), original);
    }
}

use super::Algorithm;
use crate::random::random_u32;

pub(super) struct Vigenere;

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

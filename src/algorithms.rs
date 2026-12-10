//Caesar, Vigenère, repeating-key XOR, SHA-256, HMAC, AES-GCM

// Some of these can be done by hand, others are more modern and it may be better to just use a 
// crate for them rather than write them by hand.

pub fn caesar_encrypt(content: &str) -> (String, String) {
    let shift = shift % 26;
    let mut encrypted = String::with_capacity(content.len());

    for c in content.chars() {
        encrypted.push(match c {
            'A'..='Z' => ((c as u32 - 'A' as u32 + shift) % 26 + 'A' as u32) as u8 as char,
            'a'..='z' => ((c as u32 - 'a' as u32 + shift) % 26 + 'a' as u32) as u8 as char,
            _ => c,
        });
    }

    (encrypted, format!("{shift:02}"))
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
                let base = if character.is_ascii_uppercase() { 'A' } else { 'a' };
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
                let base = if character.is_ascii_uppercase() { 'A' } else { 'a' };
                ((character as u32 - base as u32 + 26 - shift) % 26 + base as u32) as u8
                    as char
            }
            _ => character,
        })
        .collect()
}
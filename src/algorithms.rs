//Caesar, Vigenère, repeating-key XOR, SHA-256, HMAC, AES-GCM

// Some of these can be done by hand, others are more modern and it may be better to just use a 
// crate for them rather than write them by hand.

pub fn caesar_encrypt(content: &str, shift: u32) -> (String, String) {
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

pub fn vigenere(key: uint32, text: String) -> String {

}
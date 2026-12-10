use super::Algorithm;
use crate::random::random_u32;

pub(super) struct Caesar;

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

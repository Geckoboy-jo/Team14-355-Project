use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manager {
    pub content: String,
    pub key: String,
}

impl Default for Manager {
    fn default() -> Self {
        Self::new()
    }
}

impl Manager {
    pub fn new() -> Self {
        Self {
            content: String::new(),
            key: String::new(),
        }
    }

    pub fn with_content(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            key: String::new(),
        }
    }

    pub fn encrypt(&mut self) -> &mut Self {
        let operations = random_u32(1, 3) as usize;
        let mut key = format!("{operations}");

        for operation in 0..operations {
            let algorithm = random_u32(0, 1);
            key.push_str(&algorithm.to_string());

            if algorithm == 0 {
                let shift = random_u32(1, 25);
                let (encrypted, _) = caesar_encrypt(&self.content, shift);
                self.content = encrypted;
                key.push_str(&format!("{shift:02}"));
            } else {
                self.content = reverse_string(&self.content);
            }

            let _ = operation;
        }

        self.key = key;
        self
    }

    pub fn decrypt(&mut self) -> &mut Self {
        let mut chars = self.key.chars();
        let Some(operation_count) = chars.next().and_then(|c| c.to_digit(10)) else {
            return self;
        };

        let mut key_remainder = String::new();
        key_remainder.extend(chars);
        if !key_remainder.is_ascii() {
            return self;
        }

        let mut position = 0usize;
        let mut operations = Vec::new();

        while position < key_remainder.len() && operations.len() < operation_count as usize {
            let bytes = key_remainder.as_bytes();
            if bytes[position] == b'0' {
                if position + 3 > key_remainder.len() {
                    return self;
                }
                let shift = key_remainder[position + 1..position + 3].parse::<u32>();
                let Ok(shift) = shift else {
                    return self;
                };
                operations.push((0, shift));
                position += 3;
            } else if bytes[position] == b'1' {
                operations.push((1, 0));
                position += 1;
            } else {
                return self;
            }
        }

        for (algorithm, shift) in operations.into_iter().rev() {
            match algorithm {
                0 => self.content = caesar_decrypt(&self.content, shift),
                1 => self.content = reverse_string(&self.content),
                _ => return self,
            }
        }
        self
    }

    pub fn encrypt_text(&mut self, content: impl Into<String>) -> String {
        self.content = content.into();
        self.encrypt();
        self.content.clone()
    }

    pub fn decrypt_text(&mut self, content: impl Into<String>, key: impl Into<String>) -> String {
        self.content = content.into();
        self.key = key.into();
        self.decrypt();
        self.content.clone()
    }
}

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

pub fn reverse_string(content: &str) -> String {
    content.chars().rev().collect()
}

pub fn CeasarEnc(content: String) -> (String, String) {
    let (encrypted, key) = caesar_encrypt(&content, random_u32(1, 25));
    (encrypted, key)
}

pub fn CeasarDec(content: String, key: String) -> String {
    key.parse::<u32>()
        .ok()
        .map(|shift| caesar_decrypt(&content, shift))
        .unwrap_or(content)
}

pub fn caesar_enc(content: &str, shift: u32) -> (String, String) {
    caesar_encrypt(content, shift)
}

pub fn caesar_dec(content: &str, key: &str) -> String {
    key.parse::<u32>()
        .ok()
        .map(|shift| caesar_decrypt(content, shift))
        .unwrap_or_else(|| content.to_string())
}

fn random_u32(min: u32, max: u32) -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    let mut seed = (nanos as u64) ^ 0xA076_1D65_7A6B_F5AF;
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;

    if max == min {
        min
    } else {
        min + (seed as u32 % (max - min + 1))
    }
}


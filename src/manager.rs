use std::time::{SystemTime, UNIX_EPOCH};
//file formate <key><content>
//key first digit is number of operations, then the numbers after represent the algorithems and key to that for example 
// 21'7'2'0' two operations first is ceasare with a shift of 7 second is a reverse operation with a placeholder "0"
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manager {
    pub content: String,
    pub key: String,
    pub numAlgorithms: u32,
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
            numAlgorithms: 2,
        }
    }

    pub fn with_content(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            key: String::new(),
            numAlgorithms: 2,
        }
    }

    pub fn encrypt(&mut self) -> &mut Self {
        let operations = random_u32(1, self.numAlgorithms+1) as usize;
        let mut key = format!("{operations}");

        for operation in 0..operations {
            let algorithm = random_u32(0, 1);
            key.push_str(&algorithm.to_string());

            if algorithm == 0 {
                let (encrypted, shift) = caesar_encrypt(&self.content);
                self.content = encrypted;
                key.push_str(&format!("'{shift}'"));
            } 
            else if algorithm == 1 {
                self.content = reverse_string(&self.content);
                key.push_str("'0'"); // Using "0" as a placeholder for the reverse operation
            }

            let _ = operation;
        }

        self.key = key;
        self.numAlgorithms = operations as u32;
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
                let end_pos = key_remainder[position + 1..].find('\'').unwrap_or(0) + position + 1;
                let shift = key_remainder[position + 1..end_pos].parse::<u32>();
                let Ok(shift) = shift else {
                    return self;
                };
                operations.push((0, shift));
                position = end_pos + 1;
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



pub fn reverse_string(content: &str) -> String {
    content.chars().rev().collect()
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


use super::Algorithm;
use crate::random::random_u32;

pub(super) struct Transposition;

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
    use super::{transposition_decrypt, transposition_encrypt};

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

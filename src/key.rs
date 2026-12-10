#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub algorithm_id: u32,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub operations: Vec<Operation>,
}

impl Key {
    pub fn new(operations: Vec<Operation>) -> Self {
        Self { operations }
    }

    pub fn encode(&self) -> String {
        let mut encoded = self.operations.len().to_string();
        for operation in &self.operations {
            encoded.push_str(&format!(" {} '", operation.algorithm_id));
            for character in operation.key.chars() {
                if character == '\\' || character == '\'' {
                    encoded.push('\\');
                }
                encoded.push(character);
            }
            encoded.push('\'');
        }
        encoded
    }

    pub fn parse(encoded: &str) -> Result<Self, String> {
        let mut parser = KeyParser::new(encoded);
        let operation_count = parser.parse_integer("operation count")?;
        let mut operations = Vec::new();

        for _ in 0..operation_count {
            let algorithm_id = u32::try_from(parser.parse_integer("algorithm id")?)
                .map_err(|_| "algorithm id is too large".to_string())?;
            let key = parser.parse_quoted_string()?;
            operations.push(Operation { algorithm_id, key });
        }

        parser.skip_whitespace();
        if !parser.is_at_end() {
            return Err("unexpected data after the final key operation".to_string());
        }

        Ok(Self { operations })
    }
}

struct KeyParser<'a> {
    input: &'a str,
    position: usize,
}

impl<'a> KeyParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, position: 0 }
    }

    fn parse_integer(&mut self, field: &str) -> Result<usize, String> {
        self.skip_whitespace();
        let start = self.position;
        while let Some(character) = self.remaining().chars().next() {
            if !character.is_ascii_digit() {
                break;
            }
            self.position += character.len_utf8();
        }
        if start == self.position {
            return Err(format!("expected {field}"));
        }
        self.input[start..self.position]
            .parse()
            .map_err(|_| format!("{field} is too large"))
    }

    fn parse_quoted_string(&mut self) -> Result<String, String> {
        self.skip_whitespace();
        if !self.remaining().starts_with('\'') {
            return Err("expected a single-quoted operation key".to_string());
        }
        self.position += 1;

        let mut key = String::new();
        while let Some(character) = self.remaining().chars().next() {
            self.position += character.len_utf8();
            match character {
                '\'' => return Ok(key),
                '\\' => {
                    let Some(escaped) = self.remaining().chars().next() else {
                        return Err("unterminated escape in operation key".to_string());
                    };
                    self.position += escaped.len_utf8();
                    key.push(escaped);
                }
                _ => key.push(character),
            }
        }
        Err("unterminated single-quoted operation key".to_string())
    }

    fn skip_whitespace(&mut self) {
        while let Some(character) = self.remaining().chars().next() {
            if !character.is_whitespace() {
                break;
            }
            self.position += character.len_utf8();
        }
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.position..]
    }

    fn is_at_end(&self) -> bool {
        self.position == self.input.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{Key, Operation};

    #[test]
    fn encodes_operation_count_ids_and_quoted_keys() {
        let key = Key::new(vec![
            Operation {
                algorithm_id: 0,
                key: "7".to_string(),
            },
            Operation {
                algorithm_id: 1,
                key: "0".to_string(),
            },
        ]);

        assert_eq!(key.encode(), "2 0 '7' 1 '0'");
    }

    #[test]
    fn encodes_and_parses_multiple_digit_operation_counts() {
        let operations = (0..12)
            .map(|algorithm_id| Operation {
                algorithm_id,
                key: algorithm_id.to_string(),
            })
            .collect();
        let key = Key::new(operations);
        let encoded = key.encode();

        assert!(encoded.starts_with("12 "));
        assert_eq!(Key::parse(&encoded).unwrap(), key);
    }

    #[test]
    fn quoted_keys_preserve_whitespace_quotes_and_backslashes() {
        let key = Key::new(vec![Operation {
            algorithm_id: 3,
            key: "key with 'quote' and \\ slash".to_string(),
        }]);

        assert_eq!(Key::parse(&key.encode()).unwrap(), key);
    }

    #[test]
    fn rejects_missing_or_extra_operations() {
        assert!(Key::parse("2 0 '3'").is_err());
        assert!(Key::parse("0 1 'unused'").is_err());
    }
}

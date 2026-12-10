use crate::algorithms::{ALGORITHMS, Algorithm, RESERVED_ALGORITHM_ID};
use crate::key::{Key, Operation};
use crate::random::random_u32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manager {
    pub content: String,
    pub key: String,
    pub num_algorithms: u32,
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
            num_algorithms: 2,
        }
    }

    pub fn with_content(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            key: String::new(),
            num_algorithms: 2,
        }
    }

    pub fn encrypt(&mut self) -> Result<&mut Self, String> {
        // AES and Triple DES roughly double the text each pass (hex output + IV + padding),
        // so a long chain grows exponentially. 8 keeps the worst case around tens of KB.
        let operation_count = random_u32(1, 8) as usize;
        let (encrypted, key) = encrypt_operations(&self.content, operation_count, ALGORITHMS)?;
        self.content = encrypted;
        self.num_algorithms = operation_count as u32;
        self.key = key.encode();
        Ok(self)
    }

    pub fn decrypt(&mut self) -> Result<&mut Self, String> {
        let parsed_key = Key::parse(&self.key)?;
        self.content = decrypt_operations(&self.content, &parsed_key, ALGORITHMS)?;
        Ok(self)
    }

    pub fn encrypt_text(&mut self, content: impl Into<String>) -> Result<String, String> {
        self.content = content.into();
        self.encrypt()?;
        Ok(self.content.clone())
    }

    pub fn decrypt_text(
        &mut self,
        content: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<String, String> {
        self.content = content.into();
        self.key = key.into();
        self.decrypt()?;
        Ok(self.content.clone())
    }
}

/// Encrypts `content` with `operation_count` steps, each picked at random from
/// `algorithms`. Pass your own list to choose which algorithms may be used;
/// `Manager` passes the built-in `ALGORITHMS`.
pub fn encrypt_operations(
    content: &str,
    operation_count: usize,
    algorithms: &[&dyn Algorithm],
) -> Result<(String, Key), String> {
    if algorithms.is_empty() {
        return Err("no encryption algorithms are available".to_string());
    }
    validate_registry(algorithms)?;
    let max_index = u32::try_from(algorithms.len() - 1)
        .map_err(|_| "too many encryption algorithms are registered")?;

    let mut operations = Vec::with_capacity(operation_count);
    let mut encrypted = content.to_string();
    for _ in 0..operation_count {
        let index = random_u32(0, max_index) as usize;
        let algorithm = algorithms[index];
        let (result, key) = algorithm.encrypt(&encrypted)?;
        encrypted = result;
        operations.push(Operation {
            algorithm_id: algorithm.id(),
            key,
        });
    }
    Ok((encrypted, Key::new(operations)))
}

/// Undoes `encrypt_operations`. `algorithms` must contain every algorithm
/// the key mentions.
pub fn decrypt_operations(
    content: &str,
    key: &Key,
    algorithms: &[&dyn Algorithm],
) -> Result<String, String> {
    validate_registry(algorithms)?;
    let mut decrypted = content.to_string();
    for operation in key.operations.iter().rev() {
        let algorithm = algorithms
            .iter()
            .find(|algorithm| algorithm.id() == operation.algorithm_id)
            .ok_or_else(|| {
                if operation.algorithm_id == RESERVED_ALGORITHM_ID {
                    format!("algorithm id {} is reserved", operation.algorithm_id)
                } else {
                    format!("unsupported algorithm id: {}", operation.algorithm_id)
                }
            })?;
        decrypted = algorithm.decrypt(&decrypted, &operation.key)?;
    }
    Ok(decrypted)
}

fn validate_registry(algorithms: &[&dyn Algorithm]) -> Result<(), String> {
    for (index, algorithm) in algorithms.iter().enumerate() {
        if algorithms[..index]
            .iter()
            .any(|other| other.id() == algorithm.id())
        {
            return Err(format!("duplicate algorithm id: {}", algorithm.id()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::algorithms::{ALGORITHMS, Algorithm, RESERVED_ALGORITHM_ID};

    use super::{Key, Manager, Operation, decrypt_operations, encrypt_operations};

    struct Prefix;

    impl Algorithm for Prefix {
        fn id(&self) -> u32 {
            42
        }

        fn encrypt(&self, content: &str) -> Result<(String, String), String> {
            Ok((format!("x{content}"), "x".to_string()))
        }

        fn decrypt(&self, content: &str, key: &str) -> Result<String, String> {
            content
                .strip_prefix(key)
                .map(str::to_string)
                .ok_or_else(|| "missing prefix".to_string())
        }
    }

    #[test]
    fn encryption_round_trips_using_serialized_key() {
        let original = "A mixed-case message, with punctuation! 2026";
        let mut manager = Manager::with_content(original);

        manager.encrypt().unwrap();
        let encrypted = manager.content.clone();
        let key = manager.key.clone();
        assert!(key.starts_with(&format!("{} ", manager.num_algorithms)));
        assert!(
            Key::parse(&key)
                .unwrap()
                .operations
                .iter()
                .all(|operation| ALGORITHMS.iter().any(|a| a.id() == operation.algorithm_id))
        );

        manager.decrypt().unwrap();
        assert_eq!(manager.content, original);

        assert_eq!(
            Manager::new().decrypt_text(encrypted, key).unwrap(),
            original
        );
    }

    #[test]
    fn decrypts_in_reverse_order_of_encryption() {
        let original = "Order matters!";
        let prefix = Prefix;
        let (prefixed, prefix_key) = prefix.encrypt(original).unwrap();
        let encrypted = crate::algorithms::caesar_encrypt(&prefixed, 7);
        let key = Key::new(vec![
            Operation {
                algorithm_id: prefix.id(),
                key: prefix_key,
            },
            Operation {
                algorithm_id: 0,
                key: "7".to_string(),
            },
        ]);

        assert_eq!(
            decrypt_operations(&encrypted, &key, &[&prefix, ALGORITHMS[0]]).unwrap(),
            original
        );
    }

    #[test]
    fn new_registered_method_round_trips_without_manager_changes() {
        let prefix = Prefix;
        let (encrypted, key) = encrypt_operations("test", 2, &[&prefix]).unwrap();
        assert_eq!(key.operations.len(), 2);
        assert_eq!(
            decrypt_operations(&encrypted, &key, &[&prefix]).unwrap(),
            "test"
        );
    }

    #[test]
    fn duplicate_algorithm_ids_are_rejected() {
        let prefix = Prefix;
        let algorithms: &[&dyn Algorithm] = &[&prefix, &prefix];
        assert!(encrypt_operations("test", 1, algorithms).is_err());
        assert!(decrypt_operations("test", &Key::new(vec![]), algorithms).is_err());
    }

    #[test]
    fn reserved_method_is_rejected_without_changing_content() {
        let mut manager = Manager::with_content("unchanged");
        manager.key = format!("1 {RESERVED_ALGORITHM_ID} '0'");

        assert!(manager.decrypt().unwrap_err().contains("reserved"));
        assert_eq!(manager.content, "unchanged");
    }

    #[test]
    fn invalid_key_does_not_partially_decrypt_content() {
        let mut manager = Manager {
            content: "unchanged".to_string(),
            key: "2 0 '3' 99 'x'".to_string(),
            num_algorithms: 2,
        };

        assert!(manager.decrypt().is_err());
        assert_eq!(manager.content, "unchanged");
    }

    #[test]
    fn chains_every_registered_algorithm_once() {
        // Builds a key that uses each algorithm in ALGORITHMS exactly once, so
        // every algorithm file is exercised through the manager on each run.
        let original = "Every algorithm, chained! 2026";
        let mut text = original.to_string();
        let mut operations = Vec::new();
        for algorithm in ALGORITHMS {
            let (encrypted, key) = algorithm.encrypt(&text).unwrap();
            text = encrypted;
            operations.push(Operation {
                algorithm_id: algorithm.id(),
                key,
            });
        }
        let key = Key::new(operations).encode();
        assert_eq!(Manager::new().decrypt_text(text, key).unwrap(), original);
    }
}

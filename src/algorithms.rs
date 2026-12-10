//Caesar, Vigenère, repeating-key XOR, SHA-256, HMAC, AES-GCM

// Some of these can be done by hand, others are more modern and it may be better to just use a
// crate for them rather than write them by hand.

mod aes;
mod caesar;
mod helpers;
mod transposition;
mod triple_des;
mod vigenere;

pub use aes::{aes_decrypt, aes_encrypt, aes_generate_key};
pub use caesar::{caesar_decrypt, caesar_encrypt};
pub use transposition::{transposition_decrypt, transposition_encrypt};
pub use triple_des::{triple_des_decrypt, triple_des_encrypt, triple_des_generate_key};
pub use vigenere::{vigenere_decrypt, vigenere_encrypt};

pub trait Algorithm: Sync {
    fn id(&self) -> u32;
    fn encrypt(&self, content: &str) -> Result<(String, String), String>;
    fn decrypt(&self, content: &str, key: &str) -> Result<String, String>;
}

pub const RESERVED_ALGORITHM_ID: u32 = 1;
// IDs: 0 = Caesar, 1 = reserved, 2 = Vigenère, 3 = AES, 4 = Triple DES, 5 = Transposition
pub static ALGORITHMS: &[&dyn Algorithm] = &[
    &caesar::Caesar,
    &vigenere::Vigenere,
    &aes::Aes,
    &triple_des::TripleDes,
    &transposition::Transposition,
];

#[cfg(test)]
mod tests {
    use super::ALGORITHMS;

    #[test]
    fn every_registered_algorithm_round_trips() {
        let original = "Hello, CPTS 355 Class! ";
        for algorithm in ALGORITHMS {
            let (encrypted, key) = algorithm.encrypt(original).unwrap();
            assert_eq!(
                algorithm.decrypt(&encrypted, &key).unwrap(),
                original,
                "id {}",
                algorithm.id()
            );
        }
    }
}

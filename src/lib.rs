//! Team 14's encryption library.
//!
//! The quickest way in is the two functions below:
//!
//! ```
//! let (ciphertext, key) = Team14_355_Project::encrypt("attack at dawn").unwrap();
//! let plaintext = Team14_355_Project::decrypt(&ciphertext, &key).unwrap();
//! assert_eq!(plaintext, "attack at dawn");
//! ```
//!
//! `encrypt` runs the text through a random chain of the built-in
//! algorithms and returns the ciphertext plus a key that records which
//! algorithms ran, in order, with their individual keys. Anything that
//! implements the [`Algorithm`] trait can join the chain.

pub mod algorithms;
pub mod key;
pub mod manager;
mod random;

pub use algorithms::{ALGORITHMS, Algorithm};
pub use key::Key;
pub use manager::{Manager, decrypt_operations, encrypt_operations};

/// Encrypts `text` with a random chain of the built-in algorithms.
/// Returns `(ciphertext, key)`; keep the key secret, it's needed to decrypt.
pub fn encrypt(text: &str) -> Result<(String, String), String> {
    let mut manager = Manager::with_content(text);
    manager.encrypt()?;
    Ok((manager.content, manager.key))
}

/// Decrypts what [`encrypt`] produced.
pub fn decrypt(ciphertext: &str, key: &str) -> Result<String, String> {
    Manager::new().decrypt_text(ciphertext, key)
}

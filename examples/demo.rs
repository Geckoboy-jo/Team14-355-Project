//! Demo of the encryption library.  Run with:  cargo run --example demo
//!
//! Part 1 uses the library as-is. Part 2 shows the modular design: a new
//! algorithm is added here, outside the library, without changing any
//! library code.

use Team14_355_Project::{ALGORITHMS, Algorithm, Manager, decrypt_operations, encrypt_operations};

fn main() -> Result<(), String> {
    // ---------------------------------------------------------------
    // Part 1: using the library
    // ---------------------------------------------------------------
    println!("== 1. One call each way ==");
    let message = "Meet at the library at 5pm";
    let (ciphertext, key) = Team14_355_Project::encrypt(message)?;
    println!("plaintext:  {message}");
    println!("ciphertext: {}", preview(&ciphertext));
    println!("key:        {}", preview(&key));
    println!(
        "decrypted:  {}",
        Team14_355_Project::decrypt(&ciphertext, &key)?
    );

    // The key records the chain: "<steps> <algorithm id> '<key>' ...".
    // Decryption replays it backwards. Same message, different chain each time:
    println!("\n== 2. Every run picks a different chain ==");
    for _ in 0..3 {
        let (_, key) = Team14_355_Project::encrypt(message)?;
        println!(
            "{} steps, algorithm ids: {:?}",
            steps(&key).len(),
            steps(&key)
        );
    }

    // The Manager object does the same thing, step by step.
    println!("\n== 3. Using the Manager directly ==");
    let mut manager = Manager::with_content("Manager demo text");
    manager.encrypt()?;
    println!(
        "after encrypt: {} ({} steps)",
        preview(&manager.content),
        manager.num_algorithms
    );
    manager.decrypt()?;
    println!("after decrypt: {}", manager.content);

    // ---------------------------------------------------------------
    // Part 2: modularity -- add an algorithm without touching the library
    // ---------------------------------------------------------------
    println!("\n== 4. Plugging in a new algorithm ==");

    // Any type implementing the Algorithm trait works. Atbash is defined at the
    // bottom of this file. Here it joins the built-in algorithms in a custom list.
    let mut my_algorithms: Vec<&dyn Algorithm> = ALGORITHMS.to_vec();
    my_algorithms.push(&Atbash);

    // Or restrict the chain to just the algorithms you choose:
    let only_atbash: [&dyn Algorithm; 1] = [&Atbash];

    let (encrypted, key) = encrypt_operations("Hello, Atbash!", 1, &only_atbash)?;
    println!("Atbash only:  {encrypted}   key: {}", key.encode());
    println!(
        "decrypted:    {}",
        decrypt_operations(&encrypted, &key, &only_atbash)?
    );

    let (encrypted, key) = encrypt_operations("Built-ins plus Atbash", 5, &my_algorithms)?;
    println!(
        "mixed chain:  algorithm ids {:?}",
        key.operations
            .iter()
            .map(|op| op.algorithm_id)
            .collect::<Vec<_>>()
    );
    println!(
        "decrypted:    {}",
        decrypt_operations(&encrypted, &key, &my_algorithms)?
    );

    // The manager checks ids, so two algorithms can't claim the same one.
    let clash: [&dyn Algorithm; 2] = [&Atbash, &Atbash];
    println!(
        "\nduplicate ids are rejected: {}",
        encrypt_operations("x", 1, &clash).unwrap_err()
    );

    Ok(())
}

/// A new algorithm defined outside the library: Atbash swaps a<->z, b<->y, ...
/// It needs no key, so its key is an empty string.
struct Atbash;

impl Algorithm for Atbash {
    fn id(&self) -> u32 {
        100 // any id the built-ins don't use
    }

    fn encrypt(&self, content: &str) -> Result<(String, String), String> {
        Ok((atbash(content), String::new()))
    }

    fn decrypt(&self, content: &str, _key: &str) -> Result<String, String> {
        Ok(atbash(content)) // Atbash undoes itself
    }
}

fn atbash(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
            'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
            _ => c,
        })
        .collect()
}

/// Shortens long hex output for printing.
fn preview(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= 60 {
        text.to_string()
    } else {
        format!(
            "{}... ({} chars)",
            chars[..60].iter().collect::<String>(),
            chars.len()
        )
    }
}

/// The algorithm ids recorded in a key.
fn steps(key: &str) -> Vec<u32> {
    Team14_355_Project::Key::parse(key)
        .map(|k| k.operations.iter().map(|op| op.algorithm_id).collect())
        .unwrap_or_default()
}

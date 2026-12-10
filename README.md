# 355ProjectTeam14

For CPTS 355 encryption project

# Install Rust

Our project is written in Rust, using Rust's default build system and package manager, Cargo. To compile our code on your machine, you'll need to install the Rust, which comes packaged with its compiler and package manager. Luckily doing so is relatively easy.

1. Open your preferred terminal, and run the following command:
   1. For Mac: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
   2. On Windows, you can either visit the following [link](https://rust-lang.org/install.html) and run the `rustup-init.exe` file that is downloaded, or run `winget install Rustlang.Rustup` from Powershell or the Command Prompt.
2. Check that Rust and Cargo are installed on your machine with `rustc --version && cargo --version`.

If something along the lines of `rustc 1.99.x \ cargo 1.99.x ...` is printed to your console, you're all set to run our application!

# Using the REPL and Command-line

## Encryption key format

Each key starts with the number of operations, followed by each operation's
algorithm ID and its single-quoted key string. For example, `2 0 '7' 0 '3'`
means two Caesar operations (ID `0`) with shifts `7` and `3`. Decryption
applies these operations in reverse order. ID `1` is reserved: keys using it
are rejected, including keys made with the former reverse operation.

To add an algorithm, implement the `Algorithm` trait in `src/algorithms.rs`
and add the implementation to `ALGORITHMS` with a unique ID. Each implementation
generates its own encryption key and validates it during decryption. Existing
Vigenère functions are not registered or used by the manager.

`Manager::encrypt` and `Manager::encrypt_text` return `Result` so algorithm
errors can be reported. Caesar and the current random generator are not
cryptographically secure and must not be used to protect sensitive data.

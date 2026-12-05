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

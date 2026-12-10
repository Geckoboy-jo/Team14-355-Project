use std::io;

fn main() {
    println!("Hi! Welcome to the encryption fiction dictionary place! This is placeholder text.");
    println!("Enter your name");
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .expect("failed to read input");
}

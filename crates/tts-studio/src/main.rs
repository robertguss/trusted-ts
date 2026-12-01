use std::env;
use std::process::exit;

fn main() {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    exit(tts_studio::cli(&arguments));
}

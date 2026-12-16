//! `vcrypt` command-line entrypoint (`0.0.0-alpha.0` scaffold).

use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "vcrypt", version, about = "Vaelcrypt file encryption CLI")]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
    println!(
        "vcrypt {} (vaelcrypt {})",
        env!("CARGO_PKG_VERSION"),
        vaelcrypt::crate_version()
    );
}

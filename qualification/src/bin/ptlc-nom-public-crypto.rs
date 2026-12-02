//! Build the public checker as a binary target for Cargo integration tests.
#[path = "../../../public_crypto/src/lib.rs"]
mod client_public_crypto;

fn main() {
    std::process::exit(client_public_crypto::run_cli());
}

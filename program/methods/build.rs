//! Builds the guest with the RISC Zero toolchain of this machine.
use std::collections::HashMap;

use risc0_build::GuestOptionsBuilder;

fn main() {
    let devnet = std::env::var_os("CARGO_FEATURE_DEVNET").map(|_| "devnet".to_string());
    let options = GuestOptionsBuilder::default().features(devnet.into_iter().collect::<Vec<_>>()).build();
    risc0_build::embed_methods_with_options(HashMap::from([("wardens-guest", options.expect("guest options"))]));
}

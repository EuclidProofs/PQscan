//! Print every address a program binary assembles in code.
//!
//!     cargo run --example addresses -- path/to/program.so

use pqscan::{detect, known};

fn main() {
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).expect("readable file");
        println!("{path}");
        for a in detect::assembled_addresses(&bytes) {
            let name = known::known_name(&a).map(|(n, _)| n).unwrap_or("");
            let curve = if detect::is_on_curve(&a) { "on-curve " } else { "off-curve" };
            println!("  {} {} {}", curve, known::encode_b58(&a), name);
        }
    }
}

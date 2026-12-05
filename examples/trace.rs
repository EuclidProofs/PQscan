//! Show how a syscall is reached: the chain of functions from the entrypoint
//! to each call site, and the addresses each function handles.
//!
//!     cargo run --example trace -- path/to/program.so sol_secp256k1_recover

use pqscan::{detect, known};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (path, syscall) = (&args[0], &args[1]);
    let bytes = std::fs::read(path).expect("readable file");
    let traces = detect::trace_syscall(&bytes, syscall);
    if traces.is_empty() {
        println!("no direct path from the entrypoint to {syscall}");
    }
    for (n, trace) in traces.iter().enumerate() {
        println!("call site {}: {} calls deep", n + 1, trace.len() - 1);
        for step in trace {
            println!("  function at slot {}", step.start);
            for a in &step.addresses {
                let name = known::known_name(a).map(|(n, _)| n).unwrap_or("");
                println!("    {} {}", known::encode_b58(a), name);
            }
        }
    }
}

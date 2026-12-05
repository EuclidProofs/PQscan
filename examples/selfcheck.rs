//! Self-check of the call graph on real binaries.
//!
//!     cargo run --release --example selfcheck -- fixtures-real/*.so
//!
//! For each program: how many functions were found, how many no call path
//! reaches, and how many jumps cross a function boundary. The last two should
//! be zero. A crossing jump means a boundary was put where there is none.

use pqscan::elf::{decode, Elf};
use pqscan::graph::CallGraph;

fn main() {
    let mut bad = 0;
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let Ok(elf) = Elf::parse(&bytes) else {
            println!("{path}: not an ELF file");
            continue;
        };
        let Some(text) = elf.code().first().copied() else { continue };
        let insns: Vec<_> = text.as_chunks::<8>().0.iter().map(decode).collect();
        let graph = CallGraph::build(&elf, &insns);
        let (stats, crossing) = (graph.stats(), graph.crossing_jumps(&insns));
        if stats.no_path > 0 || crossing > 0 {
            bad += 1;
        }
        println!(
            "{:>6} functions  {:>3} no path  {:>3} crossing jumps  sbpf v{}  {}",
            stats.functions, stats.no_path, crossing, elf.flags, path
        );
    }
    if bad > 0 {
        eprintln!("{bad} program(s) failed the self-check");
        std::process::exit(1);
    }
}

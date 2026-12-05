//! pqscan: post-quantum exposure scanner for Solana programs.
//!
//! Solana's post-quantum migration replaces the signatures the network
//! checks. It does not touch cryptography a program checks itself. This
//! crate reads a deployed sBPF binary and reports which elliptic-curve
//! cryptography it relies on, what would break, and who can still fix it.

pub mod baseline;
pub mod detect;
pub mod elf;
pub mod graph;
pub mod known;
pub mod model;
pub mod report;
pub mod rpc;

pub use detect::analyze_elf;
pub use model::{Rating, Report};

# Test programs built with the Solana toolchain

No program deployed today calls the BLS12-381 syscalls, and none that pqscan
has scanned embeds a curve library. These two small programs exist so those
detection paths are still checked against real compiler and linker output,
not only against hand-assembled test files.

| Program | What it does |
|---|---|
| `bls` | Calls every curve syscall through the SDK's own definitions: BLS12-381 pairing, group operation, point validation and decompression, multiscalar multiplication, and modular exponentiation. |
| `curves` | Links three real curve libraries (curve25519-dalek, k256, p256) and uses each for a scalar multiplication. |

They are never deployed and never run. `scripts/build-testdata.sh` builds each
in both program formats (SBPF v0 and v3) with the official Solana toolchain,
and `tests/built.rs` scans the results. CI does this on every push.

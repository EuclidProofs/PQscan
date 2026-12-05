# Changelog

## 0.3.3

Two test programs built with the official Solana toolchain now cover the
paths no deployed program uses. Building them turned up two more bugs.

- **Fixed: the P-256 library was not recognised.** A program that embedded
  only the `p256` crate came back clean. Its generator is kept in Montgomery
  form and its group order is folded into code; both are now found.
- **Fixed: curve constants folded into code.** A compiler loads the
  random-looking limbs of a constant and folds the rest into other
  instructions, or negates them for a subtraction. Two distinctive limbs near
  each other now identify the constant, in 51-, 52- or 64-bit form.
- **Fixed: a field element listed as an embedded address.** Four consecutive
  limbs of a curve point stored to memory look like an address being stored.
- **`testdata/programs`**: `bls` calls every curve syscall (BLS12-381 pairing,
  group operation, validation, decompression, multiscalar multiplication, and
  modular exponentiation) through the SDK's definitions; `curves` links
  curve25519-dalek, k256 and p256. CI builds both as SBPF v0 and v3 and scans
  them. `scripts/build-testdata.sh` does the same locally.
- Curve syscall descriptions mention secp256r1, which the validator's curve
  syscalls also accept.

## 0.3.2

Checked against more real programs, which turned up three bugs.

- **Fixed: SBPF v3 programs.** The newer format has no relocations, so a
  function pointer is a plain data word, and its read-only data sits at
  address 0. Functions reached only through pointers were read as part of the
  function before them, and a signal inside one was reported as directly
  reachable. They are now separate functions, reported as indirect.
- **Fixed: a precompile check with an early exit was missed.** Code can test
  the first word of an address, branch away, and test the other three later.
  The words of a known address may now be up to 256 instruction slots apart
  (was 32). Found in a mainnet program that checks Ed25519 signatures.
- **Fixed: two well-known program ids spliced into one address.** Checking an
  account against SPL Token and Token-2022 could list an address made of
  words from both. Keys compared with an early exit are now found too.
- **Real binaries for more paths.** New fixtures: Drift v2 (Ed25519
  precompile), the Swig smart wallet (secp256r1 precompile), the validator's
  BN254 test program (SBPF v3) and the ElGamal registry. 27 fixtures in all.
- **Self-check.** `examples/selfcheck.rs` and a test verify that no jump in
  any real binary crosses a function boundary.
- **A note in the report** when a program is built as SBPF v1, v2 or v4,
  which have not been checked against real programs.
- **`verify-release` workflow**: installs the published release on all five
  platforms and compares its ratings on the fixtures with the expected ones.
- The epoch rewards and last restart slot sysvars are recognised.

## 0.3.1

- Prebuilt binaries for Linux (x86_64, arm64), macOS (Apple silicon, Intel)
  and Windows, built by a release workflow and attached to each GitHub
  release with checksums.
- `install.sh` installs the right binary without Rust and verifies its
  checksum first.
- Builds cleanly under the lints in Rust 1.100.

## 0.3.0

- **Reachability.** A call graph from the entrypoint marks each signal as
  reachable by direct calls (with the depth of the shortest chain), reachable
  only through an indirect call, or with no path found. `examples/trace.rs`
  prints the chain of functions to a syscall.
- **Inherited exposure.** Programs scanned together are checked for references
  to each other; a program that contains the address of an exposed program is
  listed with it.
- **Key usage.** Each embedded address is marked as compared (the shape of an
  authority check) or stored (a destination or call argument).
- **Detection lists checked against the validator source.** Adds
  `sol_curve_pairing_map` (exposed) and `sol_curve_decompress` (review); curve
  syscall descriptions now cover BLS12-381.
- **Addresses kept as base58 text** are found, for precompiles and for
  references between programs.
- **Curve constants in 51- and 52-bit limbs** are found, in data and in code.
- **`--baseline`**: fail only on signals an earlier scan did not have.
- **`--save-elf` / `--elf-dir`**: keep binaries and loader state, and repeat a
  scan offline.
- A file named `<program id>.so` is scanned as that program.
- Zero padding after the ELF in a program account is no longer searched.
- Progress lines no longer show a rating before address lookup has finished.

## 0.2.1

- Embedded-address pass no longer reports text, numeric constants or two
  addresses spliced together.
- Comparisons are followed through a copy to the stack and through
  branch-free `xor` comparisons.
- Reports say "no upgrade key" instead of "immutable".

## 0.2.0

- First release: a single Rust binary.

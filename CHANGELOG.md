# Changelog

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

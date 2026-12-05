#!/usr/bin/env bash
# Build the test programs in testdata/programs with the Solana toolchain, in
# both program formats, into fixtures-built/<format>/. tests/built.rs scans
# the results.
#
# Needs the Solana CLI, which provides `cargo build-sbf`:
# https://docs.anza.xyz/cli/install
set -euo pipefail

cd "$(dirname "$0")/.."
root=$PWD
cargo build-sbf --version

for arch in v0 v3; do
  for program in bls curves; do
    cargo build-sbf \
      --manifest-path "testdata/programs/$program/Cargo.toml" \
      --arch "$arch" \
      --sbf-out-dir "$root/fixtures-built/$arch"
  done
done
ls -l fixtures-built/*/*.so

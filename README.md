# pqscan

**Find post-quantum cryptographic exposure in Solana programs.** By Euclid Research.

A network upgrade can protect transaction signatures and validator votes
without replacing the cryptography applications verify for themselves.
Bridges, oracles, passkey wallets, and on-chain proof verifiers can have
their own migration work. See the [Solana Foundation roadmap](https://solana.com/news/solana-is-going-post-quantum)
for the network-level plan.

`pqscan` inspects Solana program binaries for recognized cryptographic
signals. It works on a local `.so` or fetches a deployed program by ID.
No source code is required. Results help you decide what to review; they
are not a security certification or proof that a program is exploitable.

## Quickstart

Install a binary from [GitHub Releases](https://github.com/EuclidProofs/PQscan/releases)
or see [Install](#install) for the other options. Start with a local build:

```sh
pqscan target/deploy/my_program.so --out report/
```

Open `report/report.md` for the findings and reachability details.
Use `report/results.json` for automation or `report/results.csv` for a spreadsheet.
The [fixture report](examples/fixtures-report.md) shows example output.

| Result | How to read it |
|---|---|
| **exposed** | A recognized signature or proof signal was found. Confirm what it protects and whether it is used. |
| **review** | A cryptographic signal needs interpretation before assigning impact. |
| **none detected** | No recognized exposure or review signals were found in this scan. This does not establish that the program is quantum-safe. |
| **error** | The program could not be scanned. Treat the result as unknown, not clean. |

The report includes inferred call paths, references to other scanned programs,
and, when available, upgrade-control metadata. A reference does not prove a
dependency, and an inferred call path does not prove the check runs in production.

## Install

```
curl -fsSL https://raw.githubusercontent.com/EuclidProofs/PQscan/main/install.sh | sh
```

That downloads the prebuilt binary for your platform from the latest
[release](https://github.com/EuclidProofs/PQscan/releases), checks it against
its published checksum, and puts it in `~/.local/bin`. Linux and macOS, on
x86_64 and arm64. Windows users can take the `.zip` from the releases page.

With Rust installed you can build it yourself instead:

```
cargo install --git https://github.com/EuclidProofs/PQscan
```

One static binary, no runtime dependencies. Scanning 42 mainnet programs
(100 MB of program accounts) takes under three seconds once they are on disk.

## Use

```
# local binaries: files or a whole directory
pqscan target/deploy/my_program.so
pqscan target/deploy/

# programs on mainnet, by id
pqscan worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth --rpc https://your-rpc

# a list of programs, with a full report
pqscan --list programs.json --out out/ --resolve-keys

# keep the binaries, then repeat the scan later without a network
pqscan --list programs.json --out out/ --save-elf
pqscan --list programs.json --elf-dir out/elf --out again/
```

`--out DIR` writes `report.md`, `results.json` and `results.csv`.
`--json` prints the results to stdout. Run `pqscan --help` for every option.

### In CI

```
# fail if the program is exposed at all
pqscan target/deploy/ --fail-on exposed

# or accept what is there today and fail only when a change adds something
pqscan target/deploy/ --out pq/            # once, commit pq/results.json
pqscan target/deploy/ --baseline pq/results.json
```

For a program with expected findings, use `--baseline` to flag new signals
against a reviewed report. It does not check every behavioral change or verify
that a reviewed binary is what was deployed. Treat exit status `1` and `2` as
non-passing in CI.

Exit status: `0` scan finished, `2` a program is at or above `--fail-on` or
has something new against `--baseline`, `1` a program could not be scanned or
the arguments were wrong.

## Migration Guard (offline scaffold)

[Migration Guard](tools/migration-guard/README.md) is a separate Python 3.10+
companion in the source checkout. It is not part of the `pqscan` binary.

- **Inventory** turns existing PQscan JSON into a review queue without turning
  scanner observations into confirmed dependencies.
- **Release gate** compares supplied program, binary hash, upgrade authority,
  and signal data against a release policy.
- **Migration rehearsal checks** evaluate supplied evidence for the new signing
  path, legacy-key retirement, recovery, and compute and transaction-size limits.

Try all three from the repository root with the included synthetic examples:

```sh
cd tools/migration-guard
python3 guard.py inventory examples/pqscan.json
python3 guard.py gate examples/baseline.json examples/candidate.json examples/policy.json
python3 guard.py rehearse examples/plan.json examples/observations.json
python3 -m unittest discover -s tests -v
```

The scaffold does not authenticate evidence, verify live state, run migrations,
or deploy anything. The separate [Lean 4 model](tools/migration-guard/lean/README.md)
checks legacy-key retirement, replacement permissions, and recovery
authorization in an offline specification. It does not prove that a deployed
program implements that specification.

## What it reports

### Signals

| Signal | Meaning | Rating | What breaks |
|---|---|---|---|
| Reference to the Ed25519, secp256k1 or secp256r1 precompile | verifies signatures over messages the program chooses | exposed | forgeable authority |
| `sol_secp256k1_recover` | recovers ECDSA keys in the program | exposed | forgeable authority |
| `sol_alt_bn128_group_op`, `sol_alt_bn128_compression` | BN254 pairing proofs (Groth16 and similar) | exposed | forgeable proof |
| `sol_curve_pairing_map` | BLS12-381 pairing (BLS signatures, pairing proofs) | exposed | forgeable proof |
| Reference to the ZK ElGamal proof program | confidential balances and their proofs | review | broken privacy |
| `sol_curve_group_op`, `_validate_point`, `_multiscalar_mul`, `_decompress` | curve25519, BLS12-381 or secp256r1 arithmetic | review | needs review |
| `sol_big_mod_exp` | possible RSA-style checks | review | needs review |
| Curve parameters compiled into the binary | an embedded curve library | review | needs review |
| Hardcoded wallet address (with `--resolve-keys`) | a fixed Ed25519 key | review | forgeable authority |
| `sol_poseidon`, instructions sysvar | context only | info | — |

The syscall and precompile lists were checked against the validator source
(anza-xyz/agave, commit `1e809a7`, 3 December 2026). That source registers
exactly three precompiles and no post-quantum signature syscall, so there is
no "already migrated" signal to detect yet.

The impact labels describe what could happen **if the underlying cryptography
were broken** and the signal is used in the way indicated. They are not claims
that a deployed program can be attacked today.

- **Forgeable authority:** signatures used to authorize program actions could be forged.
- **Forgeable proof:** an affected proof system could accept forged proofs.
- **Broken privacy:** ciphertext collected today could become readable later.

### Reachability

For each signal, whether the code behind it can run:

- **yes**: a chain of direct calls leads from the entrypoint to it. The report
  gives the length of the shortest chain.
- **indirect only**: the function is identified through pointer or similar
  indirect-call evidence, with no direct path found.
- **no path found**: the scanner did not identify a path. This is not proof
  that the code is unused.

Reachability never changes a rating. `cargo run --example trace -- program.so
sol_secp256k1_recover` prints the chain of functions to a call site and the
addresses each one handles, which is where to start reading when the question
is what a signal is for.

### Inherited exposure

When several programs are scanned together, the report lists references to
other programs flagged as exposed. The address can be stored as bytes,
assembled in code, or kept as base58 text. Confirm whether the program
actually relies on the referenced verification step before treating the finding
as inherited exposure.

### Control

For programs fetched by id: whether the program has no upgrade key, is
upgradeable by a single key, or reports a program-controlled authority.
A program-controlled address does not by itself establish the multisig policy
or governance rules. When there is no upgrade key, an ordinary application
team cannot upgrade the program in place and may need a replacement deployment.
Core programs may instead change through network upgrades.

### Embedded addresses

Every 32-byte address the code stores or compares, with:

- whether it is a point on the Ed25519 curve (a private key can exist) or not
  (a derived address nobody can sign for),
- how the program uses it: **compared** (checked against an account, the shape
  of an authority check) or **stored** (written out, as for a payment
  destination or a call argument),
- with `--resolve-keys`, what it is on chain: a wallet, a program or a data
  account. Only a wallet becomes a finding.

## How it works

Static analysis of the sBPF ELF:

1. **Syscalls.** Imported by name through the dynamic symbol table, or called
   directly by their Murmur3 hash. Call sites are counted from relocations.
2. **Precompiles and proof programs.** Their addresses as raw bytes, as base58
   text, or assembled in code from four 64-bit immediates.
3. **Curve parameters.** Group orders, generators and field moduli of
   secp256k1, P-256, Ed25519, BN254 and BLS12-381: as bytes in either order,
   and as the 51- and 52-bit limbs curve libraries store them in.
4. **Embedded addresses.** Every 32-byte value the code stores to, or compares
   with, four consecutive 8-byte words. Text and numeric constants that
   compilers load the same way are filtered out, as are two addresses spliced
   together by a branching comparison.
5. **Call graph.** Direct calls (relative and relocated) from the entrypoint;
   function pointers in code and in data (vtables) as the roots of indirect
   calls. Each signal takes the reachability of the function that contains it.
6. **References** to the other programs in the scan.
7. **Loader state** (RPC only). Upgradeable loader, loader v2 and loader v4
   layouts, and the kind of upgrade authority.

The parser is bounds-checked and is tested against thousands of corrupted
binaries; malformed input produces an error, not a crash.

## Results on real binaries

`examples/fixtures-report.md` is the report over 27 real program binaries
fetched from their projects' public repositories:

| Program | Rating | Why |
|---|---|---|
| Wormhole core bridge (mainnet dump) | exposed | secp256k1 precompile address, built from four immediates in code |
| Wormhole verify-VAA shim | exposed | `sol_secp256k1_recover` |
| Pyth Solana receiver | exposed | `sol_secp256k1_recover` |
| Drift v2 | exposed | Ed25519 precompile, five calls from the entrypoint |
| Swig smart wallet | exposed | secp256r1 (passkey) precompile and `sol_secp256k1_recover`, reached through function pointers |
| The validator's BN254 test program (SBPF v3) | exposed | `sol_alt_bn128_group_op`, called by hash |
| Token-2022 (two builds), ElGamal registry | review | ZK ElGamal proof program |
| SPL Token, p-token, Associated Token, Memo, Stake, Address Lookup Table, Token Metadata, Phoenix, OpenBook, Serum, Orca Whirlpool, Meteora DLMM and others (18) | none detected | — |

It has also been run against 45 programs on mainnet, among them programs
built in the newer SBPF v3 format. Two checks say the call graph can be
trusted, and both hold for every one of the 43,525 functions in those programs
and the fixtures:

- no function is left without a path from the entrypoint, which is what a
  linker that drops unused functions should produce;
- no jump crosses from one function into another, which is what would happen
  if a function boundary were put in the wrong place.

`cargo run --release --example selfcheck -- <files>` runs both on any binary.

## Limits

Read these before quoting a result.

- **Static signals do not establish purpose.** A detected pattern indicates
  cryptography may be present. The separate reachability analysis estimates
  whether it is accessible from the entrypoint. Neither establishes what it
  protects or how much value depends on it.
- **Reachability is evidence, not proof.** Function boundaries are inferred
  from call targets, and any function whose address is taken counts as
  reachable through an indirect call. Since linkers drop unreferenced
  functions, almost everything in a deployed program is reachable; the result
  mostly confirms that a signal is live and how deep it sits. "No path found"
  means none was found.
- **No finding is not a proof of safety.** A program can verify signatures in
  ways this does not see: a hand-written curve implementation, or an address
  held in account data rather than in the binary.
- **Inherited exposure is a reference, not a dependency analysis.** A program
  that contains another program's address may call it for something unrelated
  to what makes that program exposed.
- **Embedded addresses are a best effort.** On the binaries tested every
  result is a real address, but `--resolve-keys` is the check that counts.
  Addresses stored only in the data section are not listed.
- **"Compared" is the shape of an authority check, not a confirmed one.** The
  scan does not follow whether the compared account must sign.
- **"No upgrade key" is not "can never change".** Core programs such as SPL
  Token have no upgrade authority but are still replaced through network
  upgrades.
- **Not every path has met a deployed program.** Checked against deployed
  programs: the three signature precompiles (Ed25519, secp256k1, secp256r1),
  `sol_secp256k1_recover`, the BN254 syscalls, `sol_curve_group_op`, the ZK
  ElGamal proof program, BN254 constants, and both program formats in use
  (SBPF v0 and v3). No deployed program scanned so far calls the BLS12-381
  pairing syscall, `sol_curve_validate_point`, `sol_curve_multiscalar_mul`,
  `sol_curve_decompress` or `sol_big_mod_exp`, or embeds a curve library.
  Those paths are checked against two programs written for the purpose and
  built with the official Solana toolchain in both formats (see
  `testdata/programs`). The loader v4 account layout is checked on
  synthetic data only: on 5 December 2026 no account on mainnet was owned by
  loader v4, so there was no program to check it against.
- **A curve library is recognised by known constants.** curve25519-dalek, k256
  and p256 are recognised in compiled programs. A hand-written implementation,
  or a library that keeps its constants in another form, can go unseen.
- **SBPF v1 and v2** change instruction encodings and were not available to
  check against. A program built that way gets a note in the report saying
  signals may be missed.
- **`programs.json` is a hand-picked list, not a usage ranking.** Its ids
  resolve to programs on mainnet; the names beside them were not checked
  against an independent source.

## Development

```
./scripts/fetch-fixtures.sh   # real binaries, pinned commits, checksummed
cargo test
cargo run --example addresses -- fixtures-real/phoenix_dex.so
cargo run --example trace -- fixtures-real/pyth_solana_receiver.so sol_secp256k1_recover
cargo run --release --example selfcheck -- fixtures-real/*.so
./scripts/build-testdata.sh   # optional, needs the Solana CLI
```

Tests on synthetic programs always run. Tests on real binaries are skipped
until the fixtures are fetched, and tests on the programs in
`testdata/programs` until those are built. The workflow in `.github/workflows/pqscan.yml`
runs all three on every push, installing the Solana toolchain to build the
test programs, and can run the mainnet scan on demand
(Actions → pqscan → Run workflow). A second workflow, `verify-release.yml`,
installs the published release on Linux (x86_64, arm64), macOS (Apple silicon,
Intel) and Windows the way a user would, scans the fixtures with it and
compares every rating with `tests/expected-fixture-ratings.csv`.

## Licence

MIT. See [LICENSE](LICENSE).

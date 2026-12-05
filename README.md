# pqscan

**Post-quantum exposure scanner for Solana programs.** By Euclid Research.

Solana's post-quantum migration replaces the signatures the *network* checks:
transaction signatures and validator votes. It does not touch cryptography that
a program checks *itself*. A bridge that verifies guardian signatures, an oracle
that verifies publisher signatures, a passkey wallet, or an on-chain proof
verifier keeps relying on elliptic curves after the network has moved on, and
each needs its own upgrade path.

`pqscan` reads a deployed program binary and reports what it relies on, whether
that code can run, what would break, and whether anyone can still fix it. It
needs no source code.

## Start here

**The problem in one paragraph.** Quantum computers will be able to forge
today's signatures. Solana's plan fixes the signatures the network checks,
like the one on your transaction. Some programs also check signatures of their
own: a bridge checks that its guardians signed a message, an oracle checks
that a price came from its publishers. The network upgrade does not reach
those. Each such program stays forgeable until its own team fixes it, and
`pqscan` tells you which programs those are.

**Install it** (no Rust needed):

```
curl -fsSL https://raw.githubusercontent.com/EuclidProofs/PQscan/main/install.sh | sh
```

**Scan a program** by its address. This one is the Wormhole core bridge:

```
$ pqscan worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth
exposed        worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth forgeable authority
```

And this one is the SPL Token program:

```
$ pqscan TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
none detected  TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA —
```

**Read the answer.** Every program gets one of three ratings:

| Rating | Meaning |
|---|---|
| **exposed** | It checks signatures or proofs itself. It needs its own upgrade; the network's will not cover it. |
| **review** | It uses related cryptography. A person should look at what for. |
| **none detected** | It relies only on ordinary transaction signatures, which the network upgrade covers. |

The words after the rating say what would break: forged signatures
(`forgeable authority`), forged proofs (`forgeable proof`) or encrypted data
becoming readable (`broken privacy`).

**Get the full picture** with `--out report/`. The report adds, for each
program: whether the flagged code can actually run and how far it sits from
the program's entrypoint, who is able to fix it (nobody, a single key, or a
multisig), and which exposed programs it depends on.

**Who it is for.**

- *A developer* runs it on their own program before shipping. Most get
  `none detected` and move on.
- *A team whose program is exposed by design* adds it to CI with `--baseline`,
  so a change that adds new exposure fails the build.
- *An auditor or researcher* runs it across a list of programs to see where
  an ecosystem stands.

**What it cannot tell you.** It shows that the cryptography is there and
reachable, not what it protects or how much depends on it. `none detected` is
not a guarantee. And a flagged program is not broken today: it is a program
that will need work before quantum computers arrive. The full list is under
[Limits](#limits).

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

A bridge is exposed by design, so `--fail-on` would fail its build forever.
`--baseline` is for that case: it fails only on a signal the earlier scan did
not have.

Exit status: `0` scan finished, `2` a program is at or above `--fail-on` or
has something new against `--baseline`, `1` a program could not be scanned or
the arguments were wrong.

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

The three "what breaks" labels:

- **Forgeable authority.** Signatures the program checks itself can be forged.
- **Forgeable proof.** Proofs the program verifies can be forged.
- **Broken privacy.** Data encrypted under the curve can be decrypted. This one
  is live today: ciphertext recorded now can be decrypted later.

### Reachability

For each signal, whether the code behind it can run:

- **yes**: a chain of direct calls leads from the entrypoint to it. The report
  gives the length of the shortest chain.
- **indirect only**: it sits in a function the entrypoint reaches only through
  a function pointer or trait object.
- **no path found**: neither. This may be unused code.

Reachability never changes a rating. `cargo run --example trace -- program.so
sol_secp256k1_recover` prints the chain of functions to a call site and the
addresses each one handles, which is where to start reading when the question
is what a signal is for.

### Inherited exposure

When several programs are scanned together, each report lists the exposed
programs whose address its binary contains. A token bridge with no
cryptography of its own that calls into a core bridge is the typical case. The
address is found whether it is stored as bytes, assembled in code, or kept as
base58 text.

### Control

For programs fetched by id: whether the program has no upgrade key, is
upgradeable by a single key, or is upgradeable by a derived address (a
multisig vault or governance). An exposed program with no upgrade key cannot be
fixed by its team; a fix means a new deployment that users move to, or, for
programs maintained by the core developers, a network upgrade.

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

- **Presence and reachability, not purpose.** A signal shows the cryptography
  is in the binary and that the entrypoint can reach it. It does not show what
  the program uses it for or how much value depends on it.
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

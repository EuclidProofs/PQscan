# pqscan

**Post-quantum exposure scanner for Solana programs.** By Euclid Research.

Solana's post-quantum migration replaces the signatures the *network* checks:
transaction signatures and validator votes. It does not touch cryptography that
a program checks *itself*. A bridge that verifies guardian signatures, an oracle
that verifies publisher signatures, a passkey wallet, or an on-chain proof
verifier keeps relying on elliptic curves after the network has moved on, and
each needs its own upgrade path.

`pqscan` reads a deployed program binary and reports what it relies on, what
would break, and whether anyone can still fix it. It needs no source code.

```
$ pqscan wormhole_core_bridge_mainnet.so --fail-on exposed
exposed        wormhole_core_bridge_mainnet       forgeable authority
$ echo $?
2
```

## Install

```
cargo install --path .
```

One static binary, no runtime dependencies. Scanning 23 real programs (11 MB of
bytecode) takes about 0.3 seconds.

## Use

```
# local binaries: files or a whole directory
pqscan target/deploy/my_program.so
pqscan target/deploy/

# programs on mainnet, by id
pqscan worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth --rpc https://your-rpc

# the bundled list of widely used programs, with a full report
pqscan --list programs.json --out out/ --resolve-keys

# in CI: fail the build if the program gains a classical-crypto dependency
pqscan target/deploy/ --fail-on exposed
```

`--out DIR` writes `report.md`, `results.json` and `results.csv`.
`--json` prints the results to stdout. Run `pqscan --help` for every option.

Exit status: `0` scan finished, `2` a program is at or above `--fail-on`,
`1` a program could not be scanned or the arguments were wrong.

## What it checks

| Signal | Meaning | Rating | What breaks |
|---|---|---|---|
| Reference to the Ed25519, secp256k1 or secp256r1 precompile | verifies signatures over messages the program chooses | exposed | forgeable authority |
| `sol_secp256k1_recover` syscall | recovers ECDSA keys in the program | exposed | forgeable authority |
| `sol_alt_bn128_*` syscalls | pairing-based proof verification (Groth16 and similar) | exposed | forgeable proof |
| Reference to the ZK ElGamal proof program | confidential balances and their proofs | review | broken privacy |
| `sol_curve_*` syscalls | discrete-log cryptography | review | needs review |
| `sol_big_mod_exp` syscall | possible RSA-style checks | review | needs review |
| Curve parameters compiled into the binary | an embedded curve library | review | needs review |
| Hardcoded wallet address (with `--resolve-keys`) | a fixed Ed25519 key the program may treat as an authority | review | forgeable authority |
| `sol_poseidon`, instructions sysvar | context only | info | — |

The three "what breaks" labels:

- **Forgeable authority.** Signatures the program checks itself can be forged.
- **Forgeable proof.** Proofs the program verifies can be forged.
- **Broken privacy.** Data encrypted under the curve can be decrypted. This one
  is live today: ciphertext recorded now can be decrypted later.

For programs fetched by id it also reports **control**: whether the program has
no upgrade key, is upgradeable by a single key, or is upgradeable by a derived
address (a multisig vault or governance). An exposed program with no upgrade
key cannot be fixed by its team; a fix means a new deployment that users move
to, or, for programs maintained by the core developers, a network upgrade.

## How it works

Static analysis of the sBPF ELF, in five passes:

1. **Syscalls.** Imported by name through the dynamic symbol table, or called
   directly by their Murmur3 hash. Call sites are counted from relocations.
2. **Precompiles and proof programs.** Their 32-byte addresses, found either as
   raw bytes or assembled in code from four 64-bit immediates.
3. **Curve parameters.** Group orders, generators and field moduli of
   secp256k1, P-256, Ed25519, BN254 and BLS12-381, in either byte order.
4. **Embedded addresses.** Every 32-byte value the code stores to, or compares
   with, four consecutive 8-byte words. That is how compiled programs handle
   addresses, so the results are real addresses with known byte order. Each is
   tested for being a point on the Ed25519 curve: on-curve means a private key
   can exist, off-curve means a derived address nobody can sign for. With
   `--resolve-keys` an RPC lookup says whether each is a wallet, a program or
   a data account.
5. **Loader state** (RPC only). Upgradeable loader, loader v2 and loader v4
   layouts, and the kind of upgrade authority.

The parser is bounds-checked and is tested against thousands of corrupted
binaries; malformed input produces an error, not a crash.

## Results on real binaries

`examples/fixtures-report.md` is the report over 23 real program binaries:

| Program | Rating | Why |
|---|---|---|
| Wormhole core bridge (mainnet dump) | exposed | secp256k1 precompile address, built from four immediates in code |
| Wormhole verify-VAA shim | exposed | `sol_secp256k1_recover` |
| Pyth Solana receiver | exposed | `sol_secp256k1_recover` |
| Token-2022 (two builds) | review | ZK ElGamal proof program |
| SPL Token, p-token, Associated Token, Memo, Stake, Address Lookup Table, Token Metadata, Phoenix, OpenBook, Serum, Orca Whirlpool, Meteora DLMM and others (18) | none detected | — |

## Limits

Read these before quoting a result.

- **Presence, not use.** A signal shows the cryptography is in the binary. It
  does not show what the program does with it or how much value depends on it.
- **No finding is not a proof of safety.** A program can verify signatures in
  ways this does not see: a curve library whose constants are stored in 51-bit
  limbs (curve25519-dalek does this), an address held in account data rather
  than in the binary, or a check delegated to another program by CPI.
- **Embedded addresses stored only in the data section are not listed.** Only
  addresses the code stores or compares word by word are recovered.
- **One live run so far.** A first mainnet scan (5 December 2026) fetched and
  scanned 39 of 40 listed programs; the one failure was a mistyped id, since
  fixed. Loader v4 has not been met on mainnet yet and is tested only against
  canned responses.
- **Tested only on synthetic programs:** the Ed25519 and secp256r1 precompiles
  and the SBPFv2 instruction encoding. No program scanned so far uses them.
- **Embedded addresses are a best effort.** Text and numeric constants that
  compilers load the same way are filtered out, and so are two addresses
  spliced together by a branching comparison. On the binaries tested every
  remaining result is a real address, but `--resolve-keys` is still the check
  that counts: only an address that resolves to a wallet becomes a finding.
- **"No upgrade key" is not "can never change".** Core programs such as SPL
  Token have no upgrade authority but are still replaced through network
  upgrades.
- **Delegated checks are invisible.** A program that hands verification to a
  sibling program by CPI comes back clean. The Wormhole token bridge, which
  relies on the core bridge, is an example.
- **`programs.json` is a hand-picked list, not a usage ranking.** Its ids
  resolved to programs in the first run, apart from three Circle ids added
  afterwards from Circle's documentation. The names beside the others were
  not checked against an independent source.

## Development

```
./scripts/fetch-fixtures.sh   # real binaries, pinned commits, checksummed
cargo test
cargo run --example addresses -- fixtures-real/phoenix_dex.so
```

Tests on synthetic programs always run. Tests on real binaries are skipped
until the fixtures are fetched. The workflow in `.github/workflows/pqscan.yml`
runs both on every push and can run the mainnet scan on demand
(Actions → pqscan → Run workflow).

## Licence

MIT. See [LICENSE](LICENSE).

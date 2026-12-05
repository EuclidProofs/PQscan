# pqscan report

Scanned with pqscan 0.3.3 (Euclid Research).

What each program relies on that the network's post-quantum migration does not replace. This is static analysis of the deployed binary: a signal shows that the cryptography is present and whether the entrypoint can reach it, not what the program uses it for.

## Summary

| Rating | Programs |
|---|---|
| Exposed | 6 |
| Review | 3 |
| None detected | 18 |

## Programs

| Program | Rating | What breaks | Reachable | Control | Signals |
|---|---|---|---|---|---|
| agave_alt_bn128_sbpfv3 | exposed | forgeable proof | yes | local file | sol_alt_bn128_group_op |
| drift_v2 | exposed | forgeable authority | yes | local file | Ed25519SigVerify111111111111111111111111111 |
| pyth_solana_receiver | exposed | forgeable authority | yes | local file | sol_secp256k1_recover |
| swig_wallet | exposed | forgeable authority | indirect only | local file | Secp256r1SigVerify1111111111111111111111111, sol_secp256k1_recover |
| wormhole_core_bridge_mainnet | exposed | forgeable authority | yes | local file | KeccakSecp256k11111111111111111111111111111 |
| wormhole_verify_vaa_shim | exposed | forgeable authority | yes | local file | sol_secp256k1_recover |
| spl_elgamal_registry | review | broken privacy | yes | local file | ZkE1Gama1Proof11111111111111111111111111111 |
| spl_token_2022_11_0_0 | review | broken privacy, needs review | yes | local file | ZkE1Gama1Proof11111111111111111111111111111, sol_curve_group_op |
| token_2022_mollusk | review | broken privacy | yes | local file | ZkE1Gama1Proof11111111111111111111111111111 |
| address_lookup_table | none detected | — | — | local file | — |
| associated_token | none detected | — | — | local file | — |
| core_bpf_stake_5_0_0 | none detected | — | — | local file | — |
| dflow_test_program | none detected | — | — | local file | — |
| memo | none detected | — | — | local file | — |
| memo_v1 | none detected | — | — | local file | — |
| meteora_dlmm | none detected | — | — | local file | — |
| mpl_token_metadata | none detected | — | — | local file | — |
| openbook_v2 | none detected | — | — | local file | — |
| orca_whirlpool | none detected | — | — | local file | — |
| p_token_mollusk | none detected | — | — | local file | — |
| phoenix_dex | none detected | — | — | local file | — |
| pinocchio_token_program | none detected | — | — | local file | — |
| serum_dex | none detected | — | — | local file | — |
| spl_noop | none detected | — | — | local file | — |
| spl_token_3_5_0 | none detected | — | — | local file | — |
| spl_transfer_hook_example | none detected | — | — | local file | — |
| wormhole_post_message_shim | none detected | — | — | local file | — |

## Details

### agave_alt_bn128_sbpfv3

- Rating: **exposed**
- Control: local file
- Binary size: 43496 bytes
- Call graph: 44 functions, 22 reachable from the entrypoint by direct calls, 22 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| exposed | forgeable proof | yes | `sol_alt_bn128_group_op`: BN254 curve and pairing operations (Groth16-style proof verification) (37 call sites). Reachable from the entrypoint: it sits in the entrypoint function. |

### drift_v2

- Rating: **exposed**
- Control: local file
- Binary size: 5987552 bytes
- Call graph: 2706 functions, 1668 reachable from the entrypoint by direct calls, 1038 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| exposed | forgeable authority | yes | Reference to the Ed25519 precompile (1 copy in data): the program checks signatures over messages it chooses itself. Reachable from the entrypoint, 5 calls deep. |
| info | info | yes | Reference to the instructions sysvar (1 copy in data, built from immediates in code 4 times): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 4 calls deep. |
| info | info | — | 13 addresses stored or compared in code, other than well-known programs: 11 on the Ed25519 curve (a private key can exist), 2 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH`: stored
- `srmqPvymJeFKQ4zGQed1GFppgkRHL9kaELCbyksJtPX`: stored
- `6JjHXLheGSNvvexgzMthEcgjkcirDrGduc3HAKB2P1v2`: stored
- `JUP3c2Uh3WA4Ng34tw6kPd2G4C5BB21Xo36Je1s32Ph`: stored
- `JUP4Fb2cqiRUcaTHdrPC8h2gNsA2ETXiPDD33WcGuJB`: stored
- `JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4`: stored
- `HDwcJBJXjL9FpJ7UBsYBtaDjsBUhuLCUYoz3zr8SWWaQ`: stored
- `G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha`: stored
- `MarBmsSgKXdrN1egZf5sqe1TMai9K1rChYNDJgjq7aD`: stored
- `opnb2LAfJYbRMAHHvqjCwQxanZn7ReEHp1k81EohpZb`: stored
- `PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY`: stored

### pyth_solana_receiver

- Rating: **exposed**
- Control: local file
- Binary size: 408672 bytes
- Call graph: 450 functions, 279 reachable from the entrypoint by direct calls, 171 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| exposed | forgeable authority | yes | `sol_secp256k1_recover`: recovers ECDSA (secp256k1) public keys inside the program (1 call site). Reachable from the entrypoint, 4 calls deep. |
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha`: stored
- `HDwcJBJXjL9FpJ7UBsYBtaDjsBUhuLCUYoz3zr8SWWaQ`: stored

### swig_wallet

- Rating: **exposed**
- Control: local file
- Binary size: 125120 bytes
- Call graph: 193 functions, 92 reachable from the entrypoint by direct calls, 101 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| exposed | forgeable authority | indirect only | Reference to the secp256r1 (P-256) precompile (built from immediates in code 1 time): the program checks signatures over messages it chooses itself. Reachable only through an indirect call. |
| exposed | forgeable authority | indirect only | `sol_secp256k1_recover`: recovers ECDSA (secp256k1) public keys inside the program (1 call site). Reachable only through an indirect call. |
| info | info | indirect only | Reference to the instructions sysvar (built from immediates in code 1 time): instruction introspection, the usual way to read a precompile's result. Reachable only through an indirect call. |
| info | info | — | 1 address stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB`: compared

### wormhole_core_bridge_mainnet

- Rating: **exposed**
- Control: local file
- Binary size: 973360 bytes
- Call graph: 759 functions, 594 reachable from the entrypoint by direct calls, 165 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| exposed | forgeable authority | yes | Reference to the secp256k1 precompile (built from immediates in code 1 time): the program checks signatures over messages it chooses itself. Reachable from the entrypoint, 5 calls deep. |
| info | info | yes | Reference to the instructions sysvar (1 copy in data): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 5 calls deep. |

### wormhole_verify_vaa_shim

- Rating: **exposed**
- Control: local file
- Binary size: 97320 bytes
- Call graph: 160 functions, 61 reachable from the entrypoint by direct calls, 99 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| exposed | forgeable authority | yes | `sol_secp256k1_recover`: recovers ECDSA (secp256k1) public keys inside the program (1 call site). Reachable from the entrypoint, 2 calls deep. |
| info | info | — | 1 address stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at`: compared and stored

### spl_elgamal_registry

- Rating: **review**
- Control: local file
- Binary size: 83400 bytes
- Call graph: 152 functions, 68 reachable from the entrypoint by direct calls, 84 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| review | broken privacy | yes | Reference to the ZK ElGamal proof program (built from immediates in code 2 times): confidential balances and their proofs rest on the discrete-log problem; encrypted data recorded today can be decrypted later. Reachable from the entrypoint, 2 calls deep. |
| info | info | yes | Reference to the instructions sysvar (built from immediates in code 1 time): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 4 calls deep. |

### spl_token_2022_11_0_0

- Rating: **review**
- Control: local file
- Binary size: 615936 bytes
- Call graph: 542 functions, 435 reachable from the entrypoint by direct calls, 107 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| review | broken privacy | yes | Reference to the ZK ElGamal proof program (built from immediates in code 11 times): confidential balances and their proofs rest on the discrete-log problem; encrypted data recorded today can be decrypted later. Reachable from the entrypoint, 3 calls deep. |
| review | needs review | yes | `sol_curve_group_op`: curve25519, BLS12-381 or secp256r1 group operations (discrete-log cryptography) (3 call sites). Reachable from the entrypoint, 4 calls deep. |
| info | info | yes | Reference to the instructions sysvar (built from immediates in code 1 time): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 5 calls deep. |
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`: compared

### token_2022_mollusk

- Rating: **review**
- Control: local file
- Binary size: 1382016 bytes
- Call graph: 555 functions, 411 reachable from the entrypoint by direct calls, 144 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| review | broken privacy | yes | Reference to the ZK ElGamal proof program (built from immediates in code 3 times): confidential balances and their proofs rest on the discrete-log problem; encrypted data recorded today can be decrypted later. Reachable from the entrypoint, 3 calls deep. |
| info | info | yes | Reference to the instructions sysvar (built from immediates in code 1 time): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 5 calls deep. |
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`: compared

### address_lookup_table

- Rating: **none detected**
- Control: local file
- Binary size: 170144 bytes
- Call graph: 216 functions, 72 reachable from the entrypoint by direct calls, 144 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### associated_token

- Rating: **none detected**
- Control: local file
- Binary size: 105032 bytes
- Call graph: 159 functions, 105 reachable from the entrypoint by direct calls, 54 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### core_bpf_stake_5_0_0

- Rating: **none detected**
- Control: local file
- Binary size: 202280 bytes
- Call graph: 256 functions, 144 reachable from the entrypoint by direct calls, 112 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### dflow_test_program

- Rating: **none detected**
- Control: local file
- Binary size: 946536 bytes
- Call graph: 409 functions, 279 reachable from the entrypoint by direct calls, 130 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | — | 5 addresses stored or compared in code, other than well-known programs: 5 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `DF1ow3DqMj3HvTj8i8J9yM2hE9hCrLLXpdbaKZu4ZPnz`: compared and stored
- `F1viZp1TY3aAppNVLvhC9K4eywqgnjECyfwnWLhcLCHU`: compared
- `F2Me9XknvkPYjvoEgTXXKqARg58Ezo6ZmGhpYdS3UTmF`: compared
- `F3N6Fibw1QSLHSSnqL6U2Wx7qxYaL6WYb2qLkoWNjMyD`: compared
- `F4xrRXofUmAHPyGGzSbQjeXjG4ufj8rKBEywQjkYVkd`: compared

### memo

- Rating: **none detected**
- Control: local file
- Binary size: 74800 bytes
- Call graph: 238 functions, 87 reachable from the entrypoint by direct calls, 151 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### memo_v1

- Rating: **none detected**
- Control: local file
- Binary size: 17280 bytes
- Call graph: 67 functions, 56 reachable from the entrypoint by direct calls, 11 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### meteora_dlmm

- Rating: **none detected**
- Control: local file
- Binary size: 2067376 bytes
- Call graph: 1064 functions, 889 reachable from the entrypoint by direct calls, 175 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | yes | Reference to the instructions sysvar (built from immediates in code 3 times): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 3 calls deep. |
| info | info | — | 8 addresses stored or compared in code, other than well-known programs: 5 on the Ed25519 curve (a private key can exist), 3 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo`: compared and stored
- `MFGQxwAmB91SwuYX36okv2Qmdc9aMuHTwWGUrp4AtB1`: stored
- `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`: compared
- `5unTfT2kssBuNvHPY6LbJfJpLqEcdMxGYLWHwShaeTLi`: compared
- `DHLXnJdACTY83yKwnUkeoDjqi4QBbsYGa1v8tJL76ViX`: compared

### mpl_token_metadata

- Rating: **none detected**
- Control: local file
- Binary size: 688808 bytes
- Call graph: 1279 functions, 1070 reachable from the entrypoint by direct calls, 209 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | yes | Reference to the instructions sysvar (1 copy in data): instruction introspection, the usual way to read a precompile's result. Reachable from the entrypoint, 2 calls deep. |
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `auth9SigNpDKz4sJJ1DfCTuZrZNSAgh9sFD3rboVmgg`: stored

### openbook_v2

- Rating: **none detected**
- Control: local file
- Binary size: 2059776 bytes
- Call graph: 739 functions, 543 reachable from the entrypoint by direct calls, 196 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | — | 1 address stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `opnb2LAfJYbRMAHHvqjCwQxanZn7ReEHp1k81EohpZb`: stored

### orca_whirlpool

- Rating: **none detected**
- Control: local file
- Binary size: 1719448 bytes
- Call graph: 974 functions, 730 reachable from the entrypoint by direct calls, 244 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `iwhrLHdsgrvmnwU8GF2FSmyabSMjfHwFGJAX2ufJ3ZN`: compared and stored
- `3axbTs2z5GBy6usVbNVoqEgZMng3vZvMnAoX29BFfwhr`: stored

### p_token_mollusk

- Rating: **none detected**
- Control: local file
- Binary size: 108600 bytes
- Call graph: 30 functions, 25 reachable from the entrypoint by direct calls, 5 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### phoenix_dex

- Rating: **none detected**
- Control: local file
- Binary size: 5000000 bytes
- Call graph: 1157 functions, 212 reachable from the entrypoint by direct calls, 945 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY`: stored

### pinocchio_token_program

- Rating: **none detected**
- Control: local file
- Binary size: 100312 bytes
- Call graph: 34 functions, 28 reachable from the entrypoint by direct calls, 6 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### serum_dex

- Rating: **none detected**
- Control: local file
- Binary size: 373344 bytes
- Call graph: 244 functions, 146 reachable from the entrypoint by direct calls, 98 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | — | 2 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `SRMuApVNdxXokk5GT7XD5cUUgXMBCoAz2LHeuAoKWRt`: stored
- `MSRMcoVyrFxnSgo5uXwone5SKcGhT1KEJMFEkMEWf9L`: stored

### spl_noop

- Rating: **none detected**
- Control: local file
- Binary size: 19960 bytes
- Call graph: 53 functions, 28 reachable from the entrypoint by direct calls, 25 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### spl_token_3_5_0

- Rating: **none detected**
- Control: local file
- Binary size: 134080 bytes
- Call graph: 167 functions, 120 reachable from the entrypoint by direct calls, 47 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### spl_transfer_hook_example

- Rating: **none detected**
- Control: local file
- Binary size: 112424 bytes
- Call graph: 178 functions, 91 reachable from the entrypoint by direct calls, 87 only through indirect calls, 0 with no path found

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### wormhole_post_message_shim

- Rating: **none detected**
- Control: local file
- Binary size: 40344 bytes
- Call graph: 86 functions, 34 reachable from the entrypoint by direct calls, 52 only through indirect calls, 0 with no path found

| Severity | What breaks | Reachable | Finding |
|---|---|---|---|
| info | info | — | 3 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `EtZMZM22ViKMo4r5y4Anovs3wKQ2owUmDpjygnMMcdEX`: compared and stored
- `worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth`: compared

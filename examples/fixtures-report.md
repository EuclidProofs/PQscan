# pqscan report

Scanned with pqscan 0.2.1 (Euclid Research).

What each program relies on that the network's post-quantum migration does not replace. This is static analysis of the deployed binary: a signal shows that the cryptography is present, not how the program uses it.

## Summary

| Rating | Programs |
|---|---|
| Exposed | 3 |
| Review | 2 |
| None detected | 18 |

## Programs

| Program | Rating | What breaks | Control | Signals |
|---|---|---|---|---|
| pyth_solana_receiver | exposed | forgeable authority | local file | sol_secp256k1_recover |
| wormhole_core_bridge_mainnet | exposed | forgeable authority | local file | KeccakSecp256k11111111111111111111111111111 |
| wormhole_verify_vaa_shim | exposed | forgeable authority | local file | sol_secp256k1_recover |
| spl_token_2022_11_0_0 | review | broken privacy, needs review | local file | ZkE1Gama1Proof11111111111111111111111111111, sol_curve_group_op |
| token_2022_mollusk | review | broken privacy | local file | ZkE1Gama1Proof11111111111111111111111111111 |
| address_lookup_table | none detected | — | local file | — |
| associated_token | none detected | — | local file | — |
| core_bpf_stake_5_0_0 | none detected | — | local file | — |
| dflow_test_program | none detected | — | local file | — |
| memo | none detected | — | local file | — |
| memo_v1 | none detected | — | local file | — |
| meteora_dlmm | none detected | — | local file | — |
| mpl_token_metadata | none detected | — | local file | — |
| openbook_v2 | none detected | — | local file | — |
| orca_whirlpool | none detected | — | local file | — |
| p_token_mollusk | none detected | — | local file | — |
| phoenix_dex | none detected | — | local file | — |
| pinocchio_token_program | none detected | — | local file | — |
| serum_dex | none detected | — | local file | — |
| spl_noop | none detected | — | local file | — |
| spl_token_3_5_0 | none detected | — | local file | — |
| spl_transfer_hook_example | none detected | — | local file | — |
| wormhole_post_message_shim | none detected | — | local file | — |

## Details

### pyth_solana_receiver

- Rating: **exposed**
- Control: local file
- Binary size: 408672 bytes

| Severity | What breaks | Finding |
|---|---|---|
| exposed | forgeable authority | `sol_secp256k1_recover`: recovers ECDSA (secp256k1) public keys inside the program (1 call site). |
| info | info | 2 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `G6EoTTTgpkNBtVXo96EQp2m6uwwVh2Kt6YidjkmQqoha`
- `HDwcJBJXjL9FpJ7UBsYBtaDjsBUhuLCUYoz3zr8SWWaQ`

### wormhole_core_bridge_mainnet

- Rating: **exposed**
- Control: local file
- Binary size: 973360 bytes

| Severity | What breaks | Finding |
|---|---|---|
| exposed | forgeable authority | Reference to the secp256k1 precompile (built from immediates in code 1 time): the program checks signatures over messages it chooses itself. |
| info | info | Reference to the instructions sysvar (1 copy in data): instruction introspection, the usual way to read a precompile's result. |

### wormhole_verify_vaa_shim

- Rating: **exposed**
- Control: local file
- Binary size: 97320 bytes

| Severity | What breaks | Finding |
|---|---|---|
| exposed | forgeable authority | `sol_secp256k1_recover`: recovers ECDSA (secp256k1) public keys inside the program (1 call site). |
| info | info | 1 address stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at`

### spl_token_2022_11_0_0

- Rating: **review**
- Control: local file
- Binary size: 615936 bytes

| Severity | What breaks | Finding |
|---|---|---|
| review | broken privacy | Reference to the ZK ElGamal proof program (built from immediates in code 11 times): confidential balances and their proofs rest on the discrete-log problem; encrypted data recorded today can be decrypted later. |
| review | needs review | `sol_curve_group_op`: curve25519 group operations (discrete-log cryptography) (3 call sites). |
| info | info | Reference to the instructions sysvar (built from immediates in code 1 time): instruction introspection, the usual way to read a precompile's result. |
| info | info | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`

### token_2022_mollusk

- Rating: **review**
- Control: local file
- Binary size: 1382016 bytes

| Severity | What breaks | Finding |
|---|---|---|
| review | broken privacy | Reference to the ZK ElGamal proof program (built from immediates in code 3 times): confidential balances and their proofs rest on the discrete-log problem; encrypted data recorded today can be decrypted later. |
| info | info | Reference to the instructions sysvar (built from immediates in code 1 time): instruction introspection, the usual way to read a precompile's result. |
| info | info | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`

### address_lookup_table

- Rating: **none detected**
- Control: local file
- Binary size: 170144 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### associated_token

- Rating: **none detected**
- Control: local file
- Binary size: 105032 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### core_bpf_stake_5_0_0

- Rating: **none detected**
- Control: local file
- Binary size: 202280 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### dflow_test_program

- Rating: **none detected**
- Control: local file
- Binary size: 946536 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | 5 addresses stored or compared in code, other than well-known programs: 5 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `DF1ow3DqMj3HvTj8i8J9yM2hE9hCrLLXpdbaKZu4ZPnz`
- `F1viZp1TY3aAppNVLvhC9K4eywqgnjECyfwnWLhcLCHU`
- `F2Me9XknvkPYjvoEgTXXKqARg58Ezo6ZmGhpYdS3UTmF`
- `F3N6Fibw1QSLHSSnqL6U2Wx7qxYaL6WYb2qLkoWNjMyD`
- `F4xrRXofUmAHPyGGzSbQjeXjG4ufj8rKBEywQjkYVkd`

### memo

- Rating: **none detected**
- Control: local file
- Binary size: 74800 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### memo_v1

- Rating: **none detected**
- Control: local file
- Binary size: 17280 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### meteora_dlmm

- Rating: **none detected**
- Control: local file
- Binary size: 2067376 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | Reference to the instructions sysvar (built from immediates in code 3 times): instruction introspection, the usual way to read a precompile's result. |
| info | info | 8 addresses stored or compared in code, other than well-known programs: 5 on the Ed25519 curve (a private key can exist), 3 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo`
- `MFGQxwAmB91SwuYX36okv2Qmdc9aMuHTwWGUrp4AtB1`
- `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`
- `5unTfT2kssBuNvHPY6LbJfJpLqEcdMxGYLWHwShaeTLi`
- `DHLXnJdACTY83yKwnUkeoDjqi4QBbsYGa1v8tJL76ViX`

### mpl_token_metadata

- Rating: **none detected**
- Control: local file
- Binary size: 688808 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | Reference to the instructions sysvar (1 copy in data): instruction introspection, the usual way to read a precompile's result. |
| info | info | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `auth9SigNpDKz4sJJ1DfCTuZrZNSAgh9sFD3rboVmgg`

### openbook_v2

- Rating: **none detected**
- Control: local file
- Binary size: 2059776 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | 1 address stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `opnb2LAfJYbRMAHHvqjCwQxanZn7ReEHp1k81EohpZb`

### orca_whirlpool

- Rating: **none detected**
- Control: local file
- Binary size: 1719448 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | 2 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `iwhrLHdsgrvmnwU8GF2FSmyabSMjfHwFGJAX2ufJ3ZN`
- `3axbTs2z5GBy6usVbNVoqEgZMng3vZvMnAoX29BFfwhr`

### p_token_mollusk

- Rating: **none detected**
- Control: local file
- Binary size: 108600 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### phoenix_dex

- Rating: **none detected**
- Control: local file
- Binary size: 5000000 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | 2 addresses stored or compared in code, other than well-known programs: 1 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY`

### pinocchio_token_program

- Rating: **none detected**
- Control: local file
- Binary size: 100312 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### serum_dex

- Rating: **none detected**
- Control: local file
- Binary size: 373344 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | 2 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 0 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `SRMuApVNdxXokk5GT7XD5cUUgXMBCoAz2LHeuAoKWRt`
- `MSRMcoVyrFxnSgo5uXwone5SKcGhT1KEJMFEkMEWf9L`

### spl_noop

- Rating: **none detected**
- Control: local file
- Binary size: 19960 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### spl_token_3_5_0

- Rating: **none detected**
- Control: local file
- Binary size: 134080 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### spl_transfer_hook_example

- Rating: **none detected**
- Control: local file
- Binary size: 112424 bytes

No curve cryptography detected. The program relies only on transaction signatures, which the network migration covers.

### wormhole_post_message_shim

- Rating: **none detected**
- Control: local file
- Binary size: 40344 bytes

| Severity | What breaks | Finding |
|---|---|---|
| info | info | 3 addresses stored or compared in code, other than well-known programs: 2 on the Ed25519 curve (a private key can exist), 1 off it (derived, nobody can sign). Each may be another program, a mint or a signer key; `--resolve-keys` tells them apart. |

Embedded addresses that are valid keys:

- `EtZMZM22ViKMo4r5y4Anovs3wKQ2owUmDpjygnMMcdEX`
- `worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth`

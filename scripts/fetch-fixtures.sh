#!/usr/bin/env bash
# Download the real program binaries the tests check against.
#
# They come from the projects' own public repositories, at pinned commits,
# and are verified against fixtures.sha256. Nothing is executed: the scanner
# only reads the bytes.
set -euo pipefail

cd "$(dirname "$0")/.."
dest=fixtures-real
mkdir -p "$dest"

# fetch <owner/repo> <commit> <path in repo> <name here>
fetch() {
  local url="https://raw.githubusercontent.com/$1/$2/$3"
  if [ ! -s "$dest/$4" ]; then
    echo "fetching $4"
    curl -fsSL --retry 3 -o "$dest/$4" "$url"
  fi
}

NTT=5e56c0a0bfce0b3705cc2c1beaffca83dfec5341
fetch wormhole-foundation/native-token-transfers $NTT solana/tests/fixtures/mainnet_core_bridge.so wormhole_core_bridge_mainnet.so
fetch wormhole-foundation/native-token-transfers $NTT solana/tests/fixtures/mainnet_wormhole_verify_vaa_shim.so wormhole_verify_vaa_shim.so
fetch wormhole-foundation/native-token-transfers $NTT solana/tests/fixtures/mainnet_wormhole_post_message_shim.so wormhole_post_message_shim.so

DRIFT=13e8e9b8d614f3b62e3a65a8c372c819e6529aeb
fetch drift-labs/protocol-v2 $DRIFT tests/fixtures/pyth_solana_receiver.so pyth_solana_receiver.so
fetch drift-labs/protocol-v2 $DRIFT tests/fixtures/phoenix_dex.so phoenix_dex.so
fetch drift-labs/protocol-v2 $DRIFT tests/fixtures/openbook.so openbook_v2.so
fetch drift-labs/protocol-v2 $DRIFT tests/fixtures/serum_dex.so serum_dex.so
fetch drift-labs/protocol-v2 $DRIFT tests/fixtures/spl_transfer_hook_example.so spl_transfer_hook_example.so

WORMHOLE=3b1f0d711e1eba260d36686f45bf005fc0673113
fetch wormhole-foundation/wormhole $WORMHOLE solana/external/mpl_token_metadata.so mpl_token_metadata.so

LIGHT=bec7b830250126e1f6a2993872599f45af6e0aa0
fetch Lightprotocol/light-protocol $LIGHT third-party/solana-program-library/spl_noop.so spl_noop.so

MOLLUSK=533358fa2564ceb9805ea42cbe4afee2d34d3a89
fetch anza-xyz/mollusk $MOLLUSK programs/token-2022/src/elf/token_2022.so token_2022_mollusk.so
fetch anza-xyz/mollusk $MOLLUSK programs/token/src/elf/token.so p_token_mollusk.so
fetch anza-xyz/mollusk $MOLLUSK programs/token/src/elf/associated_token.so associated_token.so
fetch anza-xyz/mollusk $MOLLUSK programs/memo/src/elf/memo.so memo.so
fetch anza-xyz/mollusk $MOLLUSK programs/memo/src/elf/memo-v1.so memo_v1.so

LITESVM=ee121c8200e4be152509ba4689bd155ed2a14d1c
E=crates/litesvm/src/programs/elf
fetch LiteSVM/litesvm $LITESVM $E/spl_token-3.5.0.so spl_token_3_5_0.so
fetch LiteSVM/litesvm $LITESVM $E/spl_token_2022-11.0.0.so spl_token_2022_11_0_0.so
fetch LiteSVM/litesvm $LITESVM $E/pinocchio_token_program.so pinocchio_token_program.so
fetch LiteSVM/litesvm $LITESVM $E/core_bpf_stake-5.0.0.so core_bpf_stake_5_0_0.so
fetch LiteSVM/litesvm $LITESVM $E/address_lookup_table.so address_lookup_table.so
fetch LiteSVM/litesvm $LITESVM crates/litesvm/test_programs/DF1ow3DqMj3HvTj8i8J9yM2hE9hCrLLXpdbaKZu4ZPnz.so dflow_test_program.so

ORCA=cc683ec92acb5e7606caa3d8e514d9383e9c7c11
fetch orca-so/whirlpools $ORCA legacy-sdk/whirlpool/tests/external_program/whirlpool_immutable.so orca_whirlpool.so

METEORA=1532e540db41ac405dbf4c5bb2ddfceaa1f98ff1
fetch MeteoraAg/dlmm-sdk $METEORA commons/tests/artifacts/lb_clmm_prod.so meteora_dlmm.so

# The full Drift program, which verifies signed orders through the Ed25519 precompile.
MARGINFI=eaec844cebf0d926429032f2d5005fe37b7b9aaa
fetch mrgnlabs/marginfi-v2 $MARGINFI tests/fixtures/drift.so drift_v2.so

# The validator's own pairing test program, built in the SBPFv3 format.
AGAVE=1e809a7adad6b413f70c3e2171ab7a89b4fa9e87
fetch anza-xyz/agave $AGAVE cli/tests/fixtures/alt_bn128.so agave_alt_bn128_sbpfv3.so

TOKEN2022=24a7513f0d65329b8fb0ddce9a9e42252c60f44d
fetch solana-program/token-2022 $TOKEN2022 clients/rust-legacy/tests/fixtures/spl_elgamal_registry.so spl_elgamal_registry.so

# The Swig smart wallet, which checks passkey signatures through the secp256r1 precompile.
SWIG=5ca5557244c858245f247b49ffe4a0a9b3a0943d
fetch anagrambuild/swig-ts $SWIG examples/secp-ui/test-validator/genesis/swig.so swig_wallet.so

# macOS ships shasum, Linux ships sha256sum.
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$dest" && sha256sum -c ../fixtures.sha256)
else
  (cd "$dest" && shasum -a 256 -c ../fixtures.sha256)
fi
echo "fixtures ready in $dest/"

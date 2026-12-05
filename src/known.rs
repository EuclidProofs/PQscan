//! Addresses, syscalls and curve constants the scanner knows about.

use crate::model::{Label, Severity};

/// What a reference to a well-known address means for the scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrKind {
    /// A signature-verification precompile: the program checks signatures
    /// over messages of its own choosing.
    SigPrecompile,
    /// The ZK ElGamal / ZK token proof programs (discrete-log proofs and encryption).
    ZkProof,
    /// The instructions sysvar. Context only: needed to read precompile results.
    InstructionsSysvar,
    /// A well-known program, sysvar or mint. Never a finding.
    Benign,
}

pub struct KnownAddr {
    pub b58: &'static str,
    pub name: &'static str,
    pub kind: AddrKind,
}

pub const KNOWN_ADDRS: &[KnownAddr] = &[
    KnownAddr { b58: "Ed25519SigVerify111111111111111111111111111", name: "Ed25519 precompile", kind: AddrKind::SigPrecompile },
    KnownAddr { b58: "KeccakSecp256k11111111111111111111111111111", name: "secp256k1 precompile", kind: AddrKind::SigPrecompile },
    KnownAddr { b58: "Secp256r1SigVerify1111111111111111111111111", name: "secp256r1 (P-256) precompile", kind: AddrKind::SigPrecompile },
    KnownAddr { b58: "ZkE1Gama1Proof11111111111111111111111111111", name: "ZK ElGamal proof program", kind: AddrKind::ZkProof },
    KnownAddr { b58: "ZkTokenProof1111111111111111111111111111111", name: "ZK token proof program (legacy)", kind: AddrKind::ZkProof },
    KnownAddr { b58: "Sysvar1nstructions1111111111111111111111111", name: "instructions sysvar", kind: AddrKind::InstructionsSysvar },
    // Benign: excluded from embedded-key candidates.
    KnownAddr { b58: "11111111111111111111111111111111", name: "System program", kind: AddrKind::Benign },
    KnownAddr { b58: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", name: "SPL Token", kind: AddrKind::Benign },
    KnownAddr { b58: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", name: "Token-2022", kind: AddrKind::Benign },
    KnownAddr { b58: "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", name: "Associated Token Account", kind: AddrKind::Benign },
    KnownAddr { b58: "So11111111111111111111111111111111111111112", name: "Wrapped SOL mint", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarRent111111111111111111111111111111111", name: "rent sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarC1ock11111111111111111111111111111111", name: "clock sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarS1otHashes111111111111111111111111111", name: "slot hashes sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarS1otHistory11111111111111111111111111", name: "slot history sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarStakeHistory1111111111111111111111111", name: "stake history sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarEpochSchedu1e111111111111111111111111", name: "epoch schedule sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarRecentB1ockHashes11111111111111111111", name: "recent blockhashes sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarFees111111111111111111111111111111111", name: "fees sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarRewards111111111111111111111111111111", name: "rewards sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarEpochRewards1111111111111111111111111", name: "epoch rewards sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "SysvarLastRestartS1ot1111111111111111111111", name: "last restart slot sysvar", kind: AddrKind::Benign },
    KnownAddr { b58: "ComputeBudget111111111111111111111111111111", name: "Compute Budget", kind: AddrKind::Benign },
    KnownAddr { b58: "BPFLoaderUpgradeab1e11111111111111111111111", name: "Upgradeable BPF loader", kind: AddrKind::Benign },
    KnownAddr { b58: "BPFLoader2111111111111111111111111111111111", name: "BPF loader v2", kind: AddrKind::Benign },
    KnownAddr { b58: "BPFLoader1111111111111111111111111111111111", name: "BPF loader v1", kind: AddrKind::Benign },
    KnownAddr { b58: "LoaderV411111111111111111111111111111111111", name: "Loader v4", kind: AddrKind::Benign },
    KnownAddr { b58: "NativeLoader1111111111111111111111111111111", name: "Native loader", kind: AddrKind::Benign },
    KnownAddr { b58: "Stake11111111111111111111111111111111111111", name: "Stake program", kind: AddrKind::Benign },
    KnownAddr { b58: "Vote111111111111111111111111111111111111111", name: "Vote program", kind: AddrKind::Benign },
    KnownAddr { b58: "Config1111111111111111111111111111111111111", name: "Config program", kind: AddrKind::Benign },
    KnownAddr { b58: "AddressLookupTab1e1111111111111111111111111", name: "Address Lookup Table", kind: AddrKind::Benign },
    KnownAddr { b58: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", name: "Memo", kind: AddrKind::Benign },
    KnownAddr { b58: "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo", name: "Memo v1", kind: AddrKind::Benign },
    KnownAddr { b58: "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s", name: "Metaplex Token Metadata", kind: AddrKind::Benign },
    KnownAddr { b58: "noopb9bkMVfRPU8AsbpTUg8AQkHtKwMYZiFUjNRtMmV", name: "SPL Noop", kind: AddrKind::Benign },
    KnownAddr { b58: "cmtDvXumGCrqC1Age74AVPhSRVXJMd8PJS91L8KbNCK", name: "SPL Account Compression", kind: AddrKind::Benign },
];

pub const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
pub const LOADER_UPGRADEABLE: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
pub const LOADER_V2: &str = "BPFLoader2111111111111111111111111111111111";
pub const LOADER_V1: &str = "BPFLoader1111111111111111111111111111111111";
pub const LOADER_V4: &str = "LoaderV411111111111111111111111111111111111";

pub struct Syscall {
    pub name: &'static str,
    pub severity: Severity,
    pub label: Label,
    pub meaning: &'static str,
}

/// Checked against the syscalls registered in the validator source
/// (anza-xyz/agave `syscalls/src/lib.rs`, commit 1e809a7, 3 December 2026).
/// Every curve-related syscall it registers is listed here; the hash and
/// memory syscalls are not, since Shor's algorithm does not break them.
/// The same source registers exactly three precompiles: Ed25519, secp256k1
/// and secp256r1. It has no post-quantum signature syscall yet.
pub const SYSCALLS: &[Syscall] = &[
    Syscall {
        name: "sol_secp256k1_recover",
        severity: Severity::Exposed,
        label: Label::ForgeableAuthority,
        meaning: "recovers ECDSA (secp256k1) public keys inside the program",
    },
    Syscall {
        name: "sol_alt_bn128_group_op",
        severity: Severity::Exposed,
        label: Label::ForgeableProof,
        meaning: "BN254 curve and pairing operations (Groth16-style proof verification)",
    },
    Syscall {
        name: "sol_alt_bn128_compression",
        severity: Severity::Exposed,
        label: Label::ForgeableProof,
        meaning: "BN254 point compression (pairing-based proof verification)",
    },
    Syscall {
        name: "sol_curve_pairing_map",
        severity: Severity::Exposed,
        label: Label::ForgeableProof,
        meaning: "BLS12-381 pairing (BLS signature or pairing-based proof verification)",
    },
    Syscall {
        name: "sol_curve_validate_point",
        severity: Severity::Review,
        label: Label::Review,
        meaning: "curve25519, BLS12-381 or secp256r1 point validation (discrete-log cryptography)",
    },
    Syscall {
        name: "sol_curve_group_op",
        severity: Severity::Review,
        label: Label::Review,
        meaning: "curve25519, BLS12-381 or secp256r1 group operations (discrete-log cryptography)",
    },
    Syscall {
        name: "sol_curve_multiscalar_mul",
        severity: Severity::Review,
        label: Label::Review,
        meaning: "curve25519 multiscalar multiplication (discrete-log cryptography)",
    },
    Syscall {
        name: "sol_curve_decompress",
        severity: Severity::Review,
        label: Label::Review,
        meaning: "BLS12-381 point decompression (pairing-based cryptography)",
    },
    Syscall {
        name: "sol_big_mod_exp",
        severity: Severity::Review,
        label: Label::Review,
        meaning: "big modular exponentiation (possible RSA-style checks)",
    },
    Syscall {
        name: "sol_poseidon",
        severity: Severity::Info,
        label: Label::Info,
        meaning: "Poseidon hash. Hashes are not broken by Shor, but Poseidon usually sits inside an elliptic-curve proof system",
    },
];

pub struct CurveConst {
    pub name: &'static str,
    /// Big-endian hex of a 32-byte curve parameter.
    pub hex_be: &'static str,
}

/// 32-byte parameters that only appear when a curve library is compiled in.
/// Matched in both byte orders. Libraries that store field elements in
/// 51/52-bit limbs (curve25519-dalek, for one) will not match.
pub const CURVE_CONSTS: &[CurveConst] = &[
    CurveConst { name: "secp256k1 group order", hex_be: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141" },
    CurveConst { name: "secp256k1 generator x", hex_be: "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798" },
    CurveConst { name: "P-256 group order", hex_be: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551" },
    CurveConst { name: "P-256 generator x", hex_be: "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296" },
    // The same point as most P-256 code keeps it: multiplied by 2^256 mod p.
    CurveConst {
        name: "P-256 generator x (Montgomery form)",
        hex_be: "18905F76A53755C679FB732B7762251075BA95FC5FEDB60179E730D418A9143C",
    },
    CurveConst { name: "Ed25519 group order", hex_be: "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED" },
    CurveConst { name: "Ed25519 curve constant d", hex_be: "52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3" },
    CurveConst { name: "BN254 base field modulus", hex_be: "30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47" },
    CurveConst { name: "BN254 scalar field modulus", hex_be: "30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001" },
    CurveConst { name: "BLS12-381 scalar field modulus", hex_be: "73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001" },
];

pub fn decode_b58(s: &str) -> Option<[u8; 32]> {
    let v = bs58::decode(s).into_vec().ok()?;
    v.try_into().ok()
}

pub fn encode_b58(b: &[u8; 32]) -> String {
    bs58::encode(b).into_string()
}

pub fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    assert_eq!(b.len(), 64, "curve constant must be 32 bytes of hex");
    for i in 0..32 {
        let hi = (b[2 * i] as char).to_digit(16).expect("hex");
        let lo = (b[2 * i + 1] as char).to_digit(16).expect("hex");
        out[i] = (hi * 16 + lo) as u8;
    }
    out
}

/// Name of a well-known address, if the bytes are one.
pub fn known_name(bytes: &[u8; 32]) -> Option<(&'static str, AddrKind)> {
    KNOWN_ADDRS
        .iter()
        .find(|k| decode_b58(k.b58).as_ref() == Some(bytes))
        .map(|k| (k.name, k.kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_address_decodes_to_32_bytes() {
        for k in KNOWN_ADDRS {
            assert!(decode_b58(k.b58).is_some(), "{} ({}) is not a 32-byte address", k.name, k.b58);
        }
        for s in [SYSTEM_PROGRAM, LOADER_UPGRADEABLE, LOADER_V2, LOADER_V1, LOADER_V4] {
            assert!(decode_b58(s).is_some(), "{s}");
        }
    }

    #[test]
    fn known_addresses_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for k in KNOWN_ADDRS {
            assert!(seen.insert(decode_b58(k.b58).unwrap()), "duplicate {}", k.b58);
        }
    }

    #[test]
    fn curve_constants_parse() {
        for c in CURVE_CONSTS {
            let _ = hex32(c.hex_be);
        }
    }
}

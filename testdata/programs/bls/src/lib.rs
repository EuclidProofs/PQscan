//! Test program for pqscan. Calls every curve syscall through the SDK's own
//! definitions, so the binary holds what a real program that used them would.
//! It is never deployed or run.
#![no_std]

use solana_define_syscall::{curve_constants::*, definitions::*};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

/// # Safety
/// Called by the loader with a pointer to the serialized input.
#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
    // Everything comes from the input, so nothing can be folded away.
    let op = *input;
    let a = input.add(8) as *const u8;
    let b = input.add(512) as *const u8;
    let out = input.add(1024);
    match op {
        0 => sol_curve_pairing_map(BLS12_381_LE, 1, a, b, out),
        1 => sol_curve_group_op(BLS12_381_G1_LE, GROUP_OP_ADD, a, b, out),
        2 => sol_curve_validate_point(BLS12_381_G2_LE, a, out),
        3 => sol_curve_decompress(BLS12_381_G1_LE, a, out),
        4 => sol_curve_multiscalar_mul(CURVE25519_RISTRETTO, a, b, 2, out),
        5 => sol_big_mod_exp(a, out),
        _ => 1,
    }
}

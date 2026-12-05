//! Test program for pqscan. Links three real curve libraries and uses each
//! for a scalar multiplication, the way a program that did its own
//! elliptic-curve arithmetic would. It is never deployed or run.
#![no_std]

use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use k256::elliptic_curve::{sec1::ToEncodedPoint, PrimeField};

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
    let point: [u8; 32] = *(input.add(8) as *const [u8; 32]);
    let scalar: [u8; 32] = *(input.add(40) as *const [u8; 32]);
    let out = core::slice::from_raw_parts_mut(input.add(128), 64);
    match op {
        0 => {
            let Some(p) = CompressedEdwardsY(point).decompress() else { return 1 };
            let s = Scalar::from_bytes_mod_order(scalar);
            out[..32].copy_from_slice((p * s).compress().as_bytes());
            0
        }
        1 => {
            let Some(s) = Option::<k256::Scalar>::from(k256::Scalar::from_repr(scalar.into())) else { return 1 };
            // Signature checks multiply scalars modulo the group order.
            let s = s * s + s;
            let p = (k256::ProjectivePoint::GENERATOR * s).to_affine().to_encoded_point(false);
            out.copy_from_slice(&p.as_bytes()[1..65]);
            0
        }
        2 => {
            let Some(s) = Option::<p256::Scalar>::from(p256::Scalar::from_repr(scalar.into())) else { return 1 };
            let s = s * s + s;
            let p = (p256::ProjectivePoint::GENERATOR * s).to_affine().to_encoded_point(false);
            out.copy_from_slice(&p.as_bytes()[1..65]);
            0
        }
        _ => 1,
    }
}

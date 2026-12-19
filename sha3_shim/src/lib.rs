// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// Flat `extern "Rust"`-callable wrapper around RustCrypto's `sha3` crate.
//
// Rattle's own FFI story (rattle/compiler/backend/abi/ffi/README.md,
// "Rust" section) accepts, as a parameter: a scalar or opaque type, a
// `&`/`&mut` to one, a slice of scalars, or a `&str`; and as a result,
// any of those but a `&mut` or reference to an opaque type, or `()`.
// So every function here is deliberately flat: `&[u8]` in, `&mut [u8]`
// out, nothing returned — no structs, no generics, nothing the FFI
// boundary can't already express.
//
// This crate is the trusted/axiomatic boundary for this experiment: see
// rattle-mlkem-port-notes.md for why SHA-3/SHAKE is called through FFI
// instead of hand-ported into Rattle, and what that means for the
// eventual binary's "verified" claim (it does not cover this crate).

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512, Shake128, Shake256};

/// Writes the SHA3-256 digest of `input` into `out`. Panics if
/// `out.len() != 32`.
pub fn sha3_256(input: &[u8], out: &mut [u8]) {
    assert_eq!(out.len(), 32);
    let digest = Sha3_256::digest(input);
    out.copy_from_slice(&digest);
}

/// Writes the SHA3-512 digest of `input` into `out`. Panics if
/// `out.len() != 64`.
pub fn sha3_512(input: &[u8], out: &mut [u8]) {
    assert_eq!(out.len(), 64);
    let digest = Sha3_512::digest(input);
    out.copy_from_slice(&digest);
}

/// Squeezes `out.len()` bytes of SHAKE-128 output for `input` into `out`.
pub fn shake128_xof(input: &[u8], out: &mut [u8]) {
    let mut xof = Shake128::default();
    xof.update(input);
    xof.finalize_xof().read(out);
}

/// Squeezes `out.len()` bytes of SHAKE-256 output for `input` into `out`.
pub fn shake256_xof(input: &[u8], out: &mut [u8]) {
    let mut xof = Shake256::default();
    xof.update(input);
    xof.finalize_xof().read(out);
}

/// A live SHAKE-128 squeeze, for callers (ML-KEM's rejection-sampling
/// `sample_uniform`, FIPS 203 Algorithm 7) that need to read output a few
/// bytes at a time without knowing the total length upfront. Exposed to
/// Rattle as an opaque `extern "Rust"` type (the FFI README's "Rust"
/// section): the rejection-sampling loop itself stays genuine Rattle
/// code in sha3_ffi.rt, calling this only for raw squeeze bytes.
pub struct Shake128Xof(Box<dyn XofReader>);

/// Starts a SHAKE-128 squeeze over `input`.
pub fn shake128_xof_new(input: &[u8]) -> Shake128Xof {
    let mut xof = Shake128::default();
    xof.update(input);
    Shake128Xof(Box::new(xof.finalize_xof()))
}

/// Squeezes the next `out.len()` bytes from `state`.
pub fn shake128_xof_squeeze(state: &mut Shake128Xof, out: &mut [u8]) {
    state.0.read(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    // NIST test vector: SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662
    // f580ff4de43b49fa82d80a4b80f8434a
    #[test]
    fn sha3_256_of_empty_matches_nist() {
        let mut out = [0u8; 32];
        sha3_256(b"", &mut out);
        assert_eq!(
            out,
            [
                0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
                0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
                0x80, 0xf8, 0x43, 0x4a,
            ]
        );
    }

    #[test]
    fn shake128_xof_length_is_whatever_the_caller_asks() {
        let mut out = [0u8; 10];
        shake128_xof(b"abc", &mut out);
        assert_ne!(out, [0u8; 10]);
    }
}

// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// Feasibility port of a handful of self-contained, allocation-free
// arithmetic primitives from mlkem-ref (src/lib.rs) to Rattle.
//
// This file is a `.rs` file, so it is in Rattle's Rust dialect: checked
// arithmetic panics on overflow instead of needing an explicit proof
// obligation discharged here, which keeps this feasibility pass close to
// the original Rust. Moving these to plain Rattle (`.rt`, no dialect
// attribute) to get real overflow-freedom proofs is follow-on work.

#![no_std]

// Keccak-f[1600]/FIPS-202 (SHA3-256/512, SHAKE-128/256), ported from the
// EPCC hash crate's 64-bit backend (see keccak.rt's header comment).
// This used to be an `extern "Rust"` FFI call into sha3_shim/RustCrypto
// (see rattle-mlkem-port-notes.md for that earlier design and why); it
// is now a genuine Rattle port, no FFI boundary.
mod keccak;

// Split out of keccak.rt's own tests -- see its header comment.
#[cfg(test)]
mod keccak_streaming_test;

// Thin mlkem-shaped wrappers (hash/kdf/prf_xof/expand/sample_uniform)
// over keccak.rt, matching mlkem-ref's own naming.
mod mlkem_hashing;

// `sample_uniform`'s rejection-sampling loop, kept dialect separately
// from mlkem_hashing.rt -- see sample_uniform.rs's header comment.
mod sample_uniform;

// The rest of ML-KEM (polynomial arithmetic, PKE, the KEM wrappers), as
// genuine Rattle code per the steering decision in
// rattle-mlkem-port-notes.md: only SHA-3/SHAKE itself is FFI-bound.
pub mod mlkem;

// C-ABI exports for the ACVP wrapper binary (wrapper/src/main.rs).
mod exports;

// Polynomial/NTT arithmetic (mlkem-ref's own src/lib.rs). Plain Rattle,
// proved -- see its header comment.
mod arith;

pub(crate) const Q: i32 = 3329;
pub(crate) const N: usize = 256;
pub(crate) const MAX_K: usize = 4;

// Exercises the mlkem_hashing -> keccak module boundary (not just keccak.rt's
// own tests): same NIST SHA3-256("") known answer, checked again from
// this side so a broken `mod`/wiring issue between the two would fail
// loudly here instead of only showing up once the rest of ML-KEM is used.
#[test]
fn mlkem_hashing_hash_of_empty_matches_nist() {
    let input: [u8; 0] = [];
    let mut out = [0u8; 32];
    mlkem_hashing::hash(&input, &mut out);
    let expected: [u8; 32] = [
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6,
        0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8,
        0x43, 0x4a,
    ];
    assert_eq!(out, expected);
}

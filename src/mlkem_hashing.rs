// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// Thin wrappers matching mlkem-ref's own `hash`/`kdf`/`prf`/`expand`
// naming (src/lib.rs), now backed by this crate's own Keccak port
// (../keccak.rs, ported from the EPCC hash crate) instead of an
// `extern "Rust"` FFI call into sha3_shim/RustCrypto. This module used
// to be named `sha3_ffi` (when it held the FFI import declarations
// itself); it's renamed to `mlkem_hashing` now that there's no FFI left
// to name it after — it's still kept separate from keccak.rs, since the
// module boundary (these five mlkem-shaped helpers vs. keccak.rs's
// general-purpose Keccak/SHA3/SHAKE primitives) is a reasonable one to
// keep.
//
// This file is dialect (.rs), like keccak.rs: SHA-3/SHAKE is no longer
// FFI-trusted, but it is also not formally proved here — this crate
// still relies on Rattle's "Rust dialect" (checked-arithmetic panics
// instead of AnTT proofs) for the hash/XOF computation itself, same as
// most of src/lib.rs and src/mlkem.rs. Converting keccak.rs to plain
// Rattle with real proofs is follow-on work, not done here.

use crate::keccak;

// Matches mlkem-ref's own `hash` (src/lib.rs:676): SHA3-256 over `s`.
pub fn hash(s: &[u8], out: &mut [u8; 32]) {
    keccak::sha3_256(s, &mut out[..]);
}

// Matches mlkem-ref's `kdf` (src/lib.rs:685): SHAKE-256 over `s`,
// squeezed into `out`.
pub fn kdf(s: &[u8], out: &mut [u8; 32]) {
    keccak::shake256_xof(s, &mut out[..]);
}

// Matches mlkem-ref's `prf` (src/lib.rs:666): SHAKE-256 over `s ++ [b]`,
// squeezed into `out`. mlkem-ref builds that one-byte-extended input
// itself before calling the XOF; this wrapper takes the already-built
// input for the same reason, so the caller does the concatenation (as
// mlkem-ref's own caller would need a scratch buffer for too).
pub fn prf_xof(input: &[u8], out: &mut [u8]) {
    keccak::shake256_xof(input, out);
}

// Matches mlkem-ref's `expand` (src/lib.rs:694): a single SHA3-512 digest
// of `s`, split into two 32-byte halves. Unlike `prf`/`kdf` this is a
// fixed-size hash, not a XOF, so both halves come from one call.
pub fn expand(s: &[u8], out1: &mut [u8; 32], out2: &mut [u8; 32]) {
    let mut digest = [0u8; 64];
    keccak::sha3_512(s, &mut digest);
    let mut i = 0;
    while i < 32 {
        out1[i] = digest[i];
        out2[i] = digest[32 + i];
        i += 1;
    }
}

// FIPS 203 Algorithm 7 (sample_uniform): matches mlkem-ref's
// `sample_uniform` (src/lib.rs:539) coefficient-for-coefficient. Reads
// SHAKE128(rho || j || i) three bytes at a time, keeps each 12-bit
// candidate that is < Q (rejecting the rest), and stops once `out` has
// crate::N accepted coefficients.
pub fn sample_uniform(rho: &[u8; 32], i: usize, j: usize, out: &mut [i32; 256]) {
    let mut input = [0u8; 34];
    let mut p = 0;
    while p < 32 {
        input[p] = rho[p];
        p += 1;
    }
    input[32] = j as u8;
    input[33] = i as u8;
    let mut state = keccak::shake128_xof_new(&input[..]);

    let mut count = 0;
    let mut buf = [0u8; 3];
    while count < 256 {
        keccak::shake128_xof_squeeze(&mut state, &mut buf);

        let d1 = (buf[0] as i32) | (((buf[1] as i32) & 0x0F) << 8);
        let d2 = ((buf[1] as i32) >> 4) | ((buf[2] as i32) << 4);

        if d1 < 3329 {
            out[count] = d1;
            count += 1;
        }
        if d2 < 3329 && count < 256 {
            out[count] = d2;
            count += 1;
        }
    }
}

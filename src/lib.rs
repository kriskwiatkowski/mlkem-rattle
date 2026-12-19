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
// EPCC hash crate's 64-bit backend (see keccak.rs's header comment).
// This used to be an `extern "Rust"` FFI call into sha3_shim/RustCrypto
// (see rattle-mlkem-port-notes.md for that earlier design and why); it
// is now a genuine Rattle port, no FFI boundary.
mod keccak;

// Thin mlkem-shaped wrappers (hash/kdf/prf_xof/expand/sample_uniform)
// over keccak.rs, matching mlkem-ref's own naming.
mod mlkem_hashing;

// The rest of ML-KEM (polynomial arithmetic, PKE, the KEM wrappers), as
// genuine Rattle code per the steering decision in
// rattle-mlkem-port-notes.md: only SHA-3/SHAKE itself is FFI-bound.
pub mod mlkem;

// C-ABI exports for the ACVP wrapper binary (wrapper/src/main.rs).
mod exports;

pub(crate) const Q: i32 = 3329;
const ROOT: i32 = 17;
pub(crate) const N: usize = 256;
pub(crate) const MAX_K: usize = 4;

pub(crate) fn modq(x: i32, modulus: i32) -> i32 {
    let r = x % modulus;
    if r < 0 { r + modulus } else { r }
}

pub(crate) fn modq64(x: i64, modulus: i32) -> i32 {
    let r = (x % (modulus as i64)) as i32;
    if r < 0 { r + modulus } else { r }
}

fn pow_mod(mut base: u64, mut exp: u64, modu: u64) -> u64 {
    base %= modu;
    let mut result: u64 = 1;

    while exp > 0 {
        if (exp & 1) == 1 {
            result = (result * base) % modu;
        }
        base = (base * base) % modu;
        exp >>= 1;
    }
    result
}

// 8-bit reversal for indices 0..255
fn bitrev(k: usize) -> usize {
    let mut result = 0usize;
    for i in 0..7 {
        if (k & (1 << i)) != 0 {
            result |= 1 << (6 - i);
        }
    }
    result
}

fn calc_zeta(exp: usize) -> i32 {
    pow_mod(ROOT as u64, exp as u64, Q as u64) as i32
}

// zeta(k) = ROOT^(bitrev(k)) mod Q
pub(crate) fn zeta(k: usize) -> i32 {
    calc_zeta(bitrev(k))
}

// zeta2(k) = ROOT^(2*bitrev(k) + 1) mod Q  (odd exponents)
pub(crate) fn zeta2(k: usize) -> i32 {
    let r = bitrev(k);
    calc_zeta(2 * r + 1)
}

pub(crate) fn compress(d: usize, x: i32) -> i32 {
    (((x << d) + Q / 2) / Q) % (1 << d)
}

pub(crate) fn decompress(d: usize, y: i32) -> i32 {
    ((y * Q + (1 << (d - 1))) >> d) % Q
}

// Algorithm 3: Convert bits to bytes (LSB first)
pub(crate) fn to_bytes(bits: &[bool], result: &mut [u8]) {
    let mut i = 0;
    while i * 8 < bits.len() && i < result.len() {
        let mut byte = 0u8;
        let mut j = 0;
        while j < 8 && i * 8 + j < bits.len() {
            if bits[i * 8 + j] {
                byte |= 1 << j;
            }
            j += 1;
        }
        result[i] = byte;
        i += 1;
    }
}

// Algorithm 4: Convert bytes to bits (LSB first)
pub(crate) fn to_bits(b: &[u8], bits: &mut [bool]) {
    let mut idx = 0;
    let mut bi = 0;
    while bi < b.len() {
        let byte = b[bi];
        let mut j = 0;
        while j < 8 {
            if idx < bits.len() {
                bits[idx] = (byte >> j) & 1 == 1;
                idx += 1;
            }
            j += 1;
        }
        bi += 1;
    }
}

// Algorithm 5: Encode polynomial coefficients into bytes
pub(crate) fn encode(d: usize, f: &[i32; N], out: &mut [u8], bits: &mut [bool; N * 12]) {
    let mut bit_idx = 0;

    let mut i = 0;
    while i < N {
        let mut a = f[i];
        let mut k = 0;
        while k < d {
            if bit_idx < bits.len() {
                bits[bit_idx] = (a & 1) == 1;
                bit_idx += 1;
                a >>= 1;
            }
            k += 1;
        }
        i += 1;
    }

    to_bytes(&bits[..bit_idx], out);
}

// Algorithm 6: Decode bytes into polynomial coefficients
pub(crate) fn decode(d: usize, b: &[u8], f: &mut [i32; N], bits: &mut [bool; N * 12]) {
    to_bits(b, bits);
    let m = if d == 12 { Q } else { 1 << d };

    let mut i = 0;
    while i < N {
        let mut val = 0i32;
        let mut j = 0;
        while j < d {
            if bits[i * d + j] {
                val |= 1 << j;
            }
            j += 1;
        }
        f[i] = val % m;
        i += 1;
    }
}

// Algorithm 8: Sample noise polynomial from centered binomial distribution
pub(crate) fn sample_noise(eta: usize, b: &[u8], out: &mut [i32; N], bits: &mut [bool; N * 12]) {
    to_bits(b, bits);

    let mut i = 0;
    while i < N {
        let mut x = 0;
        let mut y = 0;

        let mut j = 0;
        while j < eta {
            if bits[2 * i * eta + j] {
                x += 1;
            }
            if bits[2 * i * eta + eta + j] {
                y += 1;
            }
            j += 1;
        }

        out[i] = modq(x - y, Q);
        i += 1;
    }
}

// Algorithm 9: Forward NTT
pub(crate) fn ntt(f: &[i32; N], out: &mut [i32; N]) {
    out.copy_from_slice(f);
    let mut k = 1;
    let mut length = 128;

    while length >= 2 {
        let mut start = 0;
        while start < N {
            let z = zeta(k);
            k += 1;

            let mut j = start;
            while j < start + length {
                let t = modq64((z as i64) * (out[j + length] as i64), Q);
                out[j + length] = modq(out[j] - t, Q);
                out[j] = modq(out[j] + t, Q);
                j += 1;
            }

            start += 2 * length;
        }
        length /= 2;
    }
}

// Algorithm 10: Inverse NTT
pub(crate) fn inv_ntt(ntt_f: &[i32; N], out: &mut [i32; N]) {
    out.copy_from_slice(ntt_f);
    let mut k = 127usize;
    let mut length = 2;

    while length <= N / 2 {
        let mut start = 0;
        while start < N {
            let z = zeta(k);
            k -= 1;

            let mut j = start;
            while j < start + length {
                let t = out[j];
                out[j] = modq(t + out[j + length], Q);
                out[j + length] = modq64((z as i64) * ((out[j + length] - t) as i64), Q);
                j += 1;
            }

            start += 2 * length;
        }
        length *= 2;
    }

    let mut i = 0;
    while i < N {
        out[i] = modq64((out[i] as i64) * 3303, Q);
        i += 1;
    }
}

// Algorithm 11: Multiply two polynomials in NTT domain
pub(crate) fn mul_ntt(ntt_f: &[i32; N], ntt_g: &[i32; N], out: &mut [i32; N]) {
    let mut i = 0;
    while i < N / 2 {
        let a0 = ntt_f[2 * i] as i64;
        let a1 = ntt_f[2 * i + 1] as i64;
        let b0 = ntt_g[2 * i] as i64;
        let b1 = ntt_g[2 * i + 1] as i64;
        let gamma = zeta2(i) as i64;

        let c0 = modq64(a0 * b0 + a1 * b1 * gamma, Q);
        let c1 = modq64(a0 * b1 + a1 * b0, Q);

        out[2 * i] = c0;
        out[2 * i + 1] = c1;
        i += 1;
    }
}

pub(crate) fn padd(u: &[i32; N], v: &[i32; N], out: &mut [i32; N]) {
    let mut i = 0;
    while i < N {
        out[i] = modq(u[i] + v[i], Q);
        i += 1;
    }
}

pub(crate) fn psub(u: &[i32; N], v: &[i32; N], out: &mut [i32; N]) {
    let mut i = 0;
    while i < N {
        out[i] = modq(u[i] - v[i], Q);
        i += 1;
    }
}

pub(crate) struct MatVecScratch {
    pub(crate) acc: [i32; N],
    pub(crate) prod: [i32; N],
    pub(crate) temp: [i32; N],
}

impl MatVecScratch {
    pub(crate) const fn new() -> Self {
        Self { acc: [0i32; N], prod: [0i32; N], temp: [0i32; N] }
    }
}

pub(crate) struct DotScratch {
    pub(crate) acc: [i32; N],
    pub(crate) prod: [i32; N],
    pub(crate) temp: [i32; N],
}

impl DotScratch {
    pub(crate) const fn new() -> Self {
        Self { acc: [0i32; N], prod: [0i32; N], temp: [0i32; N] }
    }
}

// Matrix-vector multiplication in NTT domain
pub(crate) fn mat_vec(
    a: &[[[i32; N]; MAX_K]; MAX_K],
    s: &[[i32; N]; MAX_K],
    k: usize,
    out: &mut [[i32; N]; MAX_K],
    sc: &mut MatVecScratch,
) {
    let mut i = 0;
    while i < k {
        sc.acc = [0i32; N];
        let mut j = 0;
        while j < k {
            mul_ntt(&a[i][j], &s[j], &mut sc.prod);
            padd(&sc.acc, &sc.prod, &mut sc.temp);
            sc.acc = sc.temp;
            j += 1;
        }
        out[i] = sc.acc;
        i += 1;
    }
}

// Dot product in NTT domain
pub(crate) fn dot(
    u: &[[i32; N]; MAX_K],
    v: &[[i32; N]; MAX_K],
    k: usize,
    out: &mut [i32; N],
    sc: &mut DotScratch,
) {
    sc.acc = [0i32; N];

    let mut i = 0;
    while i < k {
        mul_ntt(&u[i], &v[i], &mut sc.prod);
        padd(&sc.acc, &sc.prod, &mut sc.temp);
        sc.acc = sc.temp;
        i += 1;
    }

    *out = sc.acc;
}

// Vector addition
pub(crate) fn vadd(
    u: &[[i32; N]; MAX_K],
    v: &[[i32; N]; MAX_K],
    k: usize,
    out: &mut [[i32; N]; MAX_K],
) {
    let mut i = 0;
    while i < k {
        padd(&u[i], &v[i], &mut out[i]);
        i += 1;
    }
}

#[test]
fn modq_always_nonnegative() {
    let mut x = -10_000;
    while x <= 10_000 {
        assert!(modq(x, Q) >= 0);
        assert!(modq(x, Q) < Q);
        x += 37;
    }
}

#[test]
fn modq64_matches_modq_in_range() {
    let mut x: i32 = -5000;
    while x <= 5000 {
        assert_eq!(modq64(x as i64, Q), modq(x, Q));
        x += 13;
    }
}

#[test]
fn bitrev_is_self_inverse_on_7_bits() {
    let mut k = 0usize;
    while k < 128 {
        assert_eq!(bitrev(bitrev(k)), k);
        k += 1;
    }
}

#[test]
fn bitrev_zero_is_zero() {
    assert_eq!(bitrev(0), 0);
}

#[test]
fn zeta_matches_known_fips203_values() {
    // FIPS 203 Appendix A, first few values of zeta.
    assert_eq!(zeta(0), 1);
    assert_eq!(zeta(1), 1729);
    assert_eq!(zeta(2), 2580);
    assert_eq!(zeta(3), 3289);
}

#[test]
fn zeta2_is_odd_power_of_root() {
    // zeta2(0) = ROOT^1 mod Q = 17
    assert_eq!(zeta2(0), 17);
}

#[test]
fn compress_decompress_stays_in_range() {
    // compress(d, x) is a d-bit value, and decompress of that is a value
    // mod Q, for every compression width used by ML-KEM (1, 4, 5, 10, 11
    // bits). (A tight roundtrip-error bound is checked in mlkem-ref's own
    // KAT-backed test suite; this feasibility port only re-checks the
    // range invariants that are cheap to state without that harness.)
    let widths = [1usize, 4, 5, 10, 11];
    let mut wi = 0;
    while wi < widths.len() {
        let d = widths[wi];
        let mut x = 0;
        while x < Q {
            let c = compress(d, x);
            assert!(c >= 0);
            assert!(c < (1 << d));
            let y = decompress(d, c);
            assert!(y >= 0);
            assert!(y < Q);
            x += 1;
        }
        wi += 1;
    }
}

#[test]
fn compress_of_zero_is_zero() {
    assert_eq!(compress(1, 0), 0);
    assert_eq!(compress(11, 0), 0);
}

#[test]
fn decompress_of_zero_is_zero() {
    assert_eq!(decompress(1, 0), 0);
    assert_eq!(decompress(11, 0), 0);
}

// Exercises the mlkem_hashing -> keccak module boundary (not just keccak.rs's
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

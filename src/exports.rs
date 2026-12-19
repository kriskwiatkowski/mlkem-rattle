// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// C-ABI exports of ml_kem_keygen/encaps/decaps/check_ek/check_dk, one
// function per (operation, parameter set) pair, for the ACVP wrapper
// binary (wrapper/src/main.rs, a plain Rust/Cargo binary outside this
// crate — see rattle-mlkem-port-notes.md) to call via `extern "C"`.
//
// Monomorphized per parameter set with fixed-size array parameters
// (`&[u8; N]`, never `&[u8]` or a raw pointer), deliberately: a
// reference to a sized array is an unambiguous, thin-pointer C ABI on
// both sides, and needs no `unsafe`/raw-pointer code here, unlike a
// slice's fat pointer or a raw-pointer parameter would (see the FFI
// README's note that raw-pointer code needs a handwritten separation-
// logic proof, much more work than this experiment calls for). Each
// ML-KEM parameter set's buffer sizes are fixed and known at compile
// time, so nothing is lost by monomorphizing instead of taking a
// runtime-chosen length. No procedural macros exist in Rattle (see the
// GUIDE's "What is missing"), so this repeats itself 15 times rather
// than generating the 15 functions from one template.
//
// This is export direction (Rattle code called from Rust) — see the FFI
// README's "A library" section. (There used to be an import-direction
// FFI boundary too, for SHA-3/SHAKE via sha3_ffi.rt; that's gone now —
// see keccak.rs's header comment.) No FFI boundary is crossed *inside*
// these wrappers' own logic: they just call this crate's ml_kem_* with
// the right `MLKEMParameters` and a local `Workspace`.

use crate::mlkem::{
    check_dk, check_ek, ml_kem_decaps, ml_kem_encaps, ml_kem_keygen, MLKEMParameters, Workspace,
};

// ML-KEM-512: ek 800 bytes, dk 1632 bytes, ct 768 bytes.

#[unsafe(no_mangle)]
pub extern "C" fn mlkem512_keygen(
    d: &[u8; 32],
    z: &[u8; 32],
    ek: &mut [u8; 800],
    dk: &mut [u8; 1632],
) {
    let p = MLKEMParameters::new("ML-KEM-512").unwrap();
    let mut ws = Workspace::new();
    ml_kem_keygen(d, z, &p, &mut ek[..], &mut dk[..], &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem512_encaps(
    ek: &[u8; 800],
    m: &[u8; 32],
    k: &mut [u8; 32],
    c: &mut [u8; 768],
) {
    let p = MLKEMParameters::new("ML-KEM-512").unwrap();
    let mut ws = Workspace::new();
    ml_kem_encaps(&ek[..], m, &p, k, &mut c[..], &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem512_decaps(dk: &[u8; 1632], c: &[u8; 768], k: &mut [u8; 32]) {
    let p = MLKEMParameters::new("ML-KEM-512").unwrap();
    let mut ws = Workspace::new();
    ml_kem_decaps(&dk[..], &c[..], &p, k, &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem512_check_ek(ek: &[u8; 800]) -> i32 {
    let p = MLKEMParameters::new("ML-KEM-512").unwrap();
    let mut ws = Workspace::new();
    if check_ek(&ek[..], &p, &mut ws) { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem512_check_dk(dk: &[u8; 1632]) -> i32 {
    let p = MLKEMParameters::new("ML-KEM-512").unwrap();
    if check_dk(&dk[..], &p) { 1 } else { 0 }
}

// ML-KEM-768: ek 1184 bytes, dk 2400 bytes, ct 1088 bytes.

#[unsafe(no_mangle)]
pub extern "C" fn mlkem768_keygen(
    d: &[u8; 32],
    z: &[u8; 32],
    ek: &mut [u8; 1184],
    dk: &mut [u8; 2400],
) {
    let p = MLKEMParameters::new("ML-KEM-768").unwrap();
    let mut ws = Workspace::new();
    ml_kem_keygen(d, z, &p, &mut ek[..], &mut dk[..], &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem768_encaps(
    ek: &[u8; 1184],
    m: &[u8; 32],
    k: &mut [u8; 32],
    c: &mut [u8; 1088],
) {
    let p = MLKEMParameters::new("ML-KEM-768").unwrap();
    let mut ws = Workspace::new();
    ml_kem_encaps(&ek[..], m, &p, k, &mut c[..], &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem768_decaps(dk: &[u8; 2400], c: &[u8; 1088], k: &mut [u8; 32]) {
    let p = MLKEMParameters::new("ML-KEM-768").unwrap();
    let mut ws = Workspace::new();
    ml_kem_decaps(&dk[..], &c[..], &p, k, &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem768_check_ek(ek: &[u8; 1184]) -> i32 {
    let p = MLKEMParameters::new("ML-KEM-768").unwrap();
    let mut ws = Workspace::new();
    if check_ek(&ek[..], &p, &mut ws) { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem768_check_dk(dk: &[u8; 2400]) -> i32 {
    let p = MLKEMParameters::new("ML-KEM-768").unwrap();
    if check_dk(&dk[..], &p) { 1 } else { 0 }
}

// ML-KEM-1024: ek 1568 bytes, dk 3168 bytes, ct 1568 bytes.

#[unsafe(no_mangle)]
pub extern "C" fn mlkem1024_keygen(
    d: &[u8; 32],
    z: &[u8; 32],
    ek: &mut [u8; 1568],
    dk: &mut [u8; 3168],
) {
    let p = MLKEMParameters::new("ML-KEM-1024").unwrap();
    let mut ws = Workspace::new();
    ml_kem_keygen(d, z, &p, &mut ek[..], &mut dk[..], &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem1024_encaps(
    ek: &[u8; 1568],
    m: &[u8; 32],
    k: &mut [u8; 32],
    c: &mut [u8; 1568],
) {
    let p = MLKEMParameters::new("ML-KEM-1024").unwrap();
    let mut ws = Workspace::new();
    ml_kem_encaps(&ek[..], m, &p, k, &mut c[..], &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem1024_decaps(dk: &[u8; 3168], c: &[u8; 1568], k: &mut [u8; 32]) {
    let p = MLKEMParameters::new("ML-KEM-1024").unwrap();
    let mut ws = Workspace::new();
    ml_kem_decaps(&dk[..], &c[..], &p, k, &mut ws);
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem1024_check_ek(ek: &[u8; 1568]) -> i32 {
    let p = MLKEMParameters::new("ML-KEM-1024").unwrap();
    let mut ws = Workspace::new();
    if check_ek(&ek[..], &p, &mut ws) { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn mlkem1024_check_dk(dk: &[u8; 3168]) -> i32 {
    let p = MLKEMParameters::new("ML-KEM-1024").unwrap();
    if check_dk(&dk[..], &p) { 1 } else { 0 }
}

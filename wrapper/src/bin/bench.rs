// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// Rough timing benchmark for the Rattle-compiled ML-KEM, through the same
// `extern "C"` exports (../src/exports.rs) the ACVP wrapper (main.rs) uses.
// Not a substitute for mlkem-ref's own criterion-based
// benches/bench.rs — this is a dependency-free wall-clock loop (vendoring
// criterion/criterion-cycles-per-byte into this crate's Bazel/crate_universe
// setup didn't seem worth it for a rough comparison), so treat the numbers
// as indicative, not a rigorous cycles-per-byte measurement.

use std::time::Instant;

unsafe extern "C" {
    fn mlkem512_keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; 800], dk: &mut [u8; 1632]);
    fn mlkem512_encaps(ek: &[u8; 800], m: &[u8; 32], k: &mut [u8; 32], c: &mut [u8; 768]);
    fn mlkem512_decaps(dk: &[u8; 1632], c: &[u8; 768], k: &mut [u8; 32]);

    fn mlkem768_keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; 1184], dk: &mut [u8; 2400]);
    fn mlkem768_encaps(ek: &[u8; 1184], m: &[u8; 32], k: &mut [u8; 32], c: &mut [u8; 1088]);
    fn mlkem768_decaps(dk: &[u8; 2400], c: &[u8; 1088], k: &mut [u8; 32]);

    fn mlkem1024_keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; 1568], dk: &mut [u8; 3168]);
    fn mlkem1024_encaps(ek: &[u8; 1568], m: &[u8; 32], k: &mut [u8; 32], c: &mut [u8; 1568]);
    fn mlkem1024_decaps(dk: &[u8; 3168], c: &[u8; 1568], k: &mut [u8; 32]);
}

fn report(name: &str, iters: u32, elapsed: std::time::Duration) {
    let per_op = elapsed / iters;
    let ops_per_sec = iters as f64 / elapsed.as_secs_f64();
    println!("{name:<24} {per_op:>10.2?}/op   {ops_per_sec:>10.1} ops/s   ({iters} iters)");
}

fn bench_512(iters: u32) {
    let d = [0u8; 32];
    let z = [0u8; 32];
    let m = [0u8; 32];
    let mut ek = [0u8; 800];
    let mut dk = [0u8; 1632];
    let mut k = [0u8; 32];
    let mut c = [0u8; 768];

    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem512_keygen(&d, &z, &mut ek, &mut dk) };
    }
    report("ML-KEM-512 keygen", iters, t.elapsed());

    unsafe { mlkem512_keygen(&d, &z, &mut ek, &mut dk) };
    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem512_encaps(&ek, &m, &mut k, &mut c) };
    }
    report("ML-KEM-512 encaps", iters, t.elapsed());

    unsafe { mlkem512_encaps(&ek, &m, &mut k, &mut c) };
    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem512_decaps(&dk, &c, &mut k) };
    }
    report("ML-KEM-512 decaps", iters, t.elapsed());
}

fn bench_768(iters: u32) {
    let d = [0u8; 32];
    let z = [0u8; 32];
    let m = [0u8; 32];
    let mut ek = [0u8; 1184];
    let mut dk = [0u8; 2400];
    let mut k = [0u8; 32];
    let mut c = [0u8; 1088];

    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem768_keygen(&d, &z, &mut ek, &mut dk) };
    }
    report("ML-KEM-768 keygen", iters, t.elapsed());

    unsafe { mlkem768_keygen(&d, &z, &mut ek, &mut dk) };
    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem768_encaps(&ek, &m, &mut k, &mut c) };
    }
    report("ML-KEM-768 encaps", iters, t.elapsed());

    unsafe { mlkem768_encaps(&ek, &m, &mut k, &mut c) };
    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem768_decaps(&dk, &c, &mut k) };
    }
    report("ML-KEM-768 decaps", iters, t.elapsed());
}

fn bench_1024(iters: u32) {
    let d = [0u8; 32];
    let z = [0u8; 32];
    let m = [0u8; 32];
    let mut ek = [0u8; 1568];
    let mut dk = [0u8; 3168];
    let mut k = [0u8; 32];
    let mut c = [0u8; 1568];

    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem1024_keygen(&d, &z, &mut ek, &mut dk) };
    }
    report("ML-KEM-1024 keygen", iters, t.elapsed());

    unsafe { mlkem1024_keygen(&d, &z, &mut ek, &mut dk) };
    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem1024_encaps(&ek, &m, &mut k, &mut c) };
    }
    report("ML-KEM-1024 encaps", iters, t.elapsed());

    unsafe { mlkem1024_encaps(&ek, &m, &mut k, &mut c) };
    let t = Instant::now();
    for _ in 0..iters {
        unsafe { mlkem1024_decaps(&dk, &c, &mut k) };
    }
    report("ML-KEM-1024 decaps", iters, t.elapsed());
}

fn main() {
    let iters: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);

    bench_512(iters);
    bench_768(iters);
    bench_1024(iters);
}

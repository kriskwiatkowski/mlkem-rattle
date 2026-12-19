// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// PKE and KEM layer, ported from mlkem-ref/src/lib.rs (Algorithms 13-21
// plus check_ek/check_dk). Caller-allocated, no internal allocation, same
// as the original: every polynomial/matrix-sized temporary lives in a
// `Workspace` the caller owns, per mlkem-ref's own comment on this (see
// its "Workspace" section).
//
// This is the "Rust dialect" (`.rs`) path, like lib.rs: checked
// arithmetic panics on overflow rather than needing a hand-written proof
// here, deferring that to follow-on work (see lib.rs's header comment).
//
// Hashing goes through the `mlkem_hashing` module (hash/kdf/prf_xof/
// expand/sample_uniform), which is itself genuine Rattle code backed by
// keccak.rs — not an FFI boundary (see keccak.rs's header comment for
// why that changed from the original scope decision in
// rattle-mlkem-port-notes.md).

use crate::mlkem_hashing;
use crate::{
    MAX_K, N, compress, decode, decompress, dot, encode, inv_ntt, mat_vec, mul_ntt, ntt, padd,
    psub, sample_noise, vadd, DotScratch, MatVecScratch,
};

pub const MAX_PUBLIC_KEY_BYTES: usize = 1568; // ML-KEM-1024
pub const MAX_SECRET_KEY_BYTES: usize = 3168; // ML-KEM-1024
pub const MAX_CIPHERTEXT_BYTES: usize = 1568; // ML-KEM-1024

#[derive(Clone, Copy)]
pub struct MLKEMParameters {
    pub k: usize,
    pub eta1: usize,
    pub eta2: usize,
    pub du: usize,
    pub dv: usize,
    pub public_key_length: usize,
    pub secret_key_length: usize,
    pub ciphertext_length: usize,
}

impl MLKEMParameters {
    pub fn new(name: &str) -> Option<Self> {
        match name {
            "ML-KEM-512" => Some(MLKEMParameters {
                k: 2,
                eta1: 3,
                eta2: 2,
                du: 10,
                dv: 4,
                public_key_length: 800,
                secret_key_length: 1632,
                ciphertext_length: 768,
            }),
            "ML-KEM-768" => Some(MLKEMParameters {
                k: 3,
                eta1: 2,
                eta2: 2,
                du: 10,
                dv: 4,
                public_key_length: 1184,
                secret_key_length: 2400,
                ciphertext_length: 1088,
            }),
            "ML-KEM-1024" => Some(MLKEMParameters {
                k: 4,
                eta1: 2,
                eta2: 2,
                du: 11,
                dv: 5,
                public_key_length: 1568,
                secret_key_length: 3168,
                ciphertext_length: 1568,
            }),
            _ => None,
        }
    }
}

// Matches mlkem-ref's `prf` (its eta parameter is unused there too):
// SHAKE-256 over `s ++ [b]`.
fn prf(s: &[u8], b: u8, out: &mut [u8]) {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(s);
    buf[32] = b;
    mlkem_hashing::prf_xof(&buf[..33], out);
}

pub struct PkeGenScratch {
    pub input: [u8; 33],
    pub rho: [u8; 32],
    pub sigma: [u8; 32],
    pub ntt_a: [[[i32; N]; MAX_K]; MAX_K],
    pub s: [[i32; N]; MAX_K],
    pub e: [[i32; N]; MAX_K],
    pub prf_out: [u8; 64 * 3],
    pub ntt_s: [[i32; N]; MAX_K],
    pub ntt_e: [[i32; N]; MAX_K],
    pub ntt_t: [[i32; N]; MAX_K],
    pub temp: [[i32; N]; MAX_K],
    pub mv: MatVecScratch,
    pub bits: [bool; N * 12],
}

impl PkeGenScratch {
    pub const fn new() -> Self {
        Self {
            input: [0u8; 33],
            rho: [0u8; 32],
            sigma: [0u8; 32],
            ntt_a: [[[0i32; N]; MAX_K]; MAX_K],
            s: [[0i32; N]; MAX_K],
            e: [[0i32; N]; MAX_K],
            prf_out: [0u8; 64 * 3],
            ntt_s: [[0i32; N]; MAX_K],
            ntt_e: [[0i32; N]; MAX_K],
            ntt_t: [[0i32; N]; MAX_K],
            temp: [[0i32; N]; MAX_K],
            mv: MatVecScratch::new(),
            bits: [false; N * 12],
        }
    }
}

pub struct PkeEncScratch {
    pub ntt_t: [[i32; N]; MAX_K],
    pub ntt_a: [[[i32; N]; MAX_K]; MAX_K],
    pub y: [[i32; N]; MAX_K],
    pub e1: [[i32; N]; MAX_K],
    pub prf_out: [u8; 64 * 3],
    pub e2: [i32; N],
    pub ntt_y: [[i32; N]; MAX_K],
    pub u_temp: [[i32; N]; MAX_K],
    pub u: [[i32; N]; MAX_K],
    pub inv_tmp: [i32; N],
    pub mu: [i32; N],
    pub dot_result: [i32; N],
    pub inv_result: [i32; N],
    pub ve_temp: [i32; N],
    pub v: [i32; N],
    pub compressed: [i32; N],
    pub compressed_v: [i32; N],
    pub mv: MatVecScratch,
    pub dt: DotScratch,
    pub bits: [bool; N * 12],
}

impl PkeEncScratch {
    pub const fn new() -> Self {
        Self {
            ntt_t: [[0i32; N]; MAX_K],
            ntt_a: [[[0i32; N]; MAX_K]; MAX_K],
            y: [[0i32; N]; MAX_K],
            e1: [[0i32; N]; MAX_K],
            prf_out: [0u8; 64 * 3],
            e2: [0i32; N],
            ntt_y: [[0i32; N]; MAX_K],
            u_temp: [[0i32; N]; MAX_K],
            u: [[0i32; N]; MAX_K],
            inv_tmp: [0i32; N],
            mu: [0i32; N],
            dot_result: [0i32; N],
            inv_result: [0i32; N],
            ve_temp: [0i32; N],
            v: [0i32; N],
            compressed: [0i32; N],
            compressed_v: [0i32; N],
            mv: MatVecScratch::new(),
            dt: DotScratch::new(),
            bits: [false; N * 12],
        }
    }
}

pub struct PkeDecScratch {
    pub u: [[i32; N]; MAX_K],
    pub v: [i32; N],
    pub decoded_v: [i32; N],
    pub ntt_s: [[i32; N]; MAX_K],
    pub u_hat: [[i32; N]; MAX_K],
    pub decoded: [i32; N],
    pub dot_result: [i32; N],
    pub inv_result: [i32; N],
    pub w: [i32; N],
    pub compressed: [i32; N],
    pub dt: DotScratch,
    pub bits: [bool; N * 12],
}

impl PkeDecScratch {
    pub const fn new() -> Self {
        Self {
            u: [[0i32; N]; MAX_K],
            v: [0i32; N],
            decoded_v: [0i32; N],
            ntt_s: [[0i32; N]; MAX_K],
            u_hat: [[0i32; N]; MAX_K],
            decoded: [0i32; N],
            dot_result: [0i32; N],
            inv_result: [0i32; N],
            w: [0i32; N],
            compressed: [0i32; N],
            dt: DotScratch::new(),
            bits: [false; N * 12],
        }
    }
}

pub struct KeygenScratch {
    pub ek_pke: [u8; MAX_PUBLIC_KEY_BYTES],
    pub dk_pke: [u8; MAX_PUBLIC_KEY_BYTES * 2],
    pub h: [u8; 32],
}

impl KeygenScratch {
    pub const fn new() -> Self {
        Self {
            ek_pke: [0u8; MAX_PUBLIC_KEY_BYTES],
            dk_pke: [0u8; MAX_PUBLIC_KEY_BYTES * 2],
            h: [0u8; 32],
        }
    }
}

pub struct EncapsScratch {
    pub h_ek: [u8; 32],
    pub input: [u8; 64],
    pub k_out: [u8; 32],
    pub r: [u8; 32],
}

impl EncapsScratch {
    pub const fn new() -> Self {
        Self { h_ek: [0u8; 32], input: [0u8; 64], k_out: [0u8; 32], r: [0u8; 32] }
    }
}

pub struct DecapsScratch {
    pub m_prime: [u8; 32],
    pub input: [u8; 64],
    pub k_prime: [u8; 32],
    pub r_prime: [u8; 32],
    pub c_prime: [u8; MAX_CIPHERTEXT_BYTES],
    pub input_rej: [u8; MAX_CIPHERTEXT_BYTES + 32],
}

impl DecapsScratch {
    pub const fn new() -> Self {
        Self {
            m_prime: [0u8; 32],
            input: [0u8; 64],
            k_prime: [0u8; 32],
            r_prime: [0u8; 32],
            c_prime: [0u8; MAX_CIPHERTEXT_BYTES],
            input_rej: [0u8; MAX_CIPHERTEXT_BYTES + 32],
        }
    }
}

pub struct CheckEkScratch {
    pub ek_test: [u8; MAX_PUBLIC_KEY_BYTES],
    pub decoded: [i32; N],
    pub bits: [bool; N * 12],
}

impl CheckEkScratch {
    pub const fn new() -> Self {
        Self { ek_test: [0u8; MAX_PUBLIC_KEY_BYTES], decoded: [0i32; N], bits: [false; N * 12] }
    }
}

pub struct Workspace {
    pub keygen: KeygenScratch,
    pub pgen: PkeGenScratch,
    pub encaps: EncapsScratch,
    pub penc: PkeEncScratch,
    pub decaps: DecapsScratch,
    pub pdec: PkeDecScratch,
    pub cek: CheckEkScratch,
}

impl Workspace {
    pub const fn new() -> Self {
        Self {
            keygen: KeygenScratch::new(),
            pgen: PkeGenScratch::new(),
            encaps: EncapsScratch::new(),
            penc: PkeEncScratch::new(),
            decaps: DecapsScratch::new(),
            pdec: PkeDecScratch::new(),
            cek: CheckEkScratch::new(),
        }
    }
}

// Algorithm 13: PKE Key Generation
fn pke_gen(d: &[u8], p: &MLKEMParameters, ek: &mut [u8], dk: &mut [u8], sc: &mut PkeGenScratch) {
    sc.input[..d.len()].copy_from_slice(d);
    sc.input[32] = p.k as u8;

    mlkem_hashing::expand(&sc.input[..], &mut sc.rho, &mut sc.sigma);

    // Sample matrix A
    let mut i = 0;
    while i < p.k {
        let mut j = 0;
        while j < p.k {
            mlkem_hashing::sample_uniform(&sc.rho, i, j, &mut sc.ntt_a[i][j]);
            j += 1;
        }
        i += 1;
    }

    // Sample secret and error vectors
    i = 0;
    while i < p.k {
        prf(&sc.sigma, i as u8, &mut sc.prf_out[..64 * p.eta1]);
        sample_noise(p.eta1, &sc.prf_out[..64 * p.eta1], &mut sc.s[i], &mut sc.bits);

        prf(&sc.sigma, (p.k + i) as u8, &mut sc.prf_out[..64 * p.eta1]);
        sample_noise(p.eta1, &sc.prf_out[..64 * p.eta1], &mut sc.e[i], &mut sc.bits);
        i += 1;
    }

    // Convert to NTT domain
    i = 0;
    while i < p.k {
        ntt(&sc.s[i], &mut sc.ntt_s[i]);
        ntt(&sc.e[i], &mut sc.ntt_e[i]);
        i += 1;
    }

    // Compute ntt_t = A * ntt_s + ntt_e
    mat_vec(&sc.ntt_a, &sc.ntt_s, p.k, &mut sc.temp, &mut sc.mv);
    vadd(&sc.temp, &sc.ntt_e, p.k, &mut sc.ntt_t);

    // Encode public key
    let mut offset = 0;
    i = 0;
    while i < p.k {
        encode(12, &sc.ntt_t[i], &mut ek[offset..offset + 384], &mut sc.bits);
        offset += 384;
        i += 1;
    }
    ek[offset..offset + 32].copy_from_slice(&sc.rho);

    // Encode secret key
    offset = 0;
    i = 0;
    while i < p.k {
        encode(12, &sc.ntt_s[i], &mut dk[offset..offset + 384], &mut sc.bits);
        offset += 384;
        i += 1;
    }
}

// Algorithm 14: PKE Encryption
fn pke_enc(ek: &[u8], m: &[u8], r: &[u8], p: &MLKEMParameters, c: &mut [u8], sc: &mut PkeEncScratch) {
    // Parse public key
    let mut i = 0;
    while i < p.k {
        decode(12, &ek[384 * i..384 * (i + 1)], &mut sc.ntt_t[i], &mut sc.bits);
        i += 1;
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * p.k..384 * p.k + 32]);

    // Sample matrix A^T
    i = 0;
    while i < p.k {
        let mut j = 0;
        while j < p.k {
            mlkem_hashing::sample_uniform(&rho, j, i, &mut sc.ntt_a[i][j]);
            j += 1;
        }
        i += 1;
    }

    // Sample vectors
    i = 0;
    while i < p.k {
        prf(r, i as u8, &mut sc.prf_out[..64 * p.eta1]);
        sample_noise(p.eta1, &sc.prf_out[..64 * p.eta1], &mut sc.y[i], &mut sc.bits);

        prf(r, (p.k + i) as u8, &mut sc.prf_out[..64 * p.eta2]);
        sample_noise(p.eta2, &sc.prf_out[..64 * p.eta2], &mut sc.e1[i], &mut sc.bits);
        i += 1;
    }

    prf(r, (2 * p.k) as u8, &mut sc.prf_out[..64 * p.eta2]);
    sample_noise(p.eta2, &sc.prf_out[..64 * p.eta2], &mut sc.e2, &mut sc.bits);

    // Convert y to NTT domain
    i = 0;
    while i < p.k {
        ntt(&sc.y[i], &mut sc.ntt_y[i]);
        i += 1;
    }

    // Compute u = NTT^-1(A^T * ntt_y) + e1
    mat_vec(&sc.ntt_a, &sc.ntt_y, p.k, &mut sc.u_temp, &mut sc.mv);

    i = 0;
    while i < p.k {
        inv_ntt(&sc.u_temp[i], &mut sc.inv_tmp);
        padd(&sc.inv_tmp, &sc.e1[i], &mut sc.u[i]);
        i += 1;
    }

    // Decode and decompress message
    decode(1, m, &mut sc.mu, &mut sc.bits);
    i = 0;
    while i < N {
        sc.mu[i] = decompress(1, sc.mu[i]);
        i += 1;
    }

    // Compute v = NTT^-1(ntt_t^T * ntt_y) + e2 + mu
    dot(&sc.ntt_t, &sc.ntt_y, p.k, &mut sc.dot_result, &mut sc.dt);
    inv_ntt(&sc.dot_result, &mut sc.inv_result);
    padd(&sc.inv_result, &sc.e2, &mut sc.ve_temp);
    padd(&sc.ve_temp, &sc.mu, &mut sc.v);

    // Compress and encode ciphertext
    let mut offset = 0;
    i = 0;
    while i < p.k {
        let mut j = 0;
        while j < N {
            sc.compressed[j] = compress(p.du, sc.u[i][j]);
            j += 1;
        }
        encode(p.du, &sc.compressed, &mut c[offset..offset + 32 * p.du], &mut sc.bits);
        offset += 32 * p.du;
        i += 1;
    }

    i = 0;
    while i < N {
        sc.compressed_v[i] = compress(p.dv, sc.v[i]);
        i += 1;
    }
    encode(p.dv, &sc.compressed_v, &mut c[offset..offset + 32 * p.dv], &mut sc.bits);
}

// Algorithm 15: PKE Decryption
fn pke_dec(dk: &[u8], c: &[u8], p: &MLKEMParameters, m: &mut [u8], sc: &mut PkeDecScratch) {
    let c1_end = 32 * p.du * p.k;

    // Decode and decompress u
    let mut i = 0;
    while i < p.k {
        let start = i * 32 * p.du;
        let end = (i + 1) * 32 * p.du;
        decode(p.du, &c[start..end], &mut sc.decoded, &mut sc.bits);
        let mut j = 0;
        while j < N {
            sc.u[i][j] = decompress(p.du, sc.decoded[j]);
            j += 1;
        }
        i += 1;
    }

    // Decode and decompress v
    decode(p.dv, &c[c1_end..], &mut sc.decoded_v, &mut sc.bits);
    i = 0;
    while i < N {
        sc.v[i] = decompress(p.dv, sc.decoded_v[i]);
        i += 1;
    }

    // Parse secret key
    i = 0;
    while i < p.k {
        decode(12, &dk[384 * i..384 * (i + 1)], &mut sc.ntt_s[i], &mut sc.bits);
        i += 1;
    }

    // Convert u to NTT domain
    i = 0;
    while i < p.k {
        ntt(&sc.u[i], &mut sc.u_hat[i]);
        i += 1;
    }

    // Compute w = v - NTT^-1(ntt_s^T * u_hat)
    dot(&sc.ntt_s, &sc.u_hat, p.k, &mut sc.dot_result, &mut sc.dt);
    inv_ntt(&sc.dot_result, &mut sc.inv_result);
    psub(&sc.v, &sc.inv_result, &mut sc.w);

    // Compress and encode message
    i = 0;
    while i < N {
        sc.compressed[i] = compress(1, sc.w[i]);
        i += 1;
    }
    encode(1, &sc.compressed, m, &mut sc.bits);
}

// Algorithm 19: ML-KEM Key Generation
pub fn ml_kem_keygen(
    d: &[u8; 32],
    z: &[u8; 32],
    p: &MLKEMParameters,
    ek: &mut [u8],
    dk: &mut [u8],
    ws: &mut Workspace,
) {
    pke_gen(
        &d[..],
        p,
        &mut ws.keygen.ek_pke[..p.public_key_length],
        &mut ws.keygen.dk_pke[..384 * p.k],
        &mut ws.pgen,
    );

    ek[..p.public_key_length].copy_from_slice(&ws.keygen.ek_pke[..p.public_key_length]);

    let mut offset = 0;
    dk[offset..offset + 384 * p.k].copy_from_slice(&ws.keygen.dk_pke[..384 * p.k]);
    offset += 384 * p.k;
    dk[offset..offset + p.public_key_length]
        .copy_from_slice(&ws.keygen.ek_pke[..p.public_key_length]);
    offset += p.public_key_length;

    mlkem_hashing::hash(&ws.keygen.ek_pke[..p.public_key_length], &mut ws.keygen.h);
    dk[offset..offset + 32].copy_from_slice(&ws.keygen.h);
    offset += 32;
    dk[offset..offset + 32].copy_from_slice(z);
}

// Algorithm 20: ML-KEM Encapsulation
pub fn ml_kem_encaps(
    ek: &[u8],
    m: &[u8; 32],
    p: &MLKEMParameters,
    k: &mut [u8; 32],
    c: &mut [u8],
    ws: &mut Workspace,
) {
    mlkem_hashing::hash(&ek[..p.public_key_length], &mut ws.encaps.h_ek);

    ws.encaps.input[..32].copy_from_slice(m);
    ws.encaps.input[32..].copy_from_slice(&ws.encaps.h_ek);

    mlkem_hashing::expand(&ws.encaps.input[..], &mut ws.encaps.k_out, &mut ws.encaps.r);

    pke_enc(
        &ek[..p.public_key_length],
        &m[..],
        &ws.encaps.r[..],
        p,
        &mut c[..p.ciphertext_length],
        &mut ws.penc,
    );
    k.copy_from_slice(&ws.encaps.k_out);
}

// Algorithm 21: ML-KEM Decapsulation
pub fn ml_kem_decaps(dk: &[u8], c: &[u8], p: &MLKEMParameters, k: &mut [u8; 32], ws: &mut Workspace) {
    let dk_pke_end = 384 * p.k;
    let ek_pke_end = dk_pke_end + p.public_key_length;
    let h_end = ek_pke_end + 32;
    let z_end = h_end + 32;

    let mut dk_pke = [0u8; 384 * MAX_K];
    dk_pke[..dk_pke_end].copy_from_slice(&dk[..dk_pke_end]);
    let mut ek_pke = [0u8; MAX_PUBLIC_KEY_BYTES];
    ek_pke[..p.public_key_length].copy_from_slice(&dk[dk_pke_end..ek_pke_end]);
    let mut h = [0u8; 32];
    h.copy_from_slice(&dk[ek_pke_end..h_end]);
    let mut z = [0u8; 32];
    z.copy_from_slice(&dk[h_end..z_end]);

    // Decrypt
    pke_dec(&dk_pke[..dk_pke_end], &c[..p.ciphertext_length], p, &mut ws.decaps.m_prime, &mut ws.pdec);

    // Re-encrypt
    ws.decaps.input[..32].copy_from_slice(&ws.decaps.m_prime);
    ws.decaps.input[32..].copy_from_slice(&h);

    mlkem_hashing::expand(&ws.decaps.input[..], &mut ws.decaps.k_prime, &mut ws.decaps.r_prime);

    pke_enc(
        &ek_pke[..p.public_key_length],
        &ws.decaps.m_prime[..],
        &ws.decaps.r_prime[..],
        p,
        &mut ws.decaps.c_prime[..p.ciphertext_length],
        &mut ws.penc,
    );

    // Implicit rejection
    let mut match_ct = true;
    let mut i = 0;
    while i < p.ciphertext_length {
        if c[i] != ws.decaps.c_prime[i] {
            match_ct = false;
        }
        i += 1;
    }

    if !match_ct {
        ws.decaps.input_rej[..32].copy_from_slice(&z);
        ws.decaps.input_rej[32..32 + p.ciphertext_length]
            .copy_from_slice(&c[..p.ciphertext_length]);
        mlkem_hashing::kdf(&ws.decaps.input_rej[..32 + p.ciphertext_length], k);
    } else {
        k.copy_from_slice(&ws.decaps.k_prime);
    }
}

// Validate encapsulation key (public key)
pub fn check_ek(ek: &[u8], p: &MLKEMParameters, ws: &mut Workspace) -> bool {
    if ek.len() != p.public_key_length {
        return false;
    }

    let sc = &mut ws.cek;
    let mut i = 0;
    while i < p.k {
        let start = i * 384;
        let end = (i + 1) * 384;
        decode(12, &ek[start..end], &mut sc.decoded, &mut sc.bits);
        encode(12, &sc.decoded, &mut sc.ek_test[start..end], &mut sc.bits);
        i += 1;
    }

    i = 0;
    while i < 384 * p.k {
        if ek[i] != sc.ek_test[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Validate decapsulation key (secret key)
pub fn check_dk(dk: &[u8], p: &MLKEMParameters) -> bool {
    if dk.len() != p.secret_key_length {
        return false;
    }

    let ek_pke = &dk[384 * p.k..768 * p.k + 32];
    let h_stored = &dk[768 * p.k + 32..768 * p.k + 64];

    let mut h_computed = [0u8; 32];
    mlkem_hashing::hash(ek_pke, &mut h_computed);

    let mut i = 0;
    while i < 32 {
        if h_stored[i] != h_computed[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Not an official KAT yet (that needs the katwalk/crypto-test-vectors
// pipeline, still to do per rattle-mlkem-port-notes.md), but a real
// functional check: keygen -> encaps -> decaps should agree on the
// shared secret, and a corrupted ciphertext should (via implicit
// rejection) decapsulate to *something* without panicking, never to the
// same key encaps produced. Fixed, non-random d/z/m, since Workspace
// has no RNG of its own (entropy is a parameter, per mlkem-ref's own
// design) — this is deliberately deterministic, not a security property.
fn round_trip_for(name: &str) {
    let p = MLKEMParameters::new(name).unwrap();
    let mut ws = Workspace::new();

    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];

    let mut ek = [0u8; MAX_PUBLIC_KEY_BYTES];
    let mut dk = [0u8; MAX_SECRET_KEY_BYTES];
    ml_kem_keygen(&d, &z, &p, &mut ek[..p.public_key_length], &mut dk[..p.secret_key_length], &mut ws);

    assert!(check_ek(&ek[..p.public_key_length], &p, &mut ws));
    assert!(check_dk(&dk[..p.secret_key_length], &p));

    let mut k_sender = [0u8; 32];
    let mut c = [0u8; MAX_CIPHERTEXT_BYTES];
    ml_kem_encaps(&ek[..p.public_key_length], &m, &p, &mut k_sender, &mut c[..p.ciphertext_length], &mut ws);

    let mut k_receiver = [0u8; 32];
    ml_kem_decaps(&dk[..p.secret_key_length], &c[..p.ciphertext_length], &p, &mut k_receiver, &mut ws);

    assert_eq!(k_sender, k_receiver);

    // A different seed should (overwhelmingly likely) give a different key.
    let mut ek2 = [0u8; MAX_PUBLIC_KEY_BYTES];
    let mut dk2 = [0u8; MAX_SECRET_KEY_BYTES];
    let d2 = [0x44u8; 32];
    ml_kem_keygen(&d2, &z, &p, &mut ek2[..p.public_key_length], &mut dk2[..p.secret_key_length], &mut ws);
    assert_ne!(&ek[..p.public_key_length], &ek2[..p.public_key_length]);

    // Implicit rejection: decapsulating a corrupted ciphertext with the
    // *original* dk must not reproduce the original shared secret, and
    // must not panic.
    let mut c_bad = c;
    c_bad[0] ^= 0xFF;
    let mut k_bad = [0u8; 32];
    ml_kem_decaps(&dk[..p.secret_key_length], &c_bad[..p.ciphertext_length], &p, &mut k_bad, &mut ws);
    assert_ne!(k_bad, k_sender);
}

#[test]
fn ml_kem_512_round_trip() {
    round_trip_for("ML-KEM-512");
}

#[test]
fn ml_kem_768_round_trip() {
    round_trip_for("ML-KEM-768");
}

#[test]
fn ml_kem_1024_round_trip() {
    round_trip_for("ML-KEM-1024");
}

// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// Keccak-f[1600] / FIPS-202 (SHA3-256, SHA3-512, SHAKE-128, SHAKE-256),
// ported from the 64-bit-lane backend of the EPCC hash crate
// (its sha3/src/keccak_64.rs, sha3/src/sha3.rs and sha3/src/consts.rs —
// see /tmp/epcc-hash at port time; it is itself derived from the
// straightforward textbook Keccak-f[1600] layout, not the bit-interleaved
// 32-bit one, since Rattle only targets x86-64).
//
// This replaces what used to be sha3_ffi.rt's `extern "Rust"` calls into
// sha3_shim (RustCrypto's `sha3` crate) with a genuine Rattle (dialect)
// port: the hash/XOF computation itself is now hand-written Rattle code,
// not an FFI-trusted axiom. `mlkem_hashing.rs` (the renamed sha3_ffi.rs —
// see its own header) calls into this module's
// `hash`/`kdf`/`prf_xof`/`expand`/`sample_uniform`-shaped functions
// instead of the FFI shim; its callers (src/mlkem.rs, src/lib.rs) are
// unchanged.
//
// Unlike the source crate (which only implements fixed-output SHA3, not
// SHAKE), this port adds SHAKE-128/256 XOF support, needed for
// `sample_uniform`'s rejection sampling and the KEM's PRF/KDF. The
// `Keccak` struct's `squeeze` below unifies one-shot, multi-block
// squeezing (`shake256_xof`'s `out` can be longer than one rate-sized
// block) and small-increment streaming squeezing (`sample_uniform`
// reads 3 bytes at a time from a live XOF) into one method, since both
// are "keep copying buffered output bytes, permuting for a fresh block
// whenever the buffer runs out."

const ROUNDS: usize = 24;

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

// SHA3 domain-separation padding byte.
const SHA3_DOMAIN: u8 = 0x06;
// SHAKE domain-separation padding byte.
const SHAKE_DOMAIN: u8 = 0x1F;

// Largest rate this crate uses: SHAKE-128's (168), not SHA3-224's (144,
// unused here) like the source crate's own MAX_RATE — this port adds
// SHAKE-128, whose rate is bigger than every SHA3 variant's.
const MAX_RATE: usize = 168;

fn permute(state: &mut [u64; 25]) {
    let mut rc_i = 0;
    while rc_i < ROUNDS {
        let rc = RC[rc_i];

        // Theta
        let mut c = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            x += 1;
        }
        let mut d = [0u64; 5];
        x = 0;
        while x < 5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            x += 1;
        }
        let mut y = 0;
        while y < 5 {
            x = 0;
            while x < 5 {
                state[x + 5 * y] ^= d[x];
                x += 1;
            }
            y += 1;
        }

        // Rho + Pi
        let mut b = [0u64; 25];
        y = 0;
        while y < 5 {
            x = 0;
            while x < 5 {
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = state[x + 5 * y].rotate_left(RHO[x + 5 * y]);
                x += 1;
            }
            y += 1;
        }

        // Chi
        y = 0;
        while y < 5 {
            x = 0;
            while x < 5 {
                state[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
                x += 1;
            }
            y += 1;
        }

        // Iota
        state[0] ^= rc;

        rc_i += 1;
    }
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    let mut i = 0;
    while i < block.len() / 8 {
        let lane = (block[8 * i] as u64)
            | ((block[8 * i + 1] as u64) << 8)
            | ((block[8 * i + 2] as u64) << 16)
            | ((block[8 * i + 3] as u64) << 24)
            | ((block[8 * i + 4] as u64) << 32)
            | ((block[8 * i + 5] as u64) << 40)
            | ((block[8 * i + 6] as u64) << 48)
            | ((block[8 * i + 7] as u64) << 56);
        state[i] ^= lane;
        i += 1;
    }
}

fn squeeze_block(state: &[u64; 25], out: &mut [u8]) {
    let mut i = 0;
    while i < out.len() / 8 {
        let lane = state[i];
        out[8 * i] = lane as u8;
        out[8 * i + 1] = (lane >> 8) as u8;
        out[8 * i + 2] = (lane >> 16) as u8;
        out[8 * i + 3] = (lane >> 24) as u8;
        out[8 * i + 4] = (lane >> 32) as u8;
        out[8 * i + 5] = (lane >> 40) as u8;
        out[8 * i + 6] = (lane >> 48) as u8;
        out[8 * i + 7] = (lane >> 56) as u8;
        i += 1;
    }
}

// A sponge, mid-squeeze: absorption (including padding) is already done
// by the time one of these exists; only `squeeze` is called afterwards,
// as many times as the caller likes, with however many bytes each call
// wants. This is what makes one implementation serve both a one-shot
// multi-block squeeze (`shake256_xof`'s `out` can span several rate-
// sized blocks) and `sample_uniform`'s small-increment streaming squeeze
// (3 bytes at a time, across many calls) — both are just "copy from the
// current squeezed block, refilling (permute + squeeze_block) whenever
// it runs out."
pub struct Keccak {
    state: [u64; 25],
    rate: usize,
    block: [u8; MAX_RATE],
    // Bytes at block[0..block_pos] have already been handed out; the
    // rest of block[..rate] has not.
    block_pos: usize,
}

impl Keccak {
    fn absorb_and_pad(rate: usize, domain: u8, input: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut data = input;
        while data.len() >= rate {
            let (block, rest) = data.split_at(rate);
            absorb_block(&mut state, block);
            permute(&mut state);
            data = rest;
        }

        let mut last = [0u8; MAX_RATE];
        let mut i = 0;
        while i < data.len() {
            last[i] = data[i];
            i += 1;
        }
        last[data.len()] ^= domain;
        last[rate - 1] ^= 0x80;
        absorb_block(&mut state, &last[..rate]);
        permute(&mut state);

        let mut block = [0u8; MAX_RATE];
        squeeze_block(&state, &mut block[..rate]);
        Self {
            state,
            rate,
            block,
            block_pos: 0,
        }
    }

    // Copies `out.len()` more squeezed bytes, permuting for a fresh
    // block as many times as needed.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut filled = 0;
        while filled < out.len() {
            if self.block_pos == self.rate {
                permute(&mut self.state);
                squeeze_block(&self.state, &mut self.block[..self.rate]);
                self.block_pos = 0;
            }
            let take = (self.rate - self.block_pos).min(out.len() - filled);
            out[filled..filled + take].copy_from_slice(&self.block[self.block_pos..self.block_pos + take]);
            self.block_pos += take;
            filled += take;
        }
    }
}

// One-shot SHA3-256: writes a 32-byte digest.
pub fn sha3_256(input: &[u8], out: &mut [u8]) {
    let mut k = Keccak::absorb_and_pad(136, SHA3_DOMAIN, input);
    k.squeeze(out);
}

// One-shot SHA3-512: writes a 64-byte digest.
pub fn sha3_512(input: &[u8], out: &mut [u8]) {
    let mut k = Keccak::absorb_and_pad(72, SHA3_DOMAIN, input);
    k.squeeze(out);
}

// One-shot SHAKE-128: squeezes `out.len()` bytes.
pub fn shake128_xof(input: &[u8], out: &mut [u8]) {
    let mut k = Keccak::absorb_and_pad(168, SHAKE_DOMAIN, input);
    k.squeeze(out);
}

// One-shot SHAKE-256: squeezes `out.len()` bytes.
pub fn shake256_xof(input: &[u8], out: &mut [u8]) {
    let mut k = Keccak::absorb_and_pad(136, SHAKE_DOMAIN, input);
    k.squeeze(out);
}

// A live SHAKE-128 squeeze, for sample_uniform's rejection-sampling loop.
pub fn shake128_xof_new(input: &[u8]) -> Keccak {
    Keccak::absorb_and_pad(168, SHAKE_DOMAIN, input)
}

pub fn shake128_xof_squeeze(state: &mut Keccak, out: &mut [u8]) {
    state.squeeze(out);
}

// Known-answer tests below, checked against Python's stdlib `hashlib`
// (not against the EPCC hash crate this was ported from, nor against
// sha3_shim/RustCrypto, to keep this an independent check). Inputs
// longer than any rate used here (200 bytes > 168, 136 and 72) exercise
// multi-block absorption; outputs longer than a rate (300 bytes)
// exercise multi-block squeezing, including a chunk and a tail that
// cross a block boundary, so a boundary/refill bug wouldn't hide behind
// a single-block-only test.

fn long_input() -> [u8; 200] {
    let mut msg = [0u8; 200];
    let mut i = 0;
    while i < 200 {
        msg[i] = i as u8;
        i += 1;
    }
    msg
}

#[test]
fn sha3_256_of_empty_matches_nist() {
    let mut out = [0u8; 32];
    sha3_256(&[], &mut out);
    let expected: [u8; 32] = [
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6,
        0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8,
        0x43, 0x4a,
    ];
    assert_eq!(out, expected);
}

#[test]
fn sha3_512_of_empty_matches_known_answer() {
    let mut out = [0u8; 64];
    sha3_512(&[], &mut out);
    let expected: [u8; 64] = [
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75,
        0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c,
        0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3, 0xe9, 0x40, 0x2c,
        0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3, 0x01, 0x75, 0x85, 0x86,
        0x28, 0x1d, 0xcd, 0x26,
    ];
    assert_eq!(out, expected);
}

#[test]
fn sha3_256_of_multiblock_input_matches_known_answer() {
    let msg = long_input();
    let mut out = [0u8; 32];
    sha3_256(&msg[..], &mut out);
    let expected: [u8; 32] = [
        0x5f, 0x72, 0x8f, 0x63, 0xbf, 0x5e, 0xe4, 0x8c, 0x77, 0xf4, 0x53, 0xc0, 0x49, 0x03, 0x98,
        0xfa, 0x64, 0x5b, 0x8d, 0x4c, 0x4e, 0x56, 0xbe, 0x9a, 0x41, 0xcf, 0xec, 0x34, 0x4d, 0x6c,
        0xa8, 0x99,
    ];
    assert_eq!(out, expected);
}

#[test]
fn sha3_512_of_multiblock_input_matches_known_answer() {
    let msg = long_input();
    let mut out = [0u8; 64];
    sha3_512(&msg[..], &mut out);
    let expected: [u8; 64] = [
        0xea, 0x5d, 0x05, 0xf1, 0x93, 0x48, 0xdd, 0x58, 0x97, 0x93, 0x35, 0x47, 0x93, 0xa1, 0x5f,
        0x37, 0xa7, 0x3b, 0x4c, 0x0b, 0xb4, 0xe7, 0x50, 0xb9, 0xa0, 0x07, 0x57, 0xdf, 0xce, 0x2f,
        0x8b, 0x65, 0xa6, 0x41, 0x91, 0xbb, 0x9b, 0x13, 0x7d, 0xe0, 0x0f, 0xee, 0xf6, 0x47, 0x4c,
        0xfd, 0x47, 0xab, 0xf7, 0x88, 0x0e, 0xfb, 0xc5, 0x16, 0x14, 0xa5, 0x71, 0x5d, 0xf1, 0x2c,
        0xfe, 0x0c, 0xae, 0xe3,
    ];
    assert_eq!(out, expected);
}

#[test]
fn shake128_of_empty_matches_known_answer() {
    let mut out = [0u8; 32];
    shake128_xof(&[], &mut out);
    let expected: [u8; 32] = [
        0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85,
        0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66,
        0xef, 0x26,
    ];
    assert_eq!(out, expected);
}

#[test]
fn shake256_of_empty_matches_known_answer() {
    let mut out = [0u8; 32];
    shake256_xof(&[], &mut out);
    let expected: [u8; 32] = [
        0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb,
        0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5,
        0x76, 0x2f,
    ];
    assert_eq!(out, expected);
}

// 300-byte output, SHAKE-128's rate (168) is crossed partway through:
// checks a chunk spanning that boundary and the final bytes, so a bug
// in the permute-and-refill step (not just the first block) would show.
#[test]
fn shake128_of_multiblock_input_crosses_rate_boundary_correctly() {
    let msg = long_input();
    let mut out = [0u8; 300];
    shake128_xof(&msg[..], &mut out);

    let expected_160_176: [u8; 16] = [
        0xfb, 0xa4, 0xba, 0xd3, 0x49, 0xb3, 0xf9, 0x8d, 0x63, 0x5b, 0x97, 0x75, 0xfc, 0x9c, 0xb1,
        0x02,
    ];
    assert_eq!(&out[160..176], &expected_160_176[..]);

    let expected_tail: [u8; 10] = [0x06, 0xa8, 0x4f, 0x60, 0x9a, 0x0c, 0x91, 0x79, 0x3c, 0xc7];
    assert_eq!(&out[290..300], &expected_tail[..]);
}

// Same, for SHAKE-256's rate (136).
#[test]
fn shake256_of_multiblock_input_crosses_rate_boundary_correctly() {
    let msg = long_input();
    let mut out = [0u8; 300];
    shake256_xof(&msg[..], &mut out);

    let expected_128_144: [u8; 16] = [
        0xb8, 0x01, 0x2c, 0xc5, 0x2b, 0x76, 0xe6, 0xd2, 0x4a, 0x80, 0xfa, 0x36, 0x92, 0xd0, 0x2a,
        0x03,
    ];
    assert_eq!(&out[128..144], &expected_128_144[..]);

    let expected_tail: [u8; 10] = [0x5b, 0x29, 0xe8, 0x4e, 0x1a, 0x11, 0xa6, 0x35, 0xbf, 0xe7];
    assert_eq!(&out[290..300], &expected_tail[..]);
}

// sample_uniform squeezes 3 bytes at a time from a live XOF; this checks
// that doing so gives exactly the same bytes as one big one-shot
// squeeze of the same total length — i.e. that `Keccak::squeeze`'s
// internal buffering/refill is consistent across call-size boundaries,
// not just correct for a single call.
#[test]
fn shake128_streaming_squeeze_matches_one_shot_squeeze() {
    let msg = long_input();

    let mut one_shot = [0u8; 300];
    shake128_xof(&msg[..], &mut one_shot);

    let mut streamed = [0u8; 300];
    let mut state = shake128_xof_new(&msg[..]);
    let mut pos = 0;
    while pos < 300 {
        let take = 3.min(300 - pos);
        shake128_xof_squeeze(&mut state, &mut streamed[pos..pos + take]);
        pos += take;
    }

    assert_eq!(one_shot, streamed);
}

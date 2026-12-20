// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// `shake128_streaming_squeeze_matches_one_shot_squeeze`, split out of
// keccak.rt (see that file's comment at the old call site): this test
// calls `squeeze` repeatedly on a plain local `Keccak`, and Rattle needs
// a per-call proof that its `requires { block_pos <= rate <= 168 }`
// still holds on every iteration. Stating that as a loop invariant in
// plain Rattle needs it to appear in the crate's `given` namespace,
// which (for a #[test] function) is only visible when compiling the
// `.tests` variant -- but this crate's one shared proofs/Invariants.antt
// is checked against both the main and `.tests` variant, and fails for
// the main one if it names something that only exists in the other.
// Kept dialect here instead, rather than solving that in general for a
// single test: everything this test checks (that squeeze's own
// buffering/refill is consistent across call-size boundaries) is
// safety-equivalent to what sample_uniform.rs already does in dialect
// for the exact same reason -- see its own header comment.

use crate::keccak;

#[test]
fn shake128_streaming_squeeze_matches_one_shot_squeeze() {
    let msg = keccak::long_input();

    let mut one_shot = [0u8; 300];
    keccak::shake128_xof(&msg[..], &mut one_shot);

    let mut streamed = [0u8; 300];
    let mut state = keccak::shake128_xof_new(&msg[..]);
    let mut pos = 0;
    while pos < 300 {
        let take = 3.min(300 - pos);
        keccak::shake128_xof_squeeze(&mut state, &mut streamed[pos..pos + take]);
        pos += take;
    }

    assert_eq!(one_shot, streamed);
}

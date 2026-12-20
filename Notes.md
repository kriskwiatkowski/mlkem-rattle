# Notes

## Layout

- `src/lib.rs` — crate root and `mod` wiring; plain Rust dialect, no
  contracts of its own.
- `src/mlkem.rt` — the PKE/KEM layer (Algorithms 13-21,
  `check_ek`/`check_dk`), as Rattle's "Rust dialect" (`#![dialect(Rust)]`,
  a `.rt` file only so it can carry `requires`/`ensures`; see its own
  header comment).
- `src/arith.rt` — polynomial/NTT arithmetic, `compress`/`decompress`,
  `encode`/`decode`, `mat_vec`/`dot`/`padd`/`psub`, and friends. Plain
  Rattle, proved, including array-content `ensures` (see "Proof status"
  above).
- `src/keccak.rt` — Keccak-f[1600]/FIPS-202 (SHA3-256/512, SHAKE-128/256),
  ported from the EPCC hash crate's 64-bit backend. Plain Rattle, proved
  (see "Proof status" above).
- `src/mlkem_hashing.rt` — thin wrappers matching mlkem-ref's own
  `hash`/`kdf`/`prf`/`expand` naming, over `keccak.rt`. Also plain Rattle
  and proved. The name is a holdover from when this module was an FFI
  boundary (see above); it is kept to avoid churning every call site,
  even though nothing here is FFI anymore.
- `src/sample_uniform.rt` — `sample_uniform`'s rejection-sampling loop,
  split out so it can stay dialect (see its header comment for why).
- `src/keccak_streaming_test.rs` — one test split out of `keccak.rt` for
  the same reason (see its header comment).
- `src/exports.rs` — `extern "C"` exports of the KEM functions, for the
  ACVP wrapper and benchmark binaries below to call.
- `proofs/Invariants.antt` — the hand-written loop invariants for every
  loop in `arith.rt` and `mlkem.rt` (`pke_gen`/`pke_enc`/`pke_dec`) that
  needs one beyond the dialect's own checked-arithmetic guarantees.
- `proofs/Lib.antt` — the hand proofs discharging each loop's
  preserved/init/returns goal against the invariants declared above.
- `wrapper/` — plain Rust (not Rattle) binaries that link the exports:
  the ACVP `katwalk` wrapper (`src/main.rs`) and a timing benchmark
  (`src/bin/bench.rs`).

## Tests

Arithmetic properties; `src/keccak.rt`'s own known-answer tests for
SHA3-256/512 and SHAKE-128/256 (including multi-block absorb/squeeze and
streaming-vs-one-shot consistency, checked against Python's stdlib
`hashlib`, independent of the crate this was ported from); and one
keygen → encaps → decaps round-trip test per parameter set (including
implicit-rejection behaviour on a corrupted ciphertext).


## Benchmark

A dependency-free wall-clock loop (`std::time::Instant`) through the same
`extern "C"` exports the ACVP wrapper uses. — not a substitute for
`mlkem-ref`'s own `criterion` + `criterion-cycles-per-byte` benches
(vendoring those into this crate's Bazel/`crate_universe` setup wasn't
worth it just for a rough comparison), and not directly comparable to
Rattle's own performance characteristics in isolation, since each call
goes through the FFI export boundary and allocates a fresh `Workspace`
(matching how the ACVP wrapper and KAT runs use it, rather than
amortizing one allocation across many calls the way `mlkem-ref`'s bench
does). Treat the numbers as indicative, not a rigorous measurement.

Last recorded results (500 iterations, this machine, with the hand-ported
`src/keccak.rt` — noticeably faster than an earlier FFI-to-RustCrypto
version of this port, most likely because that version's streaming XOF
went through a `Box<dyn XofReader>` trait object and an FFI call on every
3-byte squeeze during sampling, where this one doesn't):

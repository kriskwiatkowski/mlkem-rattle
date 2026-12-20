# mlkem-rattle

A port of [`mlkem-ref`](https://github.com/kriskwiatkowski/mlkem-ref)'s ML-KEM
(FIPS 203) implementation to [Rattle](https://github.com/anthropics/rattle),
Anthropic's research-preview formally-verified systems language. This is a
feasibility exploration, not a production library. The design history —
why most of the code is Rattle's "dialect" mode rather than fully proved,
and how KAT validation is wired up via FFI exports — lived in session
notes during development; none of that is part of this repo, so the
summary below is self-contained.

Covers keygen/encaps/decaps and both key checks, for all three parameter
sets (ML-KEM-512/768/1024), and passes all 240 official ACVP KAT vectors
(see "Validate against ACVP KAT vectors" below). Everything, including
Keccak-f[1600]/FIPS-202 (SHA3-256/512, SHAKE-128/256), is hand-ported
Rattle code — no FFI boundary to a foreign hash implementation. (An
earlier version of this port called out to RustCrypto's `sha3` crate via
`extern "Rust"` instead; `src/keccak.rt`'s header comment and
`rattle-mlkem-port-notes.md` record that history, for anyone curious why
a FFI shim briefly existed and was then replaced.)

**Proof status**: `src/keccak.rt`, `src/mlkem_hashing.rt`, and
`src/arith.rt` (polynomial/NTT arithmetic, `compress`/`decompress`,
`encode`/`decode`, `mat_vec`/`dot`/`padd`/`psub`, ...) are plain Rattle,
discharged by real AnTT proofs — no overflow, no out-of-bounds access, no
silent-truncation risk, and termination, for every function there.
Beyond that baseline, every function in `arith.rt` that feeds `pke_gen`/
`pke_enc`/`pke_dec` also carries a real **array-content** `ensures`: not
just "this doesn't crash" but "every output coefficient is in `[0, Q)`"
(or the appropriate `[0, 2^d)` range for `decode`/`decompress`), proved
per-element, not assumed.

`src/mlkem.rt` (PKE, the KEM wrappers) is still dialect — see its own
header comment for why — but it is not just "dialect and unexamined":
`pke_gen`, `pke_enc`, and `pke_dec` each carry a full loop-invariant proof
(in `proofs/Invariants.antt`/`proofs/Lib.antt`) threading `arith.rt`'s
array-content `ensures` through every loop and scratch-buffer write in
all three functions, so each of their internal `requires` obligations
(e.g. "the matrix/vector `ntt`/`mat_vec`/`dot` calls are being fed values
already known to be in range") is a genuine discharged proof, not a
dialect-mode assumption. `bazel build //:mlkem_arith` is 0 errors with
every one of those obligations closed.

This is *safety-and-termination* proof (plus the array-content range
facts above), not full functional correctness against the FIPS 203/204
math spec — proving the code computes the mathematically specified
ML-KEM, not just that it can't crash and that its intermediate values
stay in range, would need writing AnTT models of SHA3/NTT/ML-KEM from
scratch and is a separate, larger undertaking not attempted here.

**`sample_uniform` cannot be proved, and is not attempted.** Its
rejection-sampling loop (`while count < 256 { ... }`, retrying on
rejected samples until it has enough) has no fixed iteration bound — it
is only *probabilistically* guaranteed to terminate, and a classical
total-correctness proof has no way to state that, let alone discharge
it. This is not a gap specific to this port: no mainstream verified-crypto
project (HACL*/F* included) proves termination of ML-KEM's rejection
sampling either, for the same structural reason. It is kept in its own
dialect file, `src/sample_uniform.rt`, precisely so this one, deliberate
exception is visible and doesn't need to be threaded through the rest of
the proof effort. The one other dialect exception, `keccak.rt`'s
streaming-vs-one-shot test (`src/keccak_streaming_test.rs`), is unrelated
and unproved only for a build-tooling reason explained in its own header
comment, not a termination problem.

**Two small, deliberate deviations from a literal `mlkem-ref` port**,
both confirmed bit-identical and both driven by the same Rattle
limitation (its `grind`/`omega` tactics can't resolve the sign of a
bitwise-OR on signed operands): `sample_uniform`'s 12-bit candidate
assembly and `decode`'s bit-accumulation loop both use `+=`/arithmetic
reconstruction in place of the original `|=`, in cases where the bit
ranges involved provably don't overlap. See each file's own comment at
the point of the rewrite.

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

## Prerequisites

- A bootstrapped Rattle compiler, checked out as a sibling directory:
  `../rattle/rattle` relative to this one (i.e. `anthropics/rattle` cloned
  to `../rattle`, with the actual Bazel module one level down at
  `rattle/rattle` — see its own `README.md`/`GUIDE.md` for the bootstrap
  procedure, which takes a few hours and wants ~32 GiB RAM).
- [Bazelisk](https://github.com/bazelbuild/bazelisk) on `PATH` as `bazel`
  (pins the exact Bazel version via `.bazelversion`).
- For KAT validation only: the [`katwalk`](https://github.com/kriskwiatkowski/katwalk)
  CLI tool and a checkout of
  [`crypto-test-vectors`](https://github.com/kriskwiatkowski/crypto-test-vectors)
  pinned to the same commit `mlkem-ref`'s own `cargo xtask kat` uses (see
  `mlkem-ref/xtask/src/main.rs` for the exact version/commit). If you
  already have `mlkem-ref` checked out and have run `cargo xtask kat`
  there once, both are already cached under its `target/kat-tools/` and
  `target/crypto-test-vectors/` and you can point at those directly.

## Compile

```sh
bazel build //...
```

Builds the Rattle library (`:mlkem_arith`), its C-ABI export archive
(`:mlkem_exports`), and the two plain-Rust binaries that link it (the
ACVP wrapper and the benchmark, under `//wrapper`).

Note: `//wrapper:mlkem_wrapper_rattle_image` and
`//wrapper:mlkem_bench_image` are intermediate "image" targets (tagged
`manual`, so a plain `bazel build //...` skips them) — they link the
Rattle exports but have no Rattle runtime wired in yet, and will segfault
if run directly. Always build/run the *joined* targets,
`//wrapper:mlkem_wrapper_rattle` and `//wrapper:mlkem_bench`, instead.

## Test

### Unit and round-trip tests (fast, self-contained)

```sh
bazel test //:mlkem_arith_test --test_output=all
```

Arithmetic properties; `src/keccak.rt`'s own known-answer tests for
SHA3-256/512 and SHAKE-128/256 (including multi-block absorb/squeeze and
streaming-vs-one-shot consistency, checked against Python's stdlib
`hashlib`, independent of the crate this was ported from); and one
keygen → encaps → decaps round-trip test per parameter set (including
implicit-rejection behaviour on a corrupted ciphertext).

### Validate against ACVP KAT vectors

This is the real validation: the same `katwalk` tool, the same pinned
`crypto-test-vectors` vectors, and the same pass/fail criteria that
`mlkem-ref`'s own `cargo xtask kat` uses — just pointed at this port's
wrapper binary instead.

```sh
bazel build //wrapper:mlkem_wrapper_rattle

KATWALK=/path/to/katwalk                                    # the CLI tool
VECTORS=/path/to/crypto-test-vectors/vectors/acvp/FIPS-203   # pinned checkout
WRAPPER=$(pwd)/bazel-bin/wrapper/mlkem_wrapper_rattle

"$KATWALK" --wrapper "$WRAPPER" \
  --in "$VECTORS/keyGen/prompt.json" \
  --out /tmp/keygen_out.json \
  --expected "$VECTORS/keyGen/expectedResults.json"

"$KATWALK" --wrapper "$WRAPPER" \
  --in "$VECTORS/encapsDecap/prompt.json" \
  --out /tmp/encapsDecap_out.json \
  --expected "$VECTORS/encapsDecap/expectedResults.json"
```

Expected output: `75 test(s) run: 75 passed, 0 unsupported by wrapper` /
`PASS` for `keyGen`, and `165 test(s) run: 165 passed, 0 unsupported by
wrapper` / `PASS` for `encapsDecap` — all 240 official vectors.

## Benchmark

```sh
bazel build //wrapper:mlkem_bench
bazel-bin/wrapper/mlkem_bench [iterations]   # default 2000
```

A dependency-free wall-clock loop (`std::time::Instant`) through the same
`extern "C"` exports the ACVP wrapper uses — not a substitute for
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

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| keygen | 184 µs/op (5449 ops/s) | 288 µs/op (3471 ops/s) | 465 µs/op (2152 ops/s) |
| encaps | 190 µs/op (5262 ops/s) | 310 µs/op (3226 ops/s) | 548 µs/op (1826 ops/s) |
| decaps | 281 µs/op (3558 ops/s) | 463 µs/op (2158 ops/s) | 731 µs/op (1368 ops/s) |

Re-run the benchmark and update this table whenever a change to the port
could plausibly affect performance — these numbers are not generated by
the build, so they can go stale; don't trust them blindly, regenerate
them.

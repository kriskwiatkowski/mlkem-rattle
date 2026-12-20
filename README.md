# mlkem-rattle

A port of [`mlkem-ref`](https://github.com/kriskwiatkowski/mlkem-ref)'s ML-KEM
(FIPS 203) implementation to [Rattle](https://github.com/anthropics/rattle),
Anthropic's research-preview formally-verified systems language. This is a
feasibility exploration, not a production library.

Covers keygen/encaps/decaps, for all three parameter
sets (ML-KEM-512/768/1024), and passes all 240 official ACVP KAT vectors
(see "Validate against ACVP KAT vectors" below). Everything, including
Keccak-f[1600]/FIPS-202 (SHA3-256/512, SHAKE-128/256), is hand-ported
Rattle code.

**Proof status**: `src/keccak.rt`, `src/mlkem_hashing.rt`, and
`src/arith.rt` (polynomial/NTT arithmetic, `compress`/`decompress`,
`encode`/`decode`, `mat_vec`/`dot`/`padd`/`psub`, ...) are plain Rattle,
discharged by real AnTT proofs. Beyond that baseline, every function in `arith.rt` that feeds `pke_gen`/
`pke_enc`/`pke_dec` also carries a real **array-content** `ensures`: not
just "this doesn't crash" but "every output coefficient is in `[0, Q)`"
(or the appropriate `[0, 2^d)` range for `decode`/`decompress`), proved
per-element, not assumed.

`src/mlkem.rt` (PKE, the KEM wrappers) is only Rattle dialect (see its own
header comment for why). But `pke_gen`, `pke_enc`, and `pke_dec` each carry a full loop-invariant proof
(in `proofs/Invariants.antt`/`proofs/Lib.antt`) threading `arith.rt`'s
array-content `ensures` through every loop and scratch-buffer write in
all three functions, so each of their internal `requires` obligations
(e.g. "the matrix/vector `ntt`/`mat_vec`/`dot` calls are being fed values
already known to be in range") is a genuine discharged proof.

This is *safety-and-termination* proof (plus the array-content range
facts above), but it is not a full functional correctness against the FIPS 202/203
math spec. Proving the code computes the mathematically specified
ML-KEM, not just that it can't crash and that its intermediate values
stay in range, would need writing AnTT models of SHA3/NTT/ML-KEM from
scratch and is a separate, larger undertaking not attempted here — one
piece of it is, though (see below).

**Two pieces of genuine functional correctness, beyond range, are
proved** (`proofs/Lib.antt`, `specs/ModQ.antt`): `modq`/`modq64` are
proved to compute *exactly* Euclidean reduction mod Q — not just "the
result lands in `[0, Q)`" (already covered above) but "the result is
congruent to the input mod Q", against `mod_q`, a from-scratch
mathematical model of that reduction defined independently of
`modq`/`modq64`'s own `%`/`if r<0` logic. Built on that, `ntt`/`inv_ntt`'s
inner-loop butterfly step — the `t := z*b mod q; out[j+length] := a-t;
out[j] := a+t` at the heart of both — is proved to compute exactly
`mod_q(a + z·b)` / `mod_q(a - z·b)` for *any* inputs, not merely "stays
in range": every individual butterfly operation either function ever
performs, at any layer, `start`, or `j`, exactly implements this
formula against its own pre-iteration inputs. This isn't the whole NTT
network proved correct end to end (each step's inputs still depend on
every earlier step having run correctly, an unproved chain through all
7 layers of either loop nest) — see `proofs/Lib.antt`'s own comment at
`ntt_butterfly_exact` for exactly what this does and doesn't cover.

**`sample_uniform` it not proved, and is not attempted.** Its
rejection-sampling loop (`while count < 256 { ... }`, retrying on
rejected samples until it has enough) has no fixed iteration bound — it
is only *probabilistically* guaranteed to terminate, and a classical
total-correctness proof has no way to state that, let alone discharge
it. ML-KEM's rejection sampling is an open research problem.
Implementation of this part is kept in its own
dialect file, `src/sample_uniform.rt`.

**Two small, deliberate deviations from a literal `mlkem-ref` port**,
both confirmed bit-identical and both driven by the same Rattle
limitation (its `grind`/`omega` tactics can't resolve the sign of a
bitwise-OR on signed operands): `sample_uniform`'s 12-bit candidate
assembly and `decode`'s bit-accumulation loop both use `+=`/arithmetic
reconstruction in place of the original `|=`, in cases where the bit
ranges involved provably don't overlap. See each file's own comment at
the point of the rewrite.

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
SHA3-256/512 and SHAKE-128/256.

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

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| keygen | 104 µs/op (9615 ops/s) | 168 µs/op (5956 ops/s) | 269 µs/op (3723 ops/s) |
| encaps | 111 µs/op (9012 ops/s) | 178 µs/op (5626 ops/s) | 317 µs/op (3153 ops/s) |
| decaps | 179 µs/op (5594 ops/s) | 335 µs/op (2982 ops/s) | 508 µs/op (1967 ops/s) |


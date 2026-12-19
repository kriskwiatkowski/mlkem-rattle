# mlkem-rattle

A port of [`mlkem-ref`](https://github.com/kriskwiatkowski/mlkem-ref)'s ML-KEM
(FIPS 203) implementation to [Rattle](https://github.com/anthropics/rattle),
Anthropic's research-preview formally-verified systems language. This is a
feasibility exploration, not a production library. The design history —
why SHA-3/SHAKE is an FFI boundary rather than hand-ported, why most of the
code is Rattle's "dialect" mode rather than fully proved, and how KAT
validation is wired up via FFI exports — lived in session notes during
development; none of that is part of this repo, so the summary below is
self-contained.

Covers keygen/encaps/decaps and both key checks, for all three parameter
sets (ML-KEM-512/768/1024), and passes all 240 official ACVP KAT vectors
(see "Validate against ACVP KAT vectors" below).

## Layout

- `src/lib.rs`, `src/mlkem.rs` — the port itself (arithmetic, NTT, PKE, the
  KEM wrappers), mostly Rattle's "Rust dialect" (`.rs` files).
- `src/sha3_ffi.rt` — the FFI boundary to SHA-3/SHAKE, and
  `sample_uniform` (genuine proved plain-Rattle code).
- `src/exports.rs` — `extern "C"` exports of the KEM functions, for the
  ACVP wrapper and benchmark binaries below to call.
- `sha3_shim/` — the plain-Rust crate SHA-3/SHAKE is FFI'd to.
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

Builds the Rattle library (`:mlkem_arith`), the SHA-3 shim, the C-ABI
export archive (`:mlkem_exports`), and the two plain-Rust binaries that
link it (the ACVP wrapper and the benchmark, under `//wrapper`).

Note: `//wrapper:mlkem_wrapper_rattle_image` and
`//wrapper:mlkem_bench_image` are intermediate "image" targets (tagged
`manual`, so a plain `bazel build //...` skips them) — they link the
Rattle exports but have no Rattle runtime wired in yet, and will segfault
if run directly. Always build/run the *joined* targets,
`//wrapper:mlkem_wrapper_rattle` and `//wrapper:mlkem_bench`, instead.

## Test

### Unit and round-trip tests (fast, self-contained)

```sh
bazel test //:mlkem_arith_test //sha3_shim:sha3_shim_test --test_output=all
```

Arithmetic properties, the SHA-3 FFI boundary (checked against a known
NIST vector), and one keygen → encaps → decaps round-trip test per
parameter set (including implicit-rejection behaviour on a corrupted
ciphertext).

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

Last recorded results (500 iterations, this machine):

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| keygen | 606 µs/op (1650 ops/s) | 1.02 ms/op (981 ops/s) | 1.63 ms/op (615 ops/s) |
| encaps | 606 µs/op (1649 ops/s) | 1.06 ms/op (943 ops/s) | 1.74 ms/op (576 ops/s) |
| decaps | 673 µs/op (1486 ops/s) | 1.18 ms/op (851 ops/s) | 1.89 ms/op (530 ops/s) |

Re-run the benchmark and update this table whenever a change to the port
could plausibly affect performance — these numbers are not generated by
the build, so they can go stale; don't trust them blindly, regenerate
them.

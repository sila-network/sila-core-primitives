# Changelog

## Unreleased — secp256k1 (development, `dev/secp256k1-v0.1`)

Second core primitive; not released. See `secp256k1/README.md`.

- 2026-11-29, S-20 (Codex P1 on `086aa98`): every k·G uses a fresh
  blinding t, so the selected table points no longer repeat for a repeated
  key and digest. Sign computes (k + t)·G − t·G and (k − t)·G + t·G for the
  fault check; PublicKey (d + t)·G − t·G. The process-wide blinding and
  `RefreshBlinding` are removed (API change). Results unchanged; Sign about
  +33 %, PublicKey about +75 %.
- 2026-11-29, performance round 4: constant-time inversion in exactly
  590 divsteps and on signed 62-bit limbs (−18 % arm64, −28 % amd64);
  measured steps that did not help were reverted
  (`docs/SECP256K1-PERFORMANCE.md`).
- 2026-11-29, independence (owner decision): the comparison module
  `benchmarks/geth-compare` is replaced by `benchmarks/reference-compare`,
  which uses no Ethereum implementation: libsecp256k1 directly
  (coincurve's cffi bindings, `libsecp256k1_oracle.py`), decred, and the
  Keccak-256 of golang.org/x/crypto/sha3. The ERC-2098 vectors (txsig) and
  the ERC-20 identifier digests (keccak) are replaced by independent
  checks. Earlier results stay unchanged in
  `benchmarks/geth-compare/results/`; the entries below are kept as
  written at the time.

- Constant-time field, scalar and group arithmetic (no `math/big`):
  fused row-wise field multiplication with a dedicated reduction for p,
  unrolled Montgomery arithmetic for n, inversion and square root by fixed
  addition chains, complete addition formulas (incl. mixed addition),
  signed radix-32 base table with full-table scans.
- Private keys, RFC 6979 deterministic low-S ECDSA (default), a separate
  hedged API (`SignWithExtraEntropy`, `SignHedged`), strict verification,
  public-key recovery (v in 0..3), strict and recovery-compatible
  (high-S) parsers, `Normalize`.
- New packages: `account` (20-byte address = last 20 bytes of SILA
  Keccak-256 of X || Y) and `txsig` (strict and recovery-compatible value
  rules, 27/28 and chain-bound recovery values with the chain identifier
  as a parameter, 64-byte compact form with y-parity).
- Public-input path (Verify, Recover): Jacobian formulas, GLV
  endomorphism, wNAF tables; confined to `vartime.go`.
- Evidence: parity matrix against go-ethereum v1.17.10 (libsecp256k1) and
  decred (`docs/SECP256K1-PARITY.md`); Wycheproof; fuzzing; compiled-code
  constant-time check (amd64, arm64, 386, ppc64le, riscv64); timing test
  with a control class; independence guard (no external dependency or
  project name in production code).
- Performance on the reference VM: Sign 33.6 µs, Verify 59.3 µs, Recover
  69.1 µs, public key 22.9 µs, 0 allocations; faster than decred in every
  operation, slower than libsecp256k1 (`docs/SECP256K1-PERFORMANCE.md`).
- Contract: `docs/SECP256K1-SIGNATURE-CONTRACT.md` (protocol items that
  the project has not specified are listed there, not invented).

## V1.1 — review round 2 (2026-11-08)

- Ownership: `NOTICE` now reads "Copyright 2026 Ahmed Ibrahim", replacing
  the placeholder. `TRADEMARKS.md` names Ahmed Ibrahim as the owner who
  declared ownership of the SILA name and logo, without claiming a
  registration. "SILA Network" is the hosting organization, not the
  rights holder.
- Output unchanged.
- **Fix (availability):** the AVX-512 path is now preemptible. Hashing a
  very large input previously blocked a concurrent GC stop-the-world for
  the whole hash (~1 s for 512 MiB); now ~1 ms. Inputs go to the assembly
  kernel in chunks of at most 64 blocks, through a non-inlined Go wrapper.
- CPU dispatch: pure, table-tested decision rule; `GODEBUG=cpu.avx512=off`
  (and cpu.all / cpu.avx512f / cpu.avx512vl) is honoured, with a separate
  state per required feature (a later `cpu.avx512vl=on` no longer cancels
  `cpu.avx512f=off`; review finding).
- The preemption regression test now measures scheduling latency with a
  single P instead of the wall-clock time of runtime.GC(), which was flaky
  under GOMAXPROCS=1 and did not detect the original defect there (review
  finding).
- An emulator test executes the generated assembly text on any platform and
  checks semantics, memory bounds, register use and register clearing.
- Official Keccak team KATs (short, long, Monte Carlo, 1 GiB), Ethereum
  topics/selectors, unaligned and concurrent tests.
- Benchmarks: SILA and geth samples are interleaved in time; a GitHub
  workflow measures Linux amd64, Linux arm64 and macOS arm64 runners.
- Both portable kernel shapes are kept and benchmarked per CPU.

## V1.1 — 2026-11-08

- Output unchanged: byte-identical Keccak-256 (Ethereum variant).
- New generated kernels (`internal/gen`): AVX-512VL lane-per-register for
  amd64, and a portable unrolled Go kernel with lane complementing. The
  original V1 loop is kept as a test oracle.
- Fused multi-block absorb in assembly that reads exactly the input bytes.
- Vector registers are zeroed on return from assembly.
- Throughput at 1 MiB on the reference machine: 43.8 → 632.7 MB/s.
- Module path `sila/core-primitives` → `github.com/sila-network/sila-core-primitives`.
- `scripts/verify_openssl.py` → `scripts/verify_independent.py`: automatic
  oracle discovery (PyCryptodome / OpenSSL ≥ 3.2), a KAT self-check of each
  oracle, a 907-case set, and a clear exit 2 when no oracle is present.
- New separate benchmark module `benchmarks/geth-compare` (go-ethereum v1.17.10).
- Extended tests: KAT and boundary vectors, every length and split point,
  random chunking, fuzzing, guard-page over-read test, zero-allocation test,
  fallback test, and a stale-generated-file check.
- License: Apache-2.0 adopted (LICENSE, SPDX headers).
- Added NOTICE, TRADEMARKS.md, CONTRIBUTING.md and SECURITY.md.

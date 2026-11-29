# Contributing to SILA Core Primitives

Thank you for helping. This repository holds security-critical code, so every
change is reviewed.

## Ground rules

1. **Output never changes for speed.** Every change must keep Keccak-256
   byte-identical to the original Keccak-256 (official Keccak known-answer
   tests, padding 0x01). Do not remove, skip or weaken a
   failing test to make CI pass.
2. **No dependencies** in the main module. Comparison code that needs other
   projects goes in a separate module under `benchmarks/`.
3. **Generated kernels** (`keccak/keccakf_generic.go`,
   `keccak/keccakf_avx512_amd64.s`) are never edited by hand. Change
   `internal/gen` and run `go generate ./keccak`.
4. **Performance claims** need reproducible measurements: the
   `benchmarks/reference-compare/run.sh` output plus `benchstat`, and the machine
   description.
5. **Only original work or compatible licenses.** Do not copy code from other
   projects unless its license allows it, and keep every notice that license
   requires. Say where any third-party material comes from in the pull
   request.

## Engineering standard for every SILA component (owner decision, 2026-11-29)

This applies to every current SILA tool and every future component, each
on its own, without exception. Functional parity with the reference
implementation of the established network is the minimum, not the goal.

1. **Original SILA implementation.** No copied code; no reference
   implementation in SILA's dependencies or identity.
2. **Full functional parity**, shown by differential tests against
   independent implementations and published known-answer vectors.
3. **Better performance and resource use wherever possible**: speed,
   allocations and memory. Security is never traded for speed: a security
   fix that costs time is kept, and the cost is reported.
4. **Superiority is proven, not claimed.** Fair, reproducible measurements
   against the reference on the same hardware, under the same conditions,
   in the same job, with raw data and statistics (`benchstat`) kept in the
   repository or the workflow artifacts.
5. **Nothing is hidden.** Every case where the reference is faster or
   better is reported next to the cases where SILA is.
6. **The reference is a comparison oracle only.** It lives in a separate
   module under `benchmarks/`, never in a SILA build. References are the
   strongest available independent cryptographic libraries (for example
   libsecp256k1, golang.org/x/crypto, decred) and published known-answer
   vectors. **go-ethereum is not used in any SILA repository, not even
   for comparison or measurement** (owner decision, 2026-11-29).
7. **No merge before every approval gate passes**, and no merge without
   the owner's explicit approval.
8. **No new spending without the owner's approval.**

Approved components of the cryptographic phase, each held to this
standard on its own:

| # | Component | # | Component |
|---|---|---|---|
| 1 | Keccak-256 | 7 | BLAKE2b |
| 2 | secp256k1 | 8 | ECIES |
| 3 | ECDSA | 9 | Key Management |
| 4 | secp256r1 | 10 | Address Generation |
| 5 | BN256 | 11 | Signature Validation |
| 6 | KZG4844 | 12 | Crypto Tests |

## Licensing of contributions

The project is licensed under Apache License 2.0, and the rights in the
project's original code belong to Ahmed Ibrahim (see `NOTICE`). Under
Section 5 of that license, any contribution you intentionally submit is
provided under the same license, unless you state otherwise in writing. You
keep the copyright in your contribution; it is not transferred to the
project owner unless you sign a separate written agreement. Add the line
`// SPDX-License-Identifier: Apache-2.0` at the top of new source files.

## Authorship

Commits must carry the real identity of the human contributor who submits
them. That contributor is responsible for the whole contribution, including
any part produced with software tools. Tools are not listed as authors,
co-authors or copyright holders.

## Before opening a pull request

```sh
gofmt -l .                       # must print nothing
go vet ./... && go vet -tags purego ./...
go test ./... && go test -tags purego ./...
go test -race ./...
(cd keccak && go generate) && git diff --exit-code
python3 -I scripts/verify_independent.py ./sila-keccak256   # pip install pycryptodome
```

CI runs the same checks. Pull requests are merged only with the project
owner's approval.

## Reporting security issues

See `SECURITY.md`. Do not report vulnerabilities in public issues.

# SILA secp256k1 — internal security review (development)

Date: 2026-11-09 (updated after the parity and optimization rounds).
**This is a review by the implementation team, not an independent
audit.** It records what was checked, the evidence, and the risks that
remain.

## 1. Scope

At the head of `dev/secp256k1-v0.1`:
- `secp256k1/`: field and scalar arithmetic, group law, constant-time
  scalar multiplication, private keys, RFC 6979 signing (deterministic and
  hedged), verification, public-key recovery, SEC 1 and signature codecs,
  and the variable-time public-input path (`vartime.go`);
- `txsig/`: transaction-layer value rules and recovery-value encodings;
- `account/`: 20-byte address derivation.

## 2. Independence

The SILA module has no third-party dependencies and works offline; it does
not connect to, or depend on, any blockchain network. Production code
imports only the Go standard library and SILA packages, and names no
external project (`TestIndependentProductionCode`). External
implementations (libsecp256k1, decred, golang.org/x/crypto/sha3) are used
only as test oracles in the separate module `benchmarks/reference-compare`;
none of them belongs to another blockchain's node software (until
2026-11-29 the module also used go-ethereum v1.17.10, removed by owner
decision). No code was copied from them; the GLV and
curve constants are mathematical facts derived and checked independently
with `math/big` in tests.

`scripts/check_independence.sh` (CI job "SILA independence") checks, on
every change: no requirements in `go.mod`; a transitive production
dependency graph of only SILA and standard-library packages; an offline
build and test run (no module proxy, cgo disabled); and a probe binary
linking `secp256k1`, `txsig`, `account` and `keccak` whose build metadata
records no other module and whose strings contain no foreign project or
network name. Protocol semantics are not imported either: the library sets
no default network, chain identifier, transaction type or domain, and the
open protocol items are BLOCKERs in the contract (§7).

## 3. Secret-handling design

| Secret | Where | Protection |
|---|---|---|
| Private key d | `PrivateKey.d1`, `PrivateKey.d2` | Stored as random shares d = d1 + d2 (HMAC-derived mask, S-8/S-9); range check by comparisons; d·G and serialization use only the shares (additions rebuild d); every signature re-randomises them locally, d = (d1 + t) + (d2 − t) with a fresh t, before r·d1 and r·d2 (S-12); constant time; no `math/big`. |
| Nonce k | inside `sign` | RFC 6979 on stack buffers; the candidate is checked by comparisons and split into shares k1 + k2 (no multiplication on k); k·G by the blinded constant-time base table on the shares; the inversion processes k1·ρ + k2·ρ; k⁻¹ is never formed; shares overwritten after use. The share mask, ρ and the fallback blinding are derived from the RFC 6979 key K **and 32 fresh random bytes per signature** (S-13), so repeated signatures over the same key and digest use different masks; if the random source fails they fall back to K-derived values (repeated for a repeated key and digest). |
| Extra entropy (hedged API) | `SignWithExtraEntropy`, `SignHedged` | Copied into the stack HMAC input, cleared after use. |
| HMAC state (K, V) | `rfc6979` value on the stack | Fixed-size stack arrays, cleared. Sign makes 0 heap allocations (`TestSignDoesNotAllocate`, `TestSignHedged`). |

Constant-time techniques:
- Limb arithmetic uses only `math/bits` Add64/Sub64/Mul64 and masks.
  Branches depend only on public constants (loop bounds, the bits of p − 2,
  (p + 1)/4 and n − 2).
- Complete projective formulas (Renes–Costello–Batina 2016, Alg. 7, 8, 9).
  The mixed addition (Alg. 8) requires an affine operand that is not the
  identity; base-table entries never are, and a zero digit discards the
  sum with a constant-time select.
- Signed radix-32 digits (Booth recoding), computed with masks; every
  table lookup scans all 16 entries; the sign is applied with a
  constant-time negation and select.
- Processor support: on arm64, Arm guarantees data-independent timing of
  multiplications and other instructions only while PSTATE.DIT is set.
  With Go ≥ 1.24, `Sign`, the hedged variants and `PrivateKey.PublicKey`
  run their secret-dependent work inside
  `crypto/subtle.WithDataIndependentTiming`, which sets DIT on processors
  with FEAT_DIT (no effect elsewhere; Go 1.23 builds run without it).
- amd64 assembly (`field_amd64.s`): field and scalar (Montgomery)
  multiplication and squaring with MULX/ADCX/ADOX (when CPUID reports
  BMI2 + ADX) or MULQ, and the SSE2 scan of the fixed-base table. Straight
  line, no data-dependent address; the only branch is the CPU dispatch on
  the start-up constant `useADX`.
- arm64 assembly (`field_arm64.s`): field and scalar (Montgomery)
  multiplication and squaring (MUL, UMULH, ADD/ADDS/ADCS/ADC,
  SUBS/SBCS, CSEL; no CPU dispatch) and the NEON scan of the fixed-base
  table. Straight line, every memory access at a fixed offset from an
  argument pointer; enforced by a source allow-list
  (`TestArm64AsmSourceIsStraightLine`) and by a check of the compiled
  code (`TestCompiledArm64AsmIsStraightLine`); results are compared with
  the Go code under QEMU, including the rare final-reduction cases
  (`field_boundary_test.go`). These instructions are on Arm's DIT list.
  Other architectures and `-tags purego` use the Go code.
- Scalar and field inversions (the blinded k·ρ, the Z of k·G, the
  affine conversion of PublicKey): constant-time divstep algorithm
  (Bernstein–Yang) in its half-delta form, always 10 × 59 = 590 divsteps
  (the bound for 256-bit inputs; 10 × 62 = 620 before 2026-11-29; the
  updates use signed 62-bit limbs since then),
  mask-only steps. The bound relied on is 590 divsteps for 256-bit
  inputs, the convex-hull bound computed for this variant
  (safegcd-bounds analysis; libsecp256k1's modinv64 runs exactly 590
  constant-time divsteps on it); `TestDivstepsBound` checks it on random
  and structured inputs (observed maximum 532). Earlier revisions ran the
  original delta = 1 form for 744 divsteps (bound 741, Theorem 11.2 of
  the paper). If the 590 bound were wrong for some input, the effect
  would be a wrong inverse, not a timing difference; every inverse used
  by Sign is covered by the RFC 6979 / Wycheproof / differential vectors.
- The variable-time code (Jacobian formulas with explicit special cases,
  GLV split, wNAF, the variable-time divstep inversion, effective-affine
  tables, the halved doubling) is confined to the `vartime*.go` files and
  is reachable only from Verify and RecoverPublicKey, whose inputs are all
  public.

Enforced by tests:
- `TestNoVariableTimeImports`: import allow-list; `math/big` is not on it.
- `TestVariableTimeHelpersOnlyOnPublicPaths`: AST check that every
  function defined in a `vartime*.go` file is called only from Verify,
  RecoverPublicKey and other such functions.
- `TestCompiledConstantTimeFunctions` (run in CI): disassembles the
  compiled field, scalar and point functions and fails on any conditional
  branch other than the stack-growth prologue; a negative control shows
  the detector finds the branches of a variable-time function. Passes for
  amd64, arm64, 386, ppc64le and riscv64 machine code, with Go 1.23 and
  1.25. `TestCompiledLoopsAreCounterBound` lists the branches of the
  functions with loops (counter and public-index tests) for review;
  `TestCompiledInversionLoopsAreCounters` allows in the constant-time
  inversion only the listed counter loops (INCQ R in the loop body,
  CMPQ R, $N with the expected N, backward JL) and the stack check; a
  negative control with a data test must fail, and a deliberately added
  `if delta == 2` branch in `divsteps62` was rejected (Codex P2 on
  780521d).
- Assembly: `TestFieldAsmSourceIsStraightLine` (instruction allow-list,
  no indexed address, the dispatch as the only conditional jump),
  `TestCompiledFieldAsmIsStraightLine` (GNU objdump of the binary, which
  decodes MULX/ADCX/ADOX: no jump in any implementation, one in each
  dispatch stub), and differential tests of both implementations against
  the Go code (`TestFieldAsmMatchesGo`, `TestScalarAsmMatchesGo`,
  `TestLookupAffineSSE2MatchesGo`).

## 4. Findings during development (all fixed)

| # | Finding | Fix | Regression evidence |
|---|---|---|---|
| S-1 | The initial package used variable-time `math/big` | Constant-time limb arithmetic | `TestNoVariableTimeImports` |
| S-2 | `crypto/hmac` leaves key-derived K and V in unreachable heap memory | Stack HMAC-SHA-256, cleared after use | `TestHMACSHA256MatchesStandardLibrary`, `TestSignDoesNotAllocate` |
| S-3 | The nonce-generator state escaped to the heap | Value type on the stack | 0 allocs/op in Sign |
| S-4 | An unchecked assumption about digests ≥ n | Measured; documented in the contract | `TestSecp256k1DigestAboveOrder` |
| S-5 | High-S handling was one rule for all contexts; raw recovery must accept high-S, transactions must not | Strict and recovery-compatible parsers; `txsig` rules; `Verify` stays strict | `TestHighSContexts`, `TestParityRawRecovery`, `TestParityValidateSignatureValues` |
| S-6 | Branch-free source does not guarantee branch-free machine code | Compiled-code check in CI on five architectures | `TestCompiledConstantTimeFunctions` |
| S-20 | Review finding (Codex P1, on 086aa98, reproduced independently): the S-15 randomiser λ randomises only the accumulator; the affine table point selected for each digit enters `addMixed`'s field multiplications unchanged (q.x, q.y, q.x + q.y). With the process-wide b, a repeated key and digest (deterministic Sign; also repeated PublicKey calls) selected identical points in all 104 of 104 lookups, which permits trace averaging, and the shared b kept the cross-message correlation of S-15 (prerequisite: operand-dependent multiplier timing without DIT/DOIT; operand reuse shown, no physical exploit). The S-15 claim "every field multiplication takes freshly randomised coordinates" held for one operand only | The process-wide blinding and `RefreshBlinding` are removed. Every k·G uses a fresh secret t (HMAC of the RFC 6979 key K or of d with the fresh bytes; label 'B' in Sign, 'P' in PublicKey): Sign computes (k + t)·G − T and (k − t)·G + T with T = t·G (`scalarBaseMultSharesPair`; a fault in the shared T moves the two results in opposite directions, so the S-18 comparison still detects it); PublicKey computes (d + t)·G − t·G. The selected points now depend on the digits of k ± t and t. Owner decision (2026-11-29): fix rather than accept. Cost: Sign one more fixed-base multiplication (about +33 %), PublicKey one more (about +75 %); Verify and Recover unchanged. If the random source fails, t falls back to a value derived from K or d (secret, but repeated for a repeated key and digest, as the other masks; §6.2) | `TestBaseMultOperandsFreshPerCall` (both multiplication operands: the selected points of k + t, k − t and t differ between calls with a repeated nonce; AST check that Sign and PublicKey derive t from the fresh bytes and that the pair makes three fixed-base multiplications), `TestBaseMultPairFaultInSharedPoint`, `TestBlindedBaseMultMatchesPlain` (pair and single form, t = 0 and c1 + c2 + t = 0), `TestKeyReconstructionHasNoMultiplication` (also `scalarBaseMultSharesPair`), compiled-code checks on five architectures. Re-measured with an instrumented copy: 7 of 208 selected points equal between two Signs (chance level), 2 of 104 for PublicKey |
| S-19 | Review finding (Codex P2, on dc01687): after the S-18 point checks, the conversion of the x coordinate to r was unchecked; flipping a bit of x after the checks released a faulty signature that, with a correct one over the same digest, recovered the key | Sign checks that r (plus n when x ≥ n) times Z2 equals X2 of the second, independent computation of k·G (one field multiplication) before s is computed; the remaining undetected fault locations are listed in residual risk 5 | `TestFaultChecks` (a flipped bit of r, a wrong overflow bit, and the x ≥ n case with a synthetic point; the AST check requires the call — removing it fails) |
| S-18 | Review finding (Codex P1, on 633898b): the S-17 on-curve check misses faults that give a wrong point on the curve — skipping the final addition of −b·G yields (k + b)·G, which passed the check, and the faulty signature together with a correct one over the same digest recovered the key | Sign computes k·G twice with independent projective randomisers (labels 'Z' and 'Y', fresh per signature) and compares the results projectively in constant time; on a mismatch, or a point off the curve, it panics and releases no signature. Owner decision (2026-11-11): full check in Sign, at the cost of one more fixed-base multiplication per signature | `TestFaultChecks` (a wrong on-curve point is detected; the same point in another representation passes; an AST check that signWithNonce calls both checks — removing either fails it), `TestSignFreshMasks` ('Y') |
| S-17 | Independent adversarial review (Claude, threat model below, on e9f37bc): no fault detection on the signing path — a fault in k·G during deterministic signing gives a faulty signature that, with a correct one over the same digest, can expose the key; PublicKey accepted an off-curve computed point as valid | Sign checks that R = k·G is on the curve before taking r and panics otherwise (fail-stop: no signature is released); `publicKeyFromPoint` rejects off-curve points. Cost about 50 ns. Faults in the scalar computation of s remain undetected (residual risk 5) | `TestFaultChecks` (injected faults: wrong or bit-flipped coordinate, zero point; an AST check that signWithNonce calls the check — removing the call fails it) |
| S-16 | Review findings (Codex P2 ×2, on 30ee539) on the timing harness: (a) the timed Sign/PublicKey read the key through a pointer to one of three per-class allocations, so the key's address and cache placement were correlated with the class, and counterbalancing cannot cancel that; (b) the detector compared only cropped samples (50/75/90 %), so a leak confined to the slowest observations of one class is removed by every crop (a synthetic 5 % tail gives raw t ≈ 23, cropped t = 0) | (a) the selected key is copied (untimed) into one fixed PrivateKey before every sample, shares unchanged; (b) the uncropped comparison is included in the maximum | (a) `TestConstantTimeStatistical`; (b) negative control `TestTimingDetectorTailLeak` |
| S-15 | Review finding (Codex P1, on 30ee539): the fixed-base multiplication of Sign received k + b with the process-wide blinding b: for a repeated key and digest the same value was converted out of Montgomery form (a multiplication taking it as operand) and drove identical point arithmetic in every call; across messages the shared b would let inferred k_i + b values be combined with the public ECDSA equations to recover the key (operand inference on hardware without DIT/DOIT is the prerequisite, not demonstrated) | The sum c1 + c2 + b is formed from canonical shares with modular additions only and consumed by `scalarBaseMultCanonical`, which extracts digits with shifts and masks (no multiplication takes it); the accumulator starts at (0 : λ : 0) with λ fresh per call (Sign: HMAC of K and the fresh bytes, label 'Z'; PublicKey: of the key and fresh bytes), so the accumulator operand of every field multiplication of k·G is freshly randomised, also for a repeated nonce (the selected table operand was not: S-20). b itself then changed only with `RefreshBlinding`; S-20 replaced it with a fresh blinding per call | `TestBlindedBaseMultMatchesPlain` (equal points, different projective coordinates for different λ), `TestKeyReconstructionHasNoMultiplication` (now also `scalarBaseMultShares`, `scalarBaseMultCanonical`), `TestSignFreshMasks` ('Z' depends on the fresh bytes), compiled-code loop check extended to `scalarBaseMultCanonical` |
| S-14 | Review finding (Codex P1, on 8aec3bc): before the per-signature re-randomisation, Sign rebuilt d for RFC 6979 with `dBytes → canonicalD → fromMont`, multiplying both fixed stored shares on every signature (also in `Bytes`) | The key also keeps its shares in canonical form (c1 + c2 = d); d is rebuilt by a modular addition only, so no stored share is a multiplication operand on that path | `TestKeyReconstructionHasNoMultiplication` (AST check + share consistency; a reintroduced `canonical()` call fails it) |
| S-13 | Review finding (Codex P1, on 8973b50): the nonce share mask, ρ and the fallback blinding were derived from the RFC 6979 key K alone, so they repeated exactly for a repeated key and digest | 32 fresh random bytes per signature mixed into these derivations (no allocation with Go ≥ 1.24; one allocation per signature on Go 1.23, whose crypto/rand.Read takes the buffer through an interface); signature unchanged; fallback to K-derived masks if the source fails (documented) | `TestSignFreshMasks` |
| S-12 | Review finding (Codex P1, on 8973b50): the stored key shares were fixed for the key's lifetime, so r·d1 and r·d2 took the same shares in every signature; the timing harness re-masked the key before every sample, hiding this pattern | Per-signature local re-randomisation d = (d1 + t) + (d2 − t), stored key unchanged; the harness now reuses each parsed key for all its samples | `TestSignFreshMasks`, `TestConstantTimeStatistical` |
| S-11 | The compiled-code branch detector recognised on amd64 only JNE/JGE/JLE: go tool objdump prints Intel names (JE, JA, JB, JL, JG, JS, ...) that the pattern missed | Pattern extended to both naming styles (a50cbda); the re-run found no conditional branch in any listed constant-time function | `TestCompiledConstantTimeFunctions` |
| S-10 | Review findings (Codex, two P1; fixed in ce336ed and e872dfd, re-reviewed on e872dfd with no findings) — first, on 541fc86: the nonce still entered three multiplications unmasked — its Montgomery conversion in the RFC 6979 step, k·ρ in the blinded inversion, and the final multiplication by the reconstructed k⁻¹ — so the earlier claim "no multiplication takes k" was wrong | The nonce is created as shares k = k1 + k2 in the canonical domain (range check by comparison only); k·G = ((k1 + b) + k2)·G; s = (k1·ρ + k2·ρ)⁻¹ · (ρ·z + (r·d1)·ρ + (r·d2)·ρ). Follow-up finding on ce336ed (P1): the first version recombined z + r·d (an affine encoding of d) before multiplying by ρ; the numerator now stays in shares until after the multiplication. Neither k, k⁻¹, d nor z + r·d is ever a multiplication operand | `TestBlindedInverseMatchesPlain` (masked inverse), all parity tests byte-identical |
| S-9 | Randomness failure paths: unbounded loop on a broken source; a zero source left the key unmasked; one failure disabled the process-wide blinding | Bounded draws; HMAC-derived key mask; retry instead of `sync.Once` (the process-wide blinding and its bounded draws were later removed by S-20) | `TestBlindingWithoutRandomness` |
| S-8 | Value-dependent timing for extreme secrets on shared runners (inversion, k·G) | Blinded fixed-base multiplication; private key and nonce as random shares; inversion and numerator on shares (with S-10); corrected and counterbalanced timing harness | `TestBlinded*`, `TestPrivateKeyShares`, `TestConstantTimeStatistical` (§6.1); **mitigated — not closed** |
| S-7 | During the optimization round, one timing session showed \|t\| = 5.5 for k·G | Re-measured with 5× more samples and a random-vs-random control: \|t\| did not grow, and the control reached the same level (see §6) | `TestConstantTimeStatistical` (control class) |

## 5. Correctness evidence

The full matrix (case → reference → test → result) is in
[`SECP256K1-PARITY.md`](SECP256K1-PARITY.md). In addition:

| Check | Result |
|---|---|
| Field and scalar operations vs `math/big` (edge values and random), the fused field multiplication and squaring, the unrolled Montgomery reduction, both inversion chains | identical |
| Group law vs an affine textbook reference; mixed vs complete addition; Jacobian formulas incl. P = Q, P = −Q, identity, Z ≠ 1 | identical |
| GLV constants (λ, β, lattice, rounding constants) vs `math/big`; 3000 scalar splits recombine and stay below 2^128 | pass |
| Variable-time combination vs the constant-time multiplications, incl. results equal to the identity | identical |
| Fuzzing | 4 targets: public-key round trip; parse + verify + recover; sign → verify → recover; 64-byte y-parity form |
| Architectures | amd64 and arm64 (Go 1.23 and 1.25, with `-race`); 386; s390x (big-endian), ppc64le and riscv64 under QEMU; loong64 build |

## 6. Timing evidence

`timing_test.go` (opt-in, `SILA_TIMING_TEST=1`) runs a dudect-style Welch
t-test between tiny secrets (1..255) and random secrets, interleaved, on
one pinned core, three repetitions per check; it fails only if every
repetition exceeds |t| = 4.5. A control compares two random classes.
Reference VM, after the optimization round:

| Operation | 20,000 samples (3 sessions × 3 runs) | 100,000 samples (2 sessions × 3 runs) |
|---|---|---|
| k·G | 1.69 – 5.50 | 0.38 – 3.53 |
| control (random vs random k·G) | — | 0.71 – 3.96 |
| k·P (generic) | 0.48 – 3.92 | 1.11 – 3.17 |
| scalar inverse | 0.87 – 2.82 | 0.93 – 2.96 |
| Sign (end to end) | 0.41 – 4.15 | 1.56 – 3.81 |

A real data-dependent difference grows with the number of samples (×√5 ≈
2.2 here); these values did not, and the random-vs-random control reached
the same level. **No leak was detected above the noise of this shared VM.**
This cannot rule out smaller leaks or micro-architectural channels
(cache, port contention) that wall-clock timing does not show.

### 6.1 Finding S-8 — value-dependent timing on shared runners

**Status: Mitigated — Not Closed** (not approved for production; see "Closure" below).

**What was observed (05622d6).** On shared GitHub runners (no FEAT_DIT),
scalar inversion (amd64, t +9.25..+56.99) and k·G (arm64, t −6.8..−12.4)
were consistently slower/faster for tiny secrets (1..255, whose Montgomery
form k·(2^256 mod n) has zero high limbs) than for random ones.

**Root-cause analysis.**
1. *Code and compiled code:* no secret-dependent branch or memory access
   (the compiled-code check passes on amd64, arm64, 386, ppc64le,
   riscv64). The functions execute the same instruction stream for every
   input.
2. *Measurement artefact (proven and fixed):* the timing harness copied the
   secret from its class's array inside the timed region, so the memory
   placement of each class entered the timing. On one amd64 runner this
   made two **random** classes differ consistently (copy-only control
   t = 44..122; blinded-inverse control ≈ +5.5 in every run). Since
   1a6e7ca the secret is loaded outside the timed region.
3. *Processor behaviour (reproduced with the corrected harness):* the raw,
   unblinded inversion still shows consistent same-sign differences for
   tiny secrets on some runner instances while the per-operation controls
   do not: amd64 t = +46.03, +37.79, +19.98, +34.28, +42.38 (control
   −6.69..+0.28); arm64 t = +22.01, +3.45, +1.03, +0.65, +11.45 (control
   −0.21..+2.93); another amd64 instance −1.29..−4.55. With identical
   instruction streams, the remaining explanation is value-dependent
   timing in the processor (data-dependent instruction latency or
   power/frequency effects), which neither x86 without DOIT nor Arm without
   DIT rules out. The exact micro-architectural mechanism was not
   identified; it varies between runner instances.

**Fix (724ef8e blinding, f4ff94b key shares, 541fc86 randomness failures
(S-9), ce336ed and e872dfd nonce and numerator shares (S-10)).** Make every
value that reaches a multiplication statistically independent of the
secret, whatever the processor does:
- nonce: created as shares k = k1 + k2 (S-10); s = (k1·ρ + k2·ρ)⁻¹ ·
  (ρ·z + (r·d1)·ρ + (r·d2)·ρ) with a per-signature secret ρ derived from the RFC 6979
  key K (domain-separated HMAC; the candidate sequence is unchanged), so
  neither k nor k⁻¹ is a multiplication operand;
- k·G and d·G: (k + t)·G − t·G with a secret t that is fresh for every
  call (S-20; Sign: (k + t)·G − T and (k − t)·G + T with T = t·G for the
  fault check); the sums are formed from canonical shares by additions and
  never multiplied, the selected table points follow the digits of k ± t
  and t, and the fixed-base multiplications start from a fresh projective
  randomiser λ per call (S-15), so neither operand of their field
  multiplications repeats for a repeated nonce;
- private key: stored as random shares d = d1 + d2; r·d = r·d1 + r·d2, and
  int2octets(d) and the public key are rebuilt by additions only, so d is
  never a multiplication operand;
- unchanged results: signatures stay byte-identical to deterministic
  RFC 6979 (all parity tests), 0 allocations; Sign +3 µs.

**Method.** Corrected harness (secret loaded outside the timed region
since 1a6e7ca; class order counterbalanced since e54f799); 100k samples ×
5 runs per job; a production path fails when all 5 runs exceed |t| = 4.5
with the same sign.

**Intermediate code (superseded; 1a6e7ca, a re-run, f4ff94b — before the
nonce shares of S-10): 10 jobs** on shared GitHub runners (5 amd64,
5 arm64):

| Path | Jobs meeting the failure criterion | Notes |
|---|---|---|
| raw inversion (diagnostic, unblinded) | 1 of 10 by the criterion; 3 of 10 with all 5 runs on one side | clean-control cases: amd64 +19.98..+46.03, arm64 +0.65..+22.01 |
| blinded inversion (then: (k·ρ)⁻¹·ρ) | 0 of 10 | |
| blinded k·G | 0 of 10 | two arm64 jobs had all-positive t (0.84..11.67), below the criterion |
| Sign | 0 of 10 | one pre-masking amd64 job had all-negative t (−1.62..−6.09) |
| PublicKey | 0 of 10 | one arm64 job all-positive (1.39..9.17) with a control of the same size (−6.16..8.66) |

The random-vs-random controls themselves reach |t| = 10–120 and sometimes
keep one sign over 5 runs (e.g. +1.78..+4.75), so these runners cannot
resolve effects below roughly |t| ≈ 10.

**Final code: 12 jobs.** e54f799 (6 jobs) and 4ec9ea3 (documentation
only, same code; 6 jobs): per commit 2 amd64, 2 Linux arm64 (no DIT) and
2 macOS arm64 (Apple Silicon, FEAT_DIT enabled by Sign and PublicKey).
All production paths (masked inverse, masked k·G, Sign, PublicKey) passed in
all 12 jobs. On e54f799, below the criterion, one amd64 job showed PublicKey with five
positive values (+0.35..+5.70) and Sign 4 of 5 positive, while its
controls had mixed signs; the macOS (DIT) jobs showed no same-sign series.
Counterbalancing removed a positional bias of the harness that had made a
test and its control fail together on one amd64 runner (masked k·G
+4.66..+16.80, control +2.84..+9.37 on ce336ed).

**Closure.** S-8 is mitigated by construction (the secret never reaches a
multiplication unmasked) and the production paths pass on shared runners,
but it is **not closed**: (a) the shared runners are too noisy to give
strong repeated evidence (controls reach |t| = 20–120 in some runs); (b) no
dedicated, quiet amd64 and arm64 hardware with DIT/DOIT was available;
(c) no independent human audit of the countermeasures. Required to close:
the dedicated-hardware measurements and the audit of §6.3, following
[`SECP256K1-DEDICATED-TIMING.md`](SECP256K1-DEDICATED-TIMING.md).

### 6.2 Behaviour without (or with broken) randomness — finding S-9

Audit of every path that reads randomness in the blinding and masking
code (the RFC 6979 output never depends on randomness):

| Situation | Before | Now |
|---|---|---|
| crypto/rand fails (Go 1.23 returns an error; Go ≥ 1.24 crashes the program instead, fail-closed) | per-call blinding derived from the secret (safe), but a failure at first use disabled the process-wide blinding for the life of the process (`sync.Once`) | the fresh bytes are zero: every mask and the k·G blinding t are derived from K or d alone (secret, but repeated for a repeated key and digest); there is no process-wide state (S-20) |
| a source returns only zeros (no error) to `RefreshBlinding` | **endless loop** (rejection sampling without bound) | `RefreshBlinding` removed (S-20); no rejection sampling remains on the random source |
| a source returns zeros to the key mask | **key stored unmasked** (d1 = 0) | mask = HMAC-SHA-256(key = d, label ‖ random) — pseudo-random and secret even with no or predictable randomness |
| any failure | never an unblinded or unmasked computation; results unchanged | covered by `TestBlindingWithoutRandomness`, `TestSignFreshMasks` |

`SignHedged` with a failing reader returns the reader's error (it never
signs without its extra entropy).

### 6.3 What closing S-8 still requires (not available here)

| Test | Why it is needed | Status |
|---|---|---|
| ≥ 1,000,000 samples × 10 runs per path on a dedicated amd64 machine (fixed frequency, no turbo, isolated core) | shared runners' controls reach \|t\| = 10–120 | **external blocker** (no hardware here); procedure: [`SECP256K1-DEDICATED-TIMING.md`](SECP256K1-DEDICATED-TIMING.md) |
| the same on a dedicated arm64 machine with FEAT_DIT (and one without) | Arm guarantees data-independent timing only under DIT | **not available**; partial: CI job on macOS arm64 (Apple Silicon, FEAT_DIT) |
| x86 with DOIT enabled (Intel `IA32_UARCH_MISC_CTL`, AMD equivalent) | the x86 counterpart of DIT; needs kernel/BIOS support | **not available** |
| power / electromagnetic analysis | timing tests cannot see these channels | **not available** (lab equipment) |
| independent human audit of the blinding and masking code, the amd64 assembly (`field_amd64.s`) and the constant-time inversion (`inv_ct.go`) | the reviews so far are internal and automated | **external blocker**; requested from the owner |

Closure criterion per machine (also in the script): for every production
path, no set of 10 runs has \|t\| > 4.5 with one sign in all runs, and the
random-vs-random controls stay below 4.5 in at least 9 of 10 runs.

## 7. Residual risks (must be resolved or accepted before production)

0. **Timing finding S-8 — mitigated, not closed** (§6.1, §6.3): processor
   value-dependent timing on shared runners; blinding and key masking are
   in place; closing needs the dedicated-hardware measurements of §6.3 and
   an independent audit.
1. **No independent audit** of the arithmetic, the formulas, the GLV code
   or the constant-time claims.
2. **Timing evidence is limited** to a shared VM. Needed: millions of
   samples on dedicated, quiet hardware for each target CPU (amd64 and
   arm64 at least), with frequency scaling disabled.
3. **Compiler dependence:** Go gives no constant-time guarantee. The
   compiled-code check covers the listed functions for the Go versions in
   CI; it must be re-run (it is, in CI) for every Go release used in
   production, and it does not check functions with loops beyond listing
   their branches.
4. **Memory hygiene is best-effort:** `PrivateKey.Zero`, cleared stack
   buffers and zero-allocation signing reduce exposure, but Go may copy
   stack frames (stack growth), and callers' copies of key bytes are
   outside the package's control.
5. **Fault attacks:** deterministic signing is exposed to fault injection
   (a glitch during signing can leak the key from two signatures over the
   same digest). Since S-17/S-18, Sign computes k·G twice with
   independent randomisers and stops (panics, no signature) if the
   results differ or are off the curve, then checks that r (plus n on
   overflow) is the x coordinate of the second computation (S-19), and
   PublicKey rejects an off-curve result. A single transient fault in k·G
   or in the coordinate-to-r conversion is therefore detected. Not
   detected (the protection boundary): a fault in the scalar computation
   of s, in the final encoding of r and s after the checks, or an
   identical fault in both computations of k·G (a full verification of
   the signature would cost about +30 µs more). `SignHedged` mitigates the
   differential attack (a fresh nonce per call); using it is the
   caller's or the protocol's decision.
6. **Protocol integration is not specified** (contract §7): the transaction
   encoding, chain identifier, domain separation and address text format.
   The library defines none of them.
7. **Performance:** against libsecp256k1 (C), at `3561401` SILA is
   faster in Sign, Verify and Recover on the GitHub arm64 (Neoverse-N2)
   and AMD EPYC runners, but the amd64 result depends on the CPU (on an
   Intel Xeon runner libsecp256k1 was faster on Sign and Recover at
   `2e26a3b`); see `SECP256K1-PERFORMANCE.md`. Node-level throughput must
   be sized on the measured numbers for the target CPU.
8. **Assembly review surface:** the amd64 and arm64 field/scalar/table
   assembly is new (2026-11-11) and covered only by the automated checks
   above and AI code review; it is part of the independent audit (§6.3).
   The x86 timing guarantee for MULX/ADCX/ADOX/MULQ holds under DOIT, the
   Arm one under DIT (dedicated measurements not available here).
9. **Blinding of k·G:** fresh per call since S-20 (no process-wide value);
   the cost is one more fixed-base multiplication in Sign and in
   PublicKey.
10. **Randomness failure:** if the random source fails, Sign keeps working
   with K-derived masks and k·G blinding (S-13, S-20), which repeat for a
   repeated key and digest.

## 8. Independent adversarial AI review record (Gate B, Issue #4)

- **Reviewer and method:** Claude (an AI model, not a human auditor), a
  pass separate from the Codex reviews, with its own threat model: an
  attacker who (a) observes operand-dependent timing of multiplications
  on hardware without DIT/DOIT, (b) can repeat Sign over the same key and
  digest and average, (c) controls or breaks the random source, (d) runs
  concurrent API calls, (e) can inject transient computation faults, and
  (f) exploits gaps in the test and timing tooling. Each claim was
  checked against the code and an executable test, and mutations
  (removing a check or reintroducing a multiplication) were used to
  confirm the tests fail.
- **Reviewed SHA:** `e9f37bc` (code), with the fixes below on top.
- **Findings:** S-17 (fault detection, fixed with a regression test;
  completed by S-18 and S-19 after Codex showed an on-curve fault and an
  unchecked coordinate-to-r path). No
  new finding on: nonce and key shares (S-10, S-12, S-14, S-15 tests),
  HMAC mask derivations and their dependence on fresh bytes (S-13, 'Z'),
  entropy failure and fallback (`TestBlindingWithoutRandomness`,
  `TestSignFreshMasks`), concurrency (`TestSigningIsConcurrent`, under
  `-race`; before S-20 with `RefreshBlinding`),
  key zeroisation (`TestPrivateKeyValidation`,
  `TestKeyReconstructionHasNoMultiplication`), signature parity (RFC 6979,
  Wycheproof, differential tests), compiled code on two Go versions and
  several architectures (CI), and the timing detector (S-16).
- **Limits:** AI review is not a formal security certification and is not
  a human audit. It does not show that no side channel exists; the
  dedicated-hardware measurements of Gate A (§6.3) remain required, and
  S-8 stays **Mitigated — Not Closed**. Go's runtime may copy secret
  values (stack growth, garbage collection) where `Zero` cannot reach
  them; faults in the scalar arithmetic of s are not detected (risk 5).

# SILA secp256k1 — dedicated-hardware timing procedure (finding S-8)

S-8 is **Mitigated — Not Closed** (`SECP256K1-SECURITY-REVIEW.md` §6). Closing
it needs the measurements below on machines that SILA controls; shared CI
runners are too noisy (their random-vs-random controls reach |t| = 10–120).
This file tells the person running them what to prepare, what to run and how
to read the result.

## 1. Machines

Run on at least these two; more models give stronger evidence.

| Architecture | Requirement | Why |
|---|---|---|
| amd64 | dedicated machine (bare metal, no other tenants); Intel or AMD server/desktop CPU | the amd64 runner showed the raw inversion effect |
| arm64 | dedicated machine **with FEAT_DIT** (Armv8.4+, e.g. Neoverse N2/V2, Ampere One, Apple M-series) | Sign and PublicKey enable DIT on such CPUs (Go ≥ 1.24) |
| arm64 (optional) | a CPU **without** FEAT_DIT (e.g. Neoverse N1 / Ampere Altra) | shows the countermeasures work without DIT |
| x86 with DOIT (optional) | Intel with `IA32_UARCH_MISC_CTL` DOIT enabled by the OS (or the AMD equivalent) | the x86 counterpart of DIT |

Software: Go 1.25.x (the project's CI version; DIT is enabled only with
Go ≥ 1.24, and the script warns otherwise), the repository at the commit
being approved with a clean working tree, `taskset` (Linux).

## 2. Preparation (Linux)

1. Nothing else running (no desktop session, no other jobs).
2. Reserve a core: boot with `isolcpus=2 nohz_full=2 rcu_nocbs=2` (or pick
   another core and pass it to the script).
3. Run as root, so the script can fix the frequency: `performance`
   governor, turbo/boost off (it prints what it could and could not set).
4. Power: AC power, fixed cooling; note the CPU model and kernel.

On macOS (Apple Silicon): close other applications, connect power; the
script prints `FEAT_DIT` (1 = available).

## 3. Run

```sh
git checkout <commit to approve>
sudo ./scripts/timing_dedicated.sh 1000000 10 2   # samples, runs, CPU
```

About 1–3 hours per machine. Keep the complete output, for example with
`| tee timing-<machine>.txt`. It starts with the commit SHA and whether the
working tree is clean (a modified tree does not identify an approved
commit), then the machine facts: date, CPU, Go version, FEAT_DIT, governor,
turbo, isolated CPUs.

The script measures only the production paths: masked inverse, masked k·G,
Sign and PublicKey. For each, it compares tiny secrets with random ones
(the test) and two random sets (the control), each counterbalanced in class
order, and prints one t value per run for two statistics computed from the
same samples:

```
Sign  [production] pooled t [ … 10 … ]; control t [ … 10 … ]; own-crop t [ … 10 … ]; own-crop ctl [ … 10 … ] (bound 4.5, 10 runs)
Sign  verdict: pass | FAIL | NOISY | INCONCLUSIVE | TRIAL
```

- **pooled**: both classes cropped at one threshold taken from their pooled
  samples (as dudect does). Its control (`control t`) decides NOISY.
- **own-crop**: each class cropped at its own percentile. It keeps a
  location shift intact, so it is the more sensitive leak detector, but its
  threshold is a random, class-specific quantity that Welch's variance
  ignores: on multimodal or tick-quantised timings it exceeds ±4.5 on
  identical classes with a random sign (both Vultr AMD runs of 2026-11-26
  were NOISY for this reason). Its control does not decide NOISY; it only
  blocks an own-crop **fail** (see below), and a note is logged when it has
  more than 1 of 10 values beyond ±4.5.

**Harness.** Within one measurement, the previous harness's class-specific elements are removed:
- the secrets and keys of both classes sit in **one array**, at slots drawn at random independently of the class, and are selected by index, with no branch on the class;
- one result buffer and one class-tag array are allocated before sampling, and every sample is written at its own position, whatever its class (the split by class happens after sampling), so there is no allocation, slice growth or class-specific result address while timing;
- which of the two counterbalanced orders is measured first is drawn at random in every run (`counterbalancedHalf`; the sign convention is the same in both orders).

What still depends on the class, outside the timed call, is the secret value, its random slot, and one entry of the slot table (`slot[2*(i%n)+class]`, adjacent to the other class's entry).

Reason: on AMD64 (Vultr run 4 and lab diagnostics 1–2, 2026-11-28), the previous harness showed a bias between two sets of random keys. It appeared in one measurement at a reproducible position of the sequence, with the same sign in every run, and the counterbalancing could not cancel it. The same keys measured in the other order stayed within the bound, so this was a harness effect, not a value dependence. Its exact mechanism was not identified, so these class-specific elements were removed. `TestTimingHarnessDetectsInjectedLeak` (both forced orders of `counterbalancedHalf`) and `TestInterleavedLoaderLayout` check that a secret-dependent timing is still found through this harness and that the layout is as described. In the lab, the harness detected an injected leak of about 1.5 % of the operation in 20 of 20 runs, the same as the previous harness.

The verdict applies the table below. The script runs in strict mode
(`SILA_TIMING_REQUIRE_QUIET=1`): a noisy control makes the command fail,
and a run below 1,000,000 samples × 10 runs is reported as TRIAL, which
does not count.

## 4. Reading the result

Per machine and per path:

| Outcome | Meaning |
|---|---|
| **Neither** test statistic (pooled, own-crop) has all 10 values beyond ±4.5 with one sign, **and** the pooled control is within ±4.5 in at least 9 of 10 runs | **pass** for that path on that machine |
| The **pooled** test has all 10 values beyond ±4.5 with one sign, or the **own-crop** test does and the own-crop control is within ±4.5 in at least 9 of 10 runs; the pooled control passes | **fail** — a secret-dependent timing difference; S-8 stays open and the result goes to the developers |
| The pooled control has more than 1 of 10 values beyond ±4.5 | **machine too noisy** — the run does not count; fix the preparation and repeat |
| A test statistic fails as above **and** the pooled control has more than 1 of 10 values beyond ±4.5 (the sign is not compared), **or** only the own-crop test fails and the own-crop control has more than 1 of 10 values beyond ±4.5 | INCONCLUSIVE: a measurement problem, not a verdict; repeat after preparation |

Why both statistics for **fail**: a fixed (pooled) threshold compresses a
shift, so on heavy-tailed or quantised timings the pooled statistic alone
misses leaks that the own-crop statistic finds. The own-crop artifact has a
random sign per run and reaches 10 of 10 runs with one sign with
probability about 2(q/2)^10 for a per-run excursion rate q, which is not
negligible on discrete timings (q ≈ 0.63 for a two-point distribution:
≈ 2e-5); requiring its own control to be quiet at the same time bounds an
own-crop false fail by 2.2e-8 per path over all q.

The command exits non-zero on a **fail** and, in the script's strict mode,
also on a **noisy** machine; check the verdict lines in either case.

S-8 can be closed when every production path passes on every required
machine (amd64, arm64 with DIT) **and** the owner-selected review (Gate B
of Issue #4, AI-based by the owner's decision, with its stated limits) of
the countermeasures (blinding, key and nonce shares with per-signature
fresh masks, randomness-failure paths, fault checks; `secp256k1/blinding.go`,
`privatekey.go`, `ecdsa.go`), the assembly (`field_amd64.s`,
`field_arm64.s`) and the constant-time inversion (`inv_ct.go`) has no
unresolved issue. Record the outputs in Issue #4 and in the security
review.

## 5. What this does not cover

Power and electromagnetic analysis (needs lab equipment) and cache-sharing
attacks across tenants are outside wall-clock timing tests; they stay
listed as external items in the security review (§6.3).

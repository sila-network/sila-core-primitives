// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package secp256k1

import (
	"math"
	"math/big"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// Statistical timing check in the style of "dudect" (Reparaz, Balasch,
// Verbauwhede, 2017): measure an operation for two classes of secret
// inputs, interleaved in random order, and compute Welch's t statistic on
// the cropped samples. |t| > 4.5 is the customary "leak detected" bound;
// here it must hold in every one of several repetitions.
//
// This is evidence, not proof: it can only detect leaks that show up in
// wall-clock time on the machine running it. It is opt-in
// (SILA_TIMING_TEST=1) because shared CI machines are too noisy.

func welchT(a, b []float64) float64 {
	mean := func(x []float64) float64 {
		s := 0.0
		for _, v := range x {
			s += v
		}
		return s / float64(len(x))
	}
	variance := func(x []float64, m float64) float64 {
		s := 0.0
		for _, v := range x {
			s += (v - m) * (v - m)
		}
		return s / float64(len(x)-1)
	}
	ma, mb := mean(a), mean(b)
	va, vb := variance(a, ma), variance(b, mb)
	return (ma - mb) / math.Sqrt(va/float64(len(a))+vb/float64(len(b)))
}

// crop removes the slowest samples (interrupts, preemption), as dudect does.
// keep >= 1 returns all samples.
func crop(x []float64, keep float64) []float64 {
	if keep >= 1 {
		return append([]float64(nil), x...)
	}
	s := append([]float64(nil), x...)
	sort.Float64s(s)
	limit := s[int(float64(len(s))*keep)]
	out := x[:0:0]
	for _, v := range x {
		if v <= limit {
			out = append(out, v)
		}
	}
	return out
}

// measureClassesBoth returns, from the SAME samples, the statistic with each
// class cropped at its own percentile (maxAbsWelch) and with one pooled
// threshold (maxAbsWelchPooled).
func measureClassesBoth(samples int, load func(class, i int), run func()) (own, pooled float64) {
	a, b := sampleClasses(samples, load, run)
	return maxAbsWelch(a, b), maxAbsWelchPooled(a, b)
}

// cropPooled keeps, in both classes, the samples at or below the
// keep-percentile of the two classes together (as dudect does). keep >= 1
// keeps everything.
func cropPooled(a, b []float64, keep float64) ([]float64, []float64) {
	if keep >= 1 {
		return append([]float64(nil), a...), append([]float64(nil), b...)
	}
	s := append(append([]float64(nil), a...), b...)
	sort.Float64s(s)
	limit := s[int(float64(len(s))*keep)]
	x, y := a[:0:0], b[:0:0]
	for _, v := range a {
		if v <= limit {
			x = append(x, v)
		}
	}
	for _, v := range b {
		if v <= limit {
			y = append(y, v)
		}
	}
	return x, y
}

// maxAbsWelchPooled is maxAbsWelch with one crop threshold for both classes.
//
// Why both statistics are used (secp256k1 S-8, Vultr runs 2026-11-26):
//   - Cropping each class at its own percentile (maxAbsWelch) keeps a
//     location shift intact, so it is the more sensitive leak detector, but
//     its threshold is a random, class-specific quantity that Welch's
//     variance ignores. With a multimodal or tick-quantised timing
//     distribution, identical classes then exceed |t| = 4.5 in a large share
//     of runs, with a RANDOM sign (TestTimingDetectorBimodalNull). That makes
//     random-vs-random controls look noisy although the machine is fine.
//   - One pooled threshold has no such artifact for identically distributed
//     classes, but a fixed threshold compresses a shift (at keep 0.5 a
//     normal keeps ~36 % of it), so on heavy-tailed or quantised timings
//     it alone misses leaks that maxAbsWelch finds
//     (TestTimingDetectorOwnOnlyLeak).
//
// Hence (s8Verdict): a leak (FAIL) is reported if EITHER statistic is beyond
// the bound in every run with one sign. The own-crop artifact has a random
// sign per run, so it gets there with probability about 2(q/2)^10 for a
// per-run excursion rate q, which is not negligible for discrete timings
// (q ~ 0.63 for a two-point distribution: ~2e-5). An own-crop FAIL therefore
// also needs the OWN-crop control quiet (at most 1 run in 10 beyond),
// otherwise the verdict is INCONCLUSIVE: the product is at most 2.2e-8 per
// path over all q. The machine is judged noisy on the POOLED control.
func maxAbsWelchPooled(a, b []float64) float64 {
	best := 0.0
	for _, keep := range []float64{0.5, 0.75, 0.9, 1} {
		tv := welchT(cropPooled(a, b, keep))
		if math.Abs(tv) > math.Abs(best) {
			best = tv
		}
	}
	return best
}

// s8Verdict applies docs/SECP256K1-DEDICATED-TIMING.md §4 to one production
// path. tsOwn/tsPooled are the test runs and csOwn/csPooled the
// random-vs-random control runs of the two statistics. Bound 4.5; a
// statistic "fails" when all its test runs are beyond the bound with one
// sign; a control is noisy with more than 1 run in 10 beyond the bound.
//   - pooled control noisy: NOISY, or INCONCLUSIVE if a statistic fails;
//   - pooled statistic fails: FAIL;
//   - own-crop statistic fails: FAIL if its own control is quiet, else
//     INCONCLUSIVE (the own-crop artifact, see maxAbsWelchPooled);
//   - otherwise TRIAL (strict mode, below 1,000,000 x 10) or pass.
//
// leak reports a FAIL or INCONCLUSIVE caused by a failing statistic.
func s8Verdict(tsOwn, tsPooled, csOwn, csPooled []float64, samples, reps int, strict bool) (verdict string, leak, noisy bool) {
	fails := func(ts []float64) bool { return minAbs(ts) > 4.5 && sameSigns(ts) }
	ownFail, pooledFail := fails(tsOwn), fails(tsPooled)
	noisy = countAbove(csPooled, 4.5) > reps/10
	ownNoisy := countAbove(csOwn, 4.5) > reps/10
	leak = ownFail || pooledFail
	switch {
	case leak && noisy:
		return "INCONCLUSIVE (test and control both beyond the bound; repeat after preparation)", true, true
	case noisy:
		return "NOISY (control beyond the bound; the result does not count)", false, true
	case pooledFail || (ownFail && !ownNoisy):
		return "FAIL (secret-dependent timing difference)", true, false
	case ownFail:
		return "INCONCLUSIVE (own-crop test and own-crop control both beyond the bound; repeat after preparation)", true, false
	case strict && (samples < 1000000 || reps < 10):
		return "TRIAL (below the required 1,000,000 samples x 10 runs; does not count)", false, false
	}
	return "pass", false, false
}

// maxAbsWelch returns the Welch t statistic with the largest magnitude
// over the cropping levels, including the uncropped samples (a leak that
// only affects the slowest observations of one class is removed by every
// crop; TestTimingDetectorTailLeak is the negative control).
func maxAbsWelch(a, b []float64) float64 {
	best := 0.0
	for _, keep := range []float64{0.5, 0.75, 0.9, 1} {
		tv := welchT(crop(a, keep), crop(b, keep))
		if math.Abs(tv) > math.Abs(best) {
			best = tv
		}
	}
	return best
}

func minAbs(ts []float64) float64 {
	m := math.Inf(1)
	for _, v := range ts {
		m = math.Min(m, math.Abs(v))
	}
	return m
}

// countAbove returns how many values exceed bound in magnitude.
func countAbove(ts []float64, bound float64) int {
	n := 0
	for _, v := range ts {
		if math.Abs(v) > bound {
			n++
		}
	}
	return n
}

func sameSigns(ts []float64) bool {
	for _, v := range ts {
		if (v > 0) != (ts[0] > 0) {
			return false
		}
	}
	return true
}

func fmtTs(ts []float64) string {
	out := "["
	for i, v := range ts {
		if i > 0 {
			out += " "
		}
		out += strconv.FormatFloat(v, 'f', 2, 64)
	}
	return out + "]"
}

// sampleClasses interleaves the two classes at random. For each sample,
// load (not timed) copies the class's secret into the fixed input
// variable, then run (timed) executes the operation on it. The loaders of
// TestConstantTimeStatistical (interleavedLoader) read both classes from
// one array through one code path; see there for what remains
// class-dependent.
func sampleClasses(samples int, load func(class, i int), run func()) (a, b []float64) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	// The result buffer and the class tags are allocated before sampling,
	// and each sample is written at its own position i, whatever its
	// class: no allocation, slice growth, branch on the class or
	// class-specific result address while sampling (AMD64 run 4 and lab
	// diagnostics 1-2, 2026-11-28). The split by class happens afterwards.
	res := make([]float64, samples)
	cls := make([]uint8, samples)
	for i := 0; i < samples; i++ {
		class := rng.Intn(2)
		load(class, i)
		start := time.Now()
		run()
		res[i] = float64(time.Since(start).Nanoseconds())
		cls[i] = uint8(class)
	}
	for i, d := range res {
		if cls[i] == 0 {
			a = append(a, d)
		} else {
			b = append(b, d)
		}
	}
	return a, b
}

// counterbalancedHalf measures one comparison in both class orders, with
// loaders xy (x is class 0) and yx (y is class 0), in the order (xy then
// yx), or (yx then xy) when swap is set, and returns the half differences
// (t(xy) - t(yx)) / 2 of both statistics. The sign convention is that of
// (x, y) in both orders: a real difference keeps its sign, a positional
// bias of the harness that is the same in both measurements cancels.
func counterbalancedHalf(samples int, xy, yx func(class, i int), run func(), swap bool) (own, pooled float64) {
	var o1, p1, o2, p2 float64
	if swap {
		o2, p2 = measureClassesBoth(samples, yx, run)
		o1, p1 = measureClassesBoth(samples, xy, run)
	} else {
		o1, p1 = measureClassesBoth(samples, xy, run)
		o2, p2 = measureClassesBoth(samples, yx, run)
	}
	return (o1 - o2) / 2, (p1 - p2) / 2
}

func interleavedLoader(x, y []scalar, kx, ky []PrivateKey, rng *rand.Rand, load func(*scalar, *PrivateKey)) func(class, i int) {
	n := len(x)
	vs := make([]scalar, 2*n)
	ks := make([]PrivateKey, 2*n)
	slot := make([]int, 2*n)
	perm := rng.Perm(2 * n)
	for i := 0; i < n; i++ {
		sx, sy := perm[2*i], perm[2*i+1]
		vs[sx], ks[sx] = x[i], kx[i]
		vs[sy], ks[sy] = y[i], ky[i]
		slot[2*i], slot[2*i+1] = sx, sy
	}
	return func(class, i int) {
		j := slot[2*(i%n)+class]
		load(&vs[j], &ks[j])
	}
}

func TestConstantTimeStatistical(t *testing.T) {
	if os.Getenv("SILA_TIMING_TEST") != "1" {
		t.Skip("set SILA_TIMING_TEST=1 to run (needs a quiet machine)")
	}
	samples := 20000
	if v, err := strconv.Atoi(os.Getenv("SILA_TIMING_SAMPLES")); err == nil && v > 0 {
		samples = v
	}
	reps := 3
	if v, err := strconv.Atoi(os.Getenv("SILA_TIMING_REPS")); err == nil && v > 0 {
		reps = v
	}

	// Every call reads its secret from the same fixed variable (in, key),
	// so all classes use the same memory addresses: only the secret value
	// differs. Fresh secret sets are drawn for every repetition.
	//
	// Diagnostics measure the raw building blocks (to locate a root cause)
	// and are only reported. The production paths (blinded inversion,
	// blinded k·G, Sign, PublicKey) must not show a consistent difference.
	var in scalar
	key := &PrivateKey{valid: true}
	var sink point
	var sinkS scalar
	var sinkF fieldElement
	var sinkP PublicKey
	digest := [32]byte{7}
	brng := rand.New(rand.NewSource(99))
	var ys [64]fieldElement
	var ysc [64]scalar
	var rhos [256]scalar
	for i := range ys {
		ys[i] = fieldFromRand(brng)
		ysc[i] = scalarFromBig(new(big.Int).SetBytes(randBytes(brng)))
	}
	for i := range rhos {
		rhos[i] = scalarFromBig(new(big.Int).Add(big.NewInt(1), new(big.Int).Mod(new(big.Int).SetBytes(randBytes(brng)), new(big.Int).Sub(bigN, big.NewInt(1)))))
	}
	idx := 0
	// load copies the secret into the fixed inputs (untimed); run is timed.
	var in1, in2 scalar  // shares of in (k = in1 + in2), as in signing
	var in1c, in2c limbs // the same shares in canonical form (k·G)
	var lam fieldElement // projective randomiser of k·G
	var blind limbs      // fresh blinding t of k·G (S-20), as in signing
	// Keys are parsed once per secret set (setShares, as ParsePrivateKey)
	// and then reused for every sample of that secret, as a long-lived key
	// is in production: the timed Sign re-randomises its shares itself.
	// The selected key is copied (untimed) into the one fixed PrivateKey
	// the timed code reads, so both classes use the same address.
	loadScalar := func(k *scalar, kp *PrivateKey) {
		in = *k
		in1 = rhos[(idx+128)&255]
		in2.sub(k, &in1)
		in1c, in2c = in1.canonical(), in2.canonical()
		lam = ys[(idx*7)&63]
		blind = rhos[(idx+64)&255].canonical()
		*key = *kp
		idx++
	}
	mkKeys := func(x []scalar) []PrivateKey {
		ks := make([]PrivateKey, len(x))
		for i := range x {
			c := x[i].canonical()
			ks[i].valid = true
			ks[i].setShares(&c)
		}
		return ks
	}
	ops := []struct {
		name       string
		diagnostic bool
		run        func()
	}{
		{"diag: timer only", true, func() {}},
		{"diag: field mul x64", true, func() {
			x := fieldElement{v: in.v} // Montgomery limbs of the secret
			for i := range ys {
				sinkF.mul(&x, &ys[i])
			}
		}},
		{"diag: scalar mul x64", true, func() {
			for i := range ysc {
				sinkS.mul(&in, &ysc[i])
			}
		}},
		{"diag: raw inverse", true, func() { sinkS.inv(&in) }},
		{"diag: raw k·G", true, func() { sink.scalarBaseMult(&in) }},
		{"masked inverse", false, func() { sinkS.invMaskedShares(&in1, &in2, &rhos[idx&255]) }},
		{"masked k·G", false, func() { sink.scalarBaseMultShares(&in1c, &in2c, &blind, &lam) }},
		{"Sign", false, func() { Sign(key, digest) }},
		{"PublicKey", false, func() { sinkP, _ = key.PublicKey() }},
	}
	only := os.Getenv("SILA_TIMING_ONLY") // optional substring filter
	seed := time.Now().UnixNano()
	for _, op := range ops {
		if only != "" && !strings.Contains(op.name, only) {
			continue
		}
		if op.diagnostic && os.Getenv("SILA_TIMING_PRODUCTION_ONLY") == "1" {
			continue
		}
		var ts, cs, tp, cp []float64 // own-percentile and pooled crop, same samples
		for r := 0; r < reps; r++ {
			rng := rand.New(rand.NewSource(seed + int64(r)))
			// a: tiny secrets (1..255); b, c: uniformly random secrets.
			a, b, c := make([]scalar, 256), make([]scalar, 256), make([]scalar, 256)
			for i := range a {
				a[i] = scalarFromBig(big.NewInt(int64(rng.Intn(255) + 1)))
				b[i] = scalarFromBig(new(big.Int).Mod(new(big.Int).SetBytes(randBytes(rng)), bigN))
				c[i] = scalarFromBig(new(big.Int).Mod(new(big.Int).SetBytes(randBytes(rng)), bigN))
			}
			ka, kb, kc := mkKeys(a), mkKeys(b), mkKeys(c)
			keysOf := map[*scalar][]PrivateKey{&a[0]: ka, &b[0]: kb, &c[0]: kc}
			// pair stores the two classes' secrets and keys in ONE array, at
			// slots drawn at random (independently of the classes), and
			// selects the slot by index, without a branch on the class.
			// Together with sampleClasses (one preallocated result buffer
			// written at position i for either class) and the random order
			// below, the class-specific elements of the previous harness are
			// removed: one array per class, a branch on the class, per-class
			// result slices grown during sampling, a fixed order. What still
			// depends on the class is the secret value, its (random) slot and
			// one entry of the slot table, slot[2*(i%n)+class], adjacent to
			// the other class's entry. Reason: on AMD64
			// (run 4 and lab diagnostics 1-2, 2026-11-28) the previous
			// harness showed a bias between two sets of random keys in one
			// measurement at a reproducible position of the sequence, with
			// the same sign in every run, while the same keys measured in the
			// other order were within the bound: a harness effect, not a
			// value dependence. Its exact mechanism was not identified, so
			// these class-specific elements were removed.
			pair := func(x, y []scalar) func(class, i int) {
				return interleavedLoader(x, y, keysOf[&x[0]], keysOf[&y[0]], rng, loadScalar)
			}
			// Counterbalanced: each comparison is measured in both class
			// orders. A positional bias of the harness (the first class of a
			// pair consistently slower or faster, seen on some runners in
			// both the tests and the random-vs-random controls) has the same
			// sign in both orders and cancels in the half-difference; a real
			// value-dependent difference changes sign and is kept. Which
			// order is measured first is drawn at random in every run, so a
			// drift of the positional bias over time cannot give the
			// half-difference a consistent sign.
			both := func(x, y []scalar) (own, pooled float64) {
				return counterbalancedHalf(samples, pair(x, y), pair(y, x), op.run, rng.Intn(2) == 1)
			}
			to, tpo := both(a, b)
			co, cpo := both(c, b)
			ts, tp = append(ts, to), append(tp, tpo)
			cs, cp = append(cs, co), append(cp, cpo)
		}
		kind := "production"
		if op.diagnostic {
			kind = "diagnostic"
		}
		// One line per path; "control t" is the pooled control that decides
		// NOISY. The own-percentile values are reported for the record.
		t.Logf("%-22s [%s] pooled t %s; control t %s; own-crop t %s; own-crop ctl %s (bound 4.5, %d runs)",
			op.name, kind, fmtTs(tp), fmtTs(cp), fmtTs(ts), fmtTs(cs), reps)
		if op.diagnostic {
			continue
		}
		// Verdict per production path (docs/SECP256K1-DEDICATED-TIMING.md
		// §4): the control must stay within the bound in all but at most
		// one run in ten; otherwise the machine is too noisy and the
		// result does not count. See maxAbsWelchPooled for why the leak
		// rule uses both statistics and the noise rule the pooled one.
		strict := os.Getenv("SILA_TIMING_REQUIRE_QUIET") == "1"
		verdict, leak, noisy := s8Verdict(ts, tp, cs, cp, samples, reps, strict)
		if k := countAbove(cs, 4.5); k > reps/10 {
			// Not used for NOISY (own-crop artifact); it only blocks an
			// own-crop FAIL (INCONCLUSIVE instead).
			t.Logf("%-22s note: own-crop ctl beyond the bound in %d of %d runs (not used for NOISY; blocks an own-crop FAIL)", op.name, k, reps)
		}
		t.Logf("%-22s verdict: %s", op.name, verdict)
		if leak {
			t.Errorf("%s: consistent timing difference between secret classes: own-crop t %s, pooled t %s (control %s)", op.name, fmtTs(ts), fmtTs(tp), fmtTs(cp))
		}
		if noisy && strict {
			// Dedicated-hardware mode: a noisy machine must not produce a
			// passing run.
			t.Errorf("%s: machine too noisy, control t %s; the result does not count", op.name, fmtTs(cp))
		}
	}
	_ = sink
	_ = sinkS
	_ = sinkF
	_ = sinkP
}

func randBytes(rng *rand.Rand) []byte {
	b := make([]byte, 32)
	rng.Read(b)
	return b
}

func fieldFromRand(rng *rand.Rand) fieldElement {
	for {
		var b [32]byte
		rng.Read(b[:])
		var f fieldElement
		if f.setBytes(&b) == 1 {
			return f
		}
	}
}

// TestTimingDetectorTailLeak is a negative control for the detector: two
// classes with the same baseline distribution, where 5 % of one class's
// observations are slow. Every crop removes the slow tail; the uncropped
// comparison must still report the difference.
func TestTimingDetectorTailLeak(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	const n = 10000
	a, b := make([]float64, n), make([]float64, n)
	for i := 0; i < n; i++ {
		a[i] = 1000 + rng.NormFloat64()*10
		b[i] = 1000 + rng.NormFloat64()*10
		if i%20 == 0 {
			a[i] += 300 // the leaking minority
		}
	}
	for _, keep := range []float64{0.5, 0.75, 0.9} {
		if v := math.Abs(welchT(crop(a, keep), crop(b, keep))); v > 4.5 {
			t.Logf("crop %.2f alone detects it (t = %.2f)", keep, v)
		}
	}
	if v := math.Abs(maxAbsWelch(a, b)); v <= 4.5 {
		t.Fatalf("tail-only leak not detected: |t| = %.2f", v)
	}
	// Identical distributions stay below the bound.
	c := make([]float64, n)
	for i := range c {
		c[i] = 1000 + rng.NormFloat64()*10
	}
	if v := math.Abs(maxAbsWelch(c, b)); v > 4.5 {
		t.Fatalf("false positive on identical distributions: |t| = %.2f", v)
	}
}

// mixture draws n interleaved samples per class pair from one timing model:
// a fast mode (mean 36000 ns, sd 300) and a slow mode (40000 ns) holding the
// share slow; or, with tick > 0, an arm64-like timer: 14560 ns, sd 40,
// quantised to tick ns (as measured on GitHub arm64 runners for masked k·G).
// shiftA is added to class a only (0 = no difference).
func mixture(rng *rand.Rand, n int, slow, tick, shiftA float64) (a, b []float64) {
	for i := 0; i < n; i++ {
		v := 36000 + rng.NormFloat64()*300
		if tick > 0 {
			v = 14560 + rng.NormFloat64()*40
		} else if rng.Float64() < slow {
			v = 40000 + rng.NormFloat64()*300
		}
		class := rng.Intn(2)
		if class == 0 {
			v += shiftA
		}
		if tick > 0 {
			v = math.Round(v/tick) * tick
		}
		if class == 0 {
			a = append(a, v)
		} else {
			b = append(b, v)
		}
	}
	return a, b
}

// skipUnderRace skips the statistical detector tests under -race: they test
// statistics, not concurrency, and are ~5x slower there. They run in the
// non-race test jobs.
func skipUnderRace(t *testing.T) {
	if raceEnabled {
		t.Skip("statistical test; runs without -race")
	}
}

// TestTimingDetectorBimodalNull is the false-positive control of the pooled
// statistic, which decides NOISY: identical classes from a bimodal timing
// distribution (slow share 50 / 25 / 10 %, mode boundaries at the crop
// levels) must stay within the bound in every trial.
func TestTimingDetectorBimodalNull(t *testing.T) {
	skipUnderRace(t)
	rng := rand.New(rand.NewSource(26))
	for _, slow := range []float64{0.5, 0.25, 0.1} {
		for trial := 0; trial < 8; trial++ {
			a, b := mixture(rng, 200000, slow, 0, 0)
			if v := maxAbsWelchPooled(a, b); math.Abs(v) > 4.5 {
				t.Fatalf("slow share %.2f, trial %d: pooled false positive |t| = %.2f", slow, trial, math.Abs(v))
			}
		}
	}
}

// TestTimingDetectorOwnCropArtifact records why NOISY is not judged on the
// own-percentile statistic: on the same identical bimodal data it exceeds
// the bound (seed 26, slow share 0.5: |t| = 8.19 in trial 4 with the
// approved statistic), while its sign is random, so it cannot produce a
// FAIL (10 runs, one sign).
func TestTimingDetectorOwnCropArtifact(t *testing.T) {
	skipUnderRace(t)
	rng := rand.New(rand.NewSource(26))
	worst := 0.0
	for trial := 0; trial < 8; trial++ {
		a, b := mixture(rng, 200000, 0.5, 0, 0)
		worst = math.Max(worst, math.Abs(maxAbsWelch(a, b)))
	}
	if worst <= 4.5 {
		t.Fatalf("expected the own-percentile artifact on identical bimodal data, max |t| = %.2f", worst)
	}
	t.Logf("own-percentile crop on identical data: max |t| = %.2f (pooled stays within the bound)", worst)
	// The design relies on the artifact's sign being random per run: 10
	// counterbalanced null runs show both signs and never make a FAIL.
	own, pooled := runs10(rng, 200000, 0.5, 0, 0)
	pos, neg := 0, 0
	for _, v := range own {
		if v > 0 {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		t.Fatalf("null own-crop runs all of one sign: %s", fmtTs(own))
	}
	ownCtl, ctl := runs10(rng, 200000, 0.5, 0, 0)
	if v, leak, _ := s8Verdict(own, pooled, ownCtl, ctl, 1000000, 10, true); strings.HasPrefix(v, "FAIL") || (leak && !strings.HasPrefix(v, "INCONCLUSIVE")) {
		t.Fatalf("null data gave a leak verdict %q (own %s, pooled %s)", v, fmtTs(own), fmtTs(pooled))
	}
}

// runs10 returns 10 counterbalanced run values ((t(a,b) - t(b,a)) / 2) of
// both statistics for a leak of shift ns on class a.
func runs10(rng *rand.Rand, n int, slow, tick, shift float64) (own, pooled []float64) {
	for r := 0; r < 10; r++ {
		a1, b1 := mixture(rng, n, slow, tick, shift)
		b2, a2 := mixture(rng, n, slow, tick, shift) // swapped order: leaky class second
		own = append(own, (maxAbsWelch(a1, b1)-maxAbsWelch(a2, b2))/2)
		pooled = append(pooled, (maxAbsWelchPooled(a1, b1)-maxAbsWelchPooled(a2, b2))/2)
	}
	return own, pooled
}

// TestTimingDetectorSmallLeaks: small leaks below the timer resolution
// (2 ns on a 7.5 ns-tick timer, as on arm64) and on bimodal timings (10 ns)
// must make the verdict FAIL with a quiet control, end to end through
// counterbalanced runs and s8Verdict.
func TestTimingDetectorSmallLeaks(t *testing.T) {
	skipUnderRace(t)
	rng := rand.New(rand.NewSource(28))
	own, pooled := runs10(rng, 200000, 0, 7.5, 2)
	ownControl, quietControl := runs10(rng, 200000, 0, 7.5, 0)
	if v, _, _ := s8Verdict(own, pooled, ownControl, quietControl, 1000000, 10, true); !strings.HasPrefix(v, "FAIL") {
		t.Fatalf("2 ns leak on a 7.5 ns tick: verdict %q (own %s, pooled %s, control %s)", v, fmtTs(own), fmtTs(pooled), fmtTs(quietControl))
	}
	own, pooled = runs10(rng, 200000, 0.25, 0, 10)
	ownControl, quietControl = runs10(rng, 200000, 0.25, 0, 0)
	if v, _, _ := s8Verdict(own, pooled, ownControl, quietControl, 1000000, 10, true); !strings.HasPrefix(v, "FAIL") {
		t.Fatalf("10 ns leak on bimodal timings: verdict %q (own %s, pooled %s)", v, fmtTs(own), fmtTs(pooled))
	}
	// A 5 % tail leak (TestTimingDetectorTailLeak) is visible uncropped,
	// identically for both statistics.
	rng2 := rand.New(rand.NewSource(5))
	a, b := make([]float64, 10000), make([]float64, 10000)
	for i := range a {
		a[i], b[i] = 1000+rng2.NormFloat64()*10, 1000+rng2.NormFloat64()*10
		if i%20 == 0 {
			a[i] += 300
		}
	}
	if v := math.Abs(maxAbsWelchPooled(a, b)); v <= 4.5 {
		t.Fatalf("tail-only leak not detected by the pooled statistic: |t| = %.2f", v)
	}
}

// heavyTail is a unimodal timing with a 5 % exponential tail (interrupts),
// read by a 1 ns timer; shiftA is added to class a only.
func heavyTail(rng *rand.Rand, n int, shiftA float64) (a, b []float64) {
	for i := 0; i < n; i++ {
		v := 10000 + rng.NormFloat64()*50
		if rng.Float64() < 0.05 {
			v += rng.ExpFloat64() * 200
		}
		class := rng.Intn(2)
		if class == 0 {
			v += shiftA
		}
		v = math.Round(v)
		if class == 0 {
			a = append(a, v)
		} else {
			b = append(b, v)
		}
	}
	return a, b
}

// TestTimingDetectorOwnOnlyLeak: a 1.2 ns leak on heavy-tailed timings is
// beyond the bound in all 10 runs for the own-percentile statistic but not
// for the pooled one, so the FAIL depends on the own-crop branch of the
// rule: pooled alone would hide this leak.
func TestTimingDetectorOwnOnlyLeak(t *testing.T) {
	skipUnderRace(t)
	rng := rand.New(rand.NewSource(31))
	var own, pooled []float64
	for r := 0; r < 10; r++ {
		a1, b1 := heavyTail(rng, 200000, 1.2)
		b2, a2 := heavyTail(rng, 200000, 1.2) // swapped order: leaky class second
		own = append(own, (maxAbsWelch(a1, b1)-maxAbsWelch(a2, b2))/2)
		pooled = append(pooled, (maxAbsWelchPooled(a1, b1)-maxAbsWelchPooled(a2, b2))/2)
	}
	if !(minAbs(own) > 4.5 && sameSigns(own)) {
		t.Fatalf("own-crop statistic did not detect the leak: %s", fmtTs(own))
	}
	if minAbs(pooled) > 4.5 && sameSigns(pooled) {
		t.Fatalf("pooled statistic also detected it (%s): the case no longer discriminates", fmtTs(pooled))
	}
	// Controls from the same model without a leak (random vs random).
	var ownCtl, poolCtl []float64
	for r := 0; r < 10; r++ {
		a1, b1 := heavyTail(rng, 200000, 0)
		a2, b2 := heavyTail(rng, 200000, 0)
		ownCtl = append(ownCtl, (maxAbsWelch(a1, b1)-maxAbsWelch(a2, b2))/2)
		poolCtl = append(poolCtl, (maxAbsWelchPooled(a1, b1)-maxAbsWelchPooled(a2, b2))/2)
	}
	if v, _, _ := s8Verdict(own, pooled, ownCtl, poolCtl, 1000000, 10, true); !strings.HasPrefix(v, "FAIL") {
		t.Fatalf("verdict %q, want FAIL (own %s, pooled %s, own ctl %s, ctl %s)", v, fmtTs(own), fmtTs(pooled), fmtTs(ownCtl), fmtTs(poolCtl))
	}
	if v, _, _ := s8Verdict(pooled, pooled, poolCtl, poolCtl, 1000000, 10, true); strings.HasPrefix(v, "FAIL") {
		t.Fatalf("pooled-only rule unexpectedly FAILs: %q", v)
	}
}

// TestTimingDetectorTwoPointNull is the end-to-end false-FAIL regression for
// a discrete timing (Codex review of PR #7): identical classes on a 50/50
// two-point distribution (7.5 ns apart, as one timer tick), 10
// counterbalanced runs of test and control for both statistics. The
// own-crop statistic is beyond the bound in most runs (random sign), the
// pooled one in none; the verdict must not be FAIL, and an own-crop
// "leak" must be blocked by its noisy own-crop control.
func TestTimingDetectorTwoPointNull(t *testing.T) {
	skipUnderRace(t)
	rng := rand.New(rand.NewSource(32))
	twoPoint := func() (a, b []float64) {
		for i := 0; i < 200000; i++ {
			v := 14560.0
			if rng.Intn(2) == 0 {
				v += 7.5
			}
			if rng.Intn(2) == 0 {
				a = append(a, v)
			} else {
				b = append(b, v)
			}
		}
		return a, b
	}
	runs := func() (own, pooled []float64) {
		for r := 0; r < 10; r++ {
			a1, b1 := twoPoint()
			a2, b2 := twoPoint()
			own = append(own, (maxAbsWelch(a1, b1)-maxAbsWelch(a2, b2))/2)
			pooled = append(pooled, (maxAbsWelchPooled(a1, b1)-maxAbsWelchPooled(a2, b2))/2)
		}
		return own, pooled
	}
	tsOwn, tsPool := runs()
	csOwn, csPool := runs()
	if countAbove(tsPool, 4.5)+countAbove(csPool, 4.5) != 0 {
		t.Fatalf("pooled statistic beyond the bound on identical data: test %s, control %s", fmtTs(tsPool), fmtTs(csPool))
	}
	if countAbove(csOwn, 4.5) <= 1 {
		t.Fatalf("expected the own-crop artifact in the control, got %s", fmtTs(csOwn))
	}
	if v, _, _ := s8Verdict(tsOwn, tsPool, csOwn, csPool, 1000000, 10, true); strings.HasPrefix(v, "FAIL") {
		t.Fatalf("false FAIL on identical two-point data: %q (own %s)", v, fmtTs(tsOwn))
	}
	// The same own-crop values arranged as a worst case (all runs beyond,
	// one sign) are blocked by the noisy own-crop control.
	worst := make([]float64, 10)
	for i := range worst {
		worst[i] = 5 + float64(i)
	}
	if v, _, _ := s8Verdict(worst, tsPool, csOwn, csPool, 1000000, 10, true); !strings.HasPrefix(v, "INCONCLUSIVE") {
		t.Fatalf("own-crop leak with noisy own-crop control: %q, want INCONCLUSIVE", v)
	}
	t.Logf("two-point null: own-crop test %s, own-crop control %s; pooled within the bound", fmtTs(tsOwn), fmtTs(csOwn))
}

// TestS8VerdictRules pins the decision rule of docs/SECP256K1-DEDICATED-TIMING.md §4.
func TestS8VerdictRules(t *testing.T) {
	q := []float64{0.3, -1.2, 2.0, -0.4, 1.1, 0.9, -2.2, 0.1, 1.5, -0.7}    // quiet
	pos := []float64{5.1, 6.3, 4.6, 8.0, 5.5, 4.9, 7.7, 5.0, 6.1, 4.51}     // all beyond, one sign
	mixed := []float64{5.1, -6.3, 4.6, 8.0, 5.5, 4.9, 7.7, 5.0, 6.1, 4.51}  // beyond, mixed signs
	one := []float64{0.3, -1.2, 9.0, -0.4, 1.1, 0.9, -2.2, 0.1, 1.5, -0.7}  // 1 of 10 beyond
	two := []float64{0.3, -1.2, 9.0, -0.4, 1.1, -5.0, -2.2, 0.1, 1.5, -0.7} // 2 of 10 beyond
	edge := []float64{4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5}     // exactly the bound
	neg := []float64{-5.1, -6.3, -4.6, -8.0, -5.5, -4.9, -7.7, -5.0, -6.1, -4.51}
	for _, c := range []struct {
		name                       string
		tsOwn, tsPool, ctlOwn, ctl []float64
		samples, reps              int
		strict                     bool
		want                       string
	}{
		{"quiet", q, q, q, q, 1000000, 10, true, "pass"},
		{"leak on own-percentile statistic only", pos, q, q, q, 1000000, 10, true, "FAIL"},
		{"leak on pooled statistic only", q, pos, q, q, 1000000, 10, true, "FAIL"},
		{"mixed signs are not a leak", mixed, mixed, q, q, 1000000, 10, true, "pass"},
		{"exactly 4.5 is not beyond", edge, edge, q, q, 1000000, 10, true, "pass"},
		{"1 of 10 control runs beyond is tolerated", q, q, q, one, 1000000, 10, true, "pass"},
		{"2 of 10 control runs beyond: NOISY", q, q, q, two, 1000000, 10, true, "NOISY"},
		{"leak and noisy control: INCONCLUSIVE", pos, pos, q, two, 1000000, 10, true, "INCONCLUSIVE"},
		{"strict mode, fewer samples: TRIAL", q, q, q, q, 999999, 10, true, "TRIAL"},
		{"strict mode, fewer runs: TRIAL", q[:9], q[:9], q[:9], q[:9], 1000000, 9, true, "TRIAL"},
		{"non-strict, fewer samples: pass", q, q, q, q, 20000, 3, false, "pass"},
		{"all-negative leak is a leak", neg, q, q, q, 1000000, 10, true, "FAIL"},
		{"fewer than 10 runs: any control excursion is NOISY", q[:3], q[:3], q[:3], one[:3], 20000, 3, false, "NOISY"},
		{"own-crop-only leak with noisy control: INCONCLUSIVE", pos, q, q, two, 1000000, 10, true, "INCONCLUSIVE"},
		{"own-crop leak, own-crop control noisy, pooled quiet: INCONCLUSIVE", pos, q, two, q, 1000000, 10, true, "INCONCLUSIVE"},
		{"own-crop leak, own-crop control 1 of 10: FAIL", pos, q, one, q, 1000000, 10, true, "FAIL"},
		{"pooled leak, own-crop control noisy: FAIL", q, pos, two, q, 1000000, 10, true, "FAIL"},
		{"own-crop control noisy alone: pass", q, q, two, q, 1000000, 10, true, "pass"},
	} {
		v, _, _ := s8Verdict(c.tsOwn, c.tsPool, c.ctlOwn, c.ctl, c.samples, c.reps, c.strict)
		if !strings.HasPrefix(v, c.want) {
			t.Errorf("%s: verdict %q, want %s", c.name, v, c.want)
		}
	}
}

// TestInterleavedLoaderLayout checks the measurement layout itself: every
// (class, i) loads exactly x[i] or y[i] with its key, both classes are
// stored in one array, and the slots of a class are not a fixed pattern
// (they come from a random permutation).
func TestInterleavedLoaderLayout(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	n := 256
	x, y := make([]scalar, n), make([]scalar, n)
	kx, ky := make([]PrivateKey, n), make([]PrivateKey, n)
	for i := 0; i < n; i++ {
		x[i] = scalarFromBig(big.NewInt(int64(1000 + i)))
		y[i] = scalarFromBig(big.NewInt(int64(5000 + i)))
		kx[i].c1[0], ky[i].c1[0] = uint64(1000+i), uint64(5000+i)
	}
	var got scalar
	var gotKey PrivateKey
	var addrs [2][]uintptr
	l := interleavedLoader(x, y, kx, ky, rng, func(s *scalar, k *PrivateKey) {
		got, gotKey = *s, *k
		addrs[0] = append(addrs[0], uintptr(unsafe.Pointer(s)))
	})
	evenSlots := 0
	var lo, hi uintptr = ^uintptr(0), 0
	for class := 0; class < 2; class++ {
		for i := 0; i < 2*n; i++ {
			l(class, i)
			want, wantKey := x[i%n], uint64(1000+i%n)
			if class == 1 {
				want, wantKey = y[i%n], uint64(5000+i%n)
			}
			if got != want || gotKey.c1[0] != wantKey {
				t.Fatalf("class %d, i %d: wrong secret loaded", class, i)
			}
			a := addrs[0][len(addrs[0])-1]
			if a < lo {
				lo = a
			}
			if a > hi {
				hi = a
			}
			if class == 0 && i < n && ((a-addrs[0][0])/unsafe.Sizeof(scalar{}))%2 == 0 {
				evenSlots++
			}
		}
	}
	if span := (hi - lo) / unsafe.Sizeof(scalar{}); span >= uintptr(2*n) {
		t.Fatalf("classes are not in one array of %d entries (span %d)", 2*n, span)
	}
	// A fixed even/odd split would give 0 or 256; a random permutation
	// gives about half (Binomial(256, 1/2): outside 80..176 has p < 1e-9).
	if evenSlots < 80 || evenSlots > 176 {
		t.Fatalf("class-0 slots look like a fixed pattern (%d of %d on even offsets)", evenSlots, n)
	}
}

// TestTimingHarnessDetectsInjectedLeak is the positive control of the
// measurement harness: an operation whose time depends on the secret (an
// injected extra loop for tiny secrets, class a) must be found through the
// interleaved loader and the randomised counterbalanced order, with the
// same sign in both orders, by both statistics. The negative control is the
// random-vs-random control of TestConstantTimeStatistical on the dedicated
// machine (and TestTimingDetectorBimodalNull for the statistic).
func TestTimingHarnessDetectsInjectedLeak(t *testing.T) {
	skipUnderRace(t)
	rng := rand.New(rand.NewSource(7))
	a, b := make([]scalar, 256), make([]scalar, 256)
	for i := range a {
		a[i] = scalarFromBig(big.NewInt(int64(rng.Intn(255) + 1)))
		b[i] = scalarFromBig(new(big.Int).Mod(new(big.Int).SetBytes(randBytes(rng)), bigN))
	}
	var in scalar
	load := func(s *scalar, _ *PrivateKey) { in = *s }
	var sink fieldElement
	ys := fieldFromRand(rng)
	op := func() {
		x := fieldElement{v: in.v}
		n := 16
		if in.canonical()[3] == 0 { // injected leak: tiny secrets do 4x the work
			n = 64
		}
		for i := 0; i < n; i++ {
			sink.mul(&x, &ys)
		}
	}
	keys := make([]PrivateKey, 256)
	for r := 0; r < 4; r++ {
		swap := r%2 == 1 // both forced orders of the shared counterbalancing
		own, pooled := counterbalancedHalf(20000, interleavedLoader(a, b, keys, keys, rng, load),
			interleavedLoader(b, a, keys, keys, rng, load), op, swap)
		if !(own > 4.5 && pooled > 4.5) {
			t.Fatalf("run %d (swap %v): injected leak not found with its sign through the harness: own %.2f, pooled %.2f", r, swap, own, pooled)
		}
	}
	_ = sink
}

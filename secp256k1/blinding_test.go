// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package secp256k1

import (
	"bytes"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math/big"
	"math/rand"
	"slices"
	"sync"
	"testing"
)

// The blinded fixed-base multiplication from canonical shares returns
// exactly k·G for edge and random scalars and any blinding t, including
// t = 0, c1 + c2 + t = 0 and k = 0, for any projective randomiser; the
// randomiser changes the projective coordinates (finding S-15) but not the
// point.
func TestBlindedBaseMultMatchesPlain(t *testing.T) {
	rng := rand.New(rand.NewSource(80))
	ks := []limbs{{}, {1}, {scalarN.m[0] - 1, scalarN.m[1], scalarN.m[2], scalarN.m[3]}}
	for _, k := range interesting(rng, bigN, 300) {
		ks = append(ks, bigToLimbs(k))
	}
	for i, k := range ks {
		var kS scalar
		scalarN.toMont(&kS.v, &k)
		var want point
		want.scalarBaseMult(&kS)
		// Shares c1 (random) and c2 = k - c1.
		c1 := bigToLimbs(new(big.Int).Rand(rng, bigN))
		var c2 limbs
		scalarN.sub(&c2, &k, &c1)
		// Blindings: random, zero, and the one that makes c1 + c2 + t = 0.
		var negK limbs
		scalarN.neg(&negK, &k)
		for j, tb := range []limbs{bigToLimbs(new(big.Int).Rand(rng, bigN)), {}, negK} {
			l1 := projectiveRandomiser(&c1)
			l2 := fieldFromUint(uint64(i) + 2)
			var got1, got2, pr1, pr2 point
			got1.scalarBaseMultShares(&c1, &c2, &tb, &l1)
			got2.scalarBaseMultShares(&c1, &c2, &tb, &l2)
			scalarBaseMultSharesPair(&pr1, &pr2, &c1, &c2, &tb, &l1, &l2)
			if got1.equal(&want) != 1 || got2.equal(&want) != 1 || pr1.equal(&want) != 1 || pr2.equal(&want) != 1 {
				t.Fatalf("blinded k·G differs for case %d, blinding %d", i, j)
			}
			if want.isIdentity() == 0 && got1.x == got2.x && got1.z == got2.z {
				t.Fatalf("case %d: the projective randomiser did not change the coordinates", i)
			}
		}
	}
}

// selectedBasePoints returns the affine table points that
// scalarBaseMultCanonical selects (after the conditional negation) for the
// canonical scalar k: the second operand of every field multiplication in
// addMixed, which the projective randomiser does not change.
func selectedBasePoints(k *limbs) []affinePoint {
	out := make([]affinePoint, baseWindows)
	var negY fieldElement
	for w := 0; w < baseWindows; w++ {
		mag, neg := boothDigit(k, w)
		out[w].lookupAffine(&baseTable[w], mag)
		negY.neg(&out[w].y)
		out[w].y.selectFrom(&negY, &out[w].y, neg)
	}
	return out
}

// TestBaseMultOperandsFreshPerCall covers finding S-20 (Codex P1 on
// 086aa98): the selected table points enter addMixed's multiplications
// unrandomised, so they must not repeat across calls for the same secret.
// For a repeated nonce (the same RFC 6979 key K, as Sign over the same key
// and digest) and different fresh bytes, both fixed-base multiplications
// of each k·G computation (of k + t and of t) select different points in
// almost every window; the two computations of the fault check use
// independent blindings; PublicKey's blinding depends on the fresh bytes.
// The accumulator operand is covered by TestBlindedBaseMultMatchesPlain
// (projective randomiser). An AST check ties the derivations to Sign and
// PublicKey.
func TestBaseMultOperandsFreshPerCall(t *testing.T) {
	// The number of windows whose selected point is equal for two
	// unrelated scalars; random digits coincide with probability about
	// 1/32, so 26 of 52 is far beyond chance.
	same := func(a, b []affinePoint) int {
		n := 0
		for i := range a {
			if a[i] == b[i] {
				n++
			}
		}
		return n
	}
	check := func(name string, x, y limbs) {
		t.Helper()
		if n := same(selectedBasePoints(&x), selectedBasePoints(&y)); n >= baseWindows/2 {
			t.Errorf("%s: %d of %d selected points repeat", name, n, baseWindows)
		}
	}
	rng := rand.New(rand.NewSource(85))
	for i := 0; i < 50; i++ {
		var kK, f1, f2 [32]byte
		rng.Read(kK[:])
		rng.Read(f1[:])
		rng.Read(f2[:])
		k := bigToLimbs(new(big.Int).Rand(rng, bigN))
		// Nonce shares as in signSecret: c1 = mask 'K', c2 = k - c1; the
		// pair multiplies c1 + t + c2, c1 - t + c2 and t.
		ta := derivedMaskLimbs(&kK, 'B', &f1)
		tb := derivedMaskLimbs(&kK, 'B', &f2)
		sum := func(tl limbs, f *[32]byte, minus bool) limbs {
			m := derivedMaskLimbs(&kK, 'K', f)
			var c2, s limbs
			scalarN.sub(&c2, &k, &m)
			if minus {
				scalarN.sub(&s, &m, &tl)
			} else {
				scalarN.add(&s, &m, &tl)
			}
			scalarN.add(&s, &s, &c2)
			return s
		}
		check("Sign: k + t", sum(ta, &f1, false), sum(tb, &f2, false))
		check("Sign: k - t", sum(ta, &f1, true), sum(tb, &f2, true))
		check("Sign: t", ta, tb)
		check("fault check: k + t vs k - t", sum(ta, &f1, false), sum(ta, &f1, true))
		// PublicKey: the seed is d.
		check("PublicKey: t", derivedMaskLimbs(&kK, 'P', &f1), derivedMaskLimbs(&kK, 'P', &f2))
	}

	// Sign and PublicKey derive their blindings from the fresh bytes and
	// pass them to scalarBaseMultShares, which multiplies both k + t and t.
	fset := token.NewFileSet()
	want := map[string]map[string][]string{
		"ecdsa.go":      {"signSecret": {"'B'"}},
		"privatekey.go": {"PublicKey": {"'P'"}},
	}
	for file, fns := range want {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fns[fn.Name.Name] == nil {
				return true
			}
			found := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 3 {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "derivedMaskLimbs" {
					return true
				}
				lit, ok1 := call.Args[1].(*ast.BasicLit)
				fr, ok2 := call.Args[2].(*ast.UnaryExpr)
				if ok1 && ok2 {
					if id, ok := fr.X.(*ast.Ident); ok && id.Name == "fresh" {
						found[lit.Value] = true
					}
				}
				return true
			})
			for _, l := range fns[fn.Name.Name] {
				if !found[l] {
					t.Errorf("%s: %s does not derive blinding %s from the fresh bytes", file, fn.Name.Name, l)
				}
			}
			delete(fns, fn.Name.Name)
			return true
		})
		for name := range fns {
			t.Errorf("%s: function %s not found", file, name)
		}
	}
	f, err := parser.ParseFile(fset, "blinding.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "scalarBaseMultCanonical" {
					calls[fn.Name.Name]++
				}
			}
			return true
		})
		return false
	})
	if calls["scalarBaseMultShares"] != 2 || calls["scalarBaseMultSharesPair"] != 3 {
		t.Errorf("fixed-base multiplications: %v, want scalarBaseMultShares 2 (k + t, t) and scalarBaseMultSharesPair 3 (k + t, k - t, t)", calls)
	}
}

// The pair shares only T = t·G between its two results, with opposite
// signs, so a fault in T is detected by the comparison of the fault check:
// with T' = T + E the results are k·G - E and k·G + E (finding S-20 keeps
// the S-18 guarantee).
func TestBaseMultPairFaultInSharedPoint(t *testing.T) {
	rng := rand.New(rand.NewSource(86))
	for i := 0; i < 20; i++ {
		k := bigToLimbs(new(big.Int).Rand(rng, bigN))
		tb := bigToLimbs(new(big.Int).Rand(rng, bigN))
		e := bigToLimbs(new(big.Int).Add(big.NewInt(1), new(big.Int).Rand(rng, new(big.Int).Sub(bigN, big.NewInt(1)))))
		one := fieldFromUint(1)
		lam2 := fieldFromUint(uint64(i) + 3)
		var s, d limbs
		scalarN.add(&s, &k, &tb)
		scalarN.sub(&d, &k, &tb)
		var a, b, tG, eG, bad, negBad point
		a.scalarBaseMultCanonical(&s, &one)
		b.scalarBaseMultCanonical(&d, &lam2)
		tG.scalarBaseMultCanonical(&tb, &one)
		eG.scalarBaseMultCanonical(&e, &one)
		bad.add(&tG, &eG) // faulty T
		negBad.neg(&bad)
		a.add(&a, &negBad)
		b.add(&b, &bad)
		func() {
			defer func() {
				if r := recover(); r != errFaultDetected {
					t.Fatalf("case %d: fault in the shared point not detected (recover = %v)", i, r)
				}
			}()
			checkSamePoint(&a, &b)
		}()
	}
}

func TestBlindedInverseMatchesPlain(t *testing.T) {
	rng := rand.New(rand.NewSource(81))
	seed := [32]byte{1}
	for i, k := range interesting(rng, bigN, 300) {
		sk := scalarFromBig(k)
		seed[1] = byte(i)
		rho := derivedBlinding(&seed, 'I', nil)
		if rho.isZero() == 1 {
			t.Fatal("zero blinding")
		}
		// Shares k = k1 + k2 with a derived mask, as in signing.
		kc := sk.canonical()
		m := derivedMaskLimbs(&seed, 'K', nil)
		var k2c limbs
		scalarN.sub(&k2c, &kc, &m)
		var k1, k2 scalar
		scalarN.toMont(&k1.v, &m)
		scalarN.toMont(&k2.v, &k2c)
		var want, got scalar
		want.inv(&sk)
		got.invMaskedShares(&k1, &k2, &rho)
		got.mul(&got, &rho) // (k·rho)^-1 · rho = k^-1
		if got != want {
			t.Fatalf("masked inverse differs for %x", k)
		}
	}
}

func TestDerivedBlinding(t *testing.T) {
	seed := [32]byte{3}
	a := derivedBlinding(&seed, 'I', nil)
	b := derivedBlinding(&seed, 'I', nil)
	c := derivedBlinding(&seed, 'B', nil)
	if a != b || a == c || a.isZero() == 1 {
		t.Fatal("derived blinding must be deterministic, label-separated and non-zero")
	}
}

// Concurrent signing and key derivation with one key always give the same
// deterministic results (run under -race in CI).
func TestSigningIsConcurrent(t *testing.T) {
	rng := rand.New(rand.NewSource(82))
	priv := testKey(t, rng)
	pub, _ := priv.PublicKey()
	digest := sha256.Sum256([]byte("blinding"))
	ref, _ := Sign(priv, digest)
	refB, _ := ref.Recoverable()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				s, err := Sign(priv, digest)
				b, _ := s.Recoverable()
				if err != nil || !bytes.Equal(b[:], refB[:]) {
					errs <- "signature changed"
					return
				}
				p, _ := priv.PublicKey()
				if !p.Equal(pub) {
					errs <- "public key changed"
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

// Masked private keys: the shares are random (they differ between two
// parses of the same key), they always add up to d, and every operation
// returns the same result as before masking.
func TestPrivateKeyShares(t *testing.T) {
	rng := rand.New(rand.NewSource(83))
	for _, d := range interesting(rng, bigN, 200) {
		if d.Sign() == 0 {
			continue
		}
		b := to32(d)
		k1, err := ParsePrivateKey(b[:])
		if err != nil {
			t.Fatal(err)
		}
		k2, _ := ParsePrivateKey(b[:])
		if k1.d1 == k2.d1 {
			t.Fatal("mask is not random")
		}
		got, _ := k1.Bytes()
		if got != *b {
			t.Fatalf("shares do not recombine to %x", d)
		}
		var sum scalar
		sum.add(&k1.d1, &k1.d2)
		if sum != scalarFromBig(d) {
			t.Fatal("d1 + d2 != d")
		}
		p1, _ := k1.PublicKey()
		p2, _ := k2.PublicKey()
		var want point
		ds := scalarFromBig(d)
		want.scalarBaseMult(&ds)
		wp, _ := publicKeyFromPoint(&want)
		if !p1.Equal(wp) || !p2.Equal(wp) {
			t.Fatal("public key differs")
		}
		digest := sha256.Sum256(b[:])
		s1, _ := Sign(k1, digest)
		s2, _ := Sign(k2, digest)
		if s1 != s2 {
			t.Fatal("signature depends on the mask")
		}
	}
	// A derived mask is used when no randomness is available.
	var k PrivateKey
	c := limbs{5, 0, 0, 0}
	k.setShares(&c)
	if got := k.canonicalD(); got != c {
		t.Fatal("shares do not recombine")
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// withRandomSource runs f with the package random source replaced,
// restoring it afterwards.
func withRandomSource(t *testing.T, r io.Reader, f func()) {
	t.Helper()
	old := randomSource
	randomSource = r
	defer func() { randomSource = old }()
	f()
}

// When randomness fails (an error) or is broken (only zeros, no error),
// nothing runs unblinded or unmasked, nothing hangs, and every result is
// unchanged.
func TestBlindingWithoutRandomness(t *testing.T) {
	rng := rand.New(rand.NewSource(84))
	ref := testKey(t, rng)
	db, _ := ref.Bytes()
	digest := sha256.Sum256([]byte("no randomness"))
	refSig, _ := Sign(ref, digest)
	refPub, _ := ref.PublicKey()

	for _, src := range []struct {
		name string
		r    io.Reader
	}{{"failing", failingReader{}}, {"zeros", zeroReader{}}} {
		withRandomSource(t, src.r, func() {
			k, err := ParsePrivateKey(db[:])
			if err != nil {
				t.Fatal(err)
			}
			// The key is still masked: d1 is neither 0 nor d.
			var zero scalar
			ds := scalarFromBig(new(big.Int).SetBytes(db[:]))
			if k.d1 == zero || k.d1 == ds || k.d2 == ds {
				t.Fatalf("%s: private key stored unmasked", src.name)
			}
			sig, err := Sign(k, digest)
			if err != nil || sig != refSig {
				t.Fatalf("%s: signature changed", src.name)
			}
			pub, err := k.PublicKey()
			if err != nil || !pub.Equal(refPub) {
				t.Fatalf("%s: public key changed", src.name)
			}
		})
	}
}

func cryptoRandReader() io.Reader { return cryptorand.Reader }

// countingReader returns a different byte pattern on every call and
// counts the bytes it delivered.
type countingReader struct{ calls, n int }

func (c *countingReader) Read(b []byte) (int, error) {
	c.calls++
	for i := range b {
		b[i] = byte(c.calls*131 + i)
	}
	c.n += len(b)
	return len(b), nil
}

// TestSignFreshMasks covers findings S-12 and S-13: every signature draws
// fresh random bytes that change the nonce shares, the inversion blinding
// and the re-randomised key shares, while the signature stays the
// deterministic RFC 6979 one; the stored key is not modified.
func TestSignFreshMasks(t *testing.T) {
	key, err := ParsePrivateKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var digest [DigestSize]byte
	digest[0] = 7
	want, err := Sign(key, digest)
	if err != nil {
		t.Fatal(err)
	}
	d1, d2 := key.d1, key.d2
	cr := &countingReader{}
	withRandomSource(t, cr, func() {
		for i := 0; i < 4; i++ {
			before := cr.n
			got, err := Sign(key, digest)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatal("signature changed with the fresh randomness")
			}
			// 32 fresh bytes per signature.
			if cr.n-before < 32 {
				t.Fatalf("signature %d drew %d random bytes", i, cr.n-before)
			}
		}
	})
	if key.d1 != d1 || key.d2 != d2 {
		t.Fatal("Sign modified the stored key shares")
	}
	// Failing and all-zero sources: the masks fall back to K-derived
	// values; the signature is unchanged.
	for _, src := range []io.Reader{failingReader{}, zeroReader{}} {
		withRandomSource(t, src, func() {
			got, err := Sign(key, digest)
			if err != nil || got != want {
				t.Fatalf("signature changed with source %T", src)
			}
		})
	}
	// Different fresh bytes give different masks for the same K.
	var k, f1, f2 [32]byte
	k[0], f2[0] = 1, 1
	for _, label := range []byte{'K', 'D', 'Z', 'Y', 'B', 'C', 'P'} {
		a := derivedMaskLimbs(&k, label, &f1)
		b := derivedMaskLimbs(&k, label, &f2)
		c := derivedMaskLimbs(&k, label, nil)
		if a == b || a == c {
			t.Fatalf("mask %c does not depend on the fresh bytes", label)
		}
	}
	r1 := derivedBlinding(&k, 'I', &f1)
	r2 := derivedBlinding(&k, 'I', &f2)
	if r1.equal(&r2) == 1 {
		t.Fatal("rho does not depend on the fresh bytes")
	}
}

// TestKeyReconstructionHasNoMultiplication covers finding S-14: rebuilding
// d for RFC 6979 and Bytes must not multiply the fixed stored shares. The
// reconstruction path (canonicalD, dBytes, Bytes) may call no
// multiplication, squaring, inversion or Montgomery conversion, and the
// canonical and Montgomery shares must describe the same d.
func TestKeyReconstructionHasNoMultiplication(t *testing.T) {
	fset := token.NewFileSet()
	forbidden := map[string]bool{
		"mul": true, "square": true, "sqrN": true, "inv": true, "invFermat": true,
		"toMont": true, "fromMont": true, "canonical": true, "scalarMul": true,
		"scalarSqr": true, "mulWords": true, "montReduceN": true,
	}
	// Functions that handle the secret sum itself: the key reconstruction
	// (S-14) and the blinded fixed-base multiplication, whose input c1 +
	// c2 + t is formed and consumed without multiplications (S-15, S-20).
	targets := map[string][]string{
		"privatekey.go": {"canonicalD", "dBytes", "Bytes"},
		"blinding.go":   {"scalarBaseMultShares", "scalarBaseMultSharesPair"},
		"point.go":      {"scalarBaseMultCanonical"},
	}
	checked := 0
	for file, names := range targets {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !slices.Contains(names, fn.Name.Name) {
				continue
			}
			checked++
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var name string
				switch c := call.Fun.(type) {
				case *ast.Ident:
					name = c.Name
				case *ast.SelectorExpr:
					name = c.Sel.Name
				}
				if forbidden[name] {
					t.Errorf("%s: %s calls %s on a secret-sum path", fset.Position(call.Pos()), fn.Name.Name, name)
				}
				return true
			})
		}
	}
	if checked != 6 {
		t.Fatalf("checked %d of 6 functions", checked)
	}
	// The canonical shares and the Montgomery shares agree with d.
	for i := 0; i < 200; i++ {
		var b [32]byte
		if _, err := cryptorand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		k, err := ParsePrivateKey(b[:])
		if err != nil {
			continue
		}
		var m1, m2 limbs
		scalarN.toMont(&m1, &k.c1)
		scalarN.toMont(&m2, &k.c2)
		if m1 != k.d1.v || m2 != k.d2.v {
			t.Fatal("canonical and Montgomery shares differ")
		}
		if got, _ := k.Bytes(); got != b {
			t.Fatal("Bytes does not return the parsed key")
		}
		k.Zero()
		if k.c1 != (limbs{}) || k.c2 != (limbs{}) {
			t.Fatal("Zero leaves the canonical shares")
		}
	}
}

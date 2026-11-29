// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package txsig

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/sila-network/sila-core-primitives/secp256k1"
)

var (
	bigN, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	halfN   = new(big.Int).Rsh(bigN, 1)
)

func b32(v *big.Int) [32]byte {
	var out [32]byte
	v.FillBytes(out[:])
	return out
}

// The rules as written in the package documentation and in
// docs/SECP256K1-SIGNATURE-CONTRACT.md, in math/big: 1 <= r < n,
// 1 <= s < n, v in {0, 1}; Strict additionally s <= (n-1)/2.
func TestParseValuesRules(t *testing.T) {
	one := big.NewInt(1)
	vals := []*big.Int{
		big.NewInt(0), one, halfN, new(big.Int).Add(halfN, one),
		new(big.Int).Sub(bigN, one), bigN, new(big.Int).Add(bigN, one),
		new(big.Int).Sub(new(big.Int).Lsh(one, 256), one),
	}
	ref := func(v byte, r, s *big.Int, strict bool) bool {
		if r.Cmp(one) < 0 || s.Cmp(one) < 0 {
			return false
		}
		if strict && s.Cmp(halfN) > 0 {
			return false
		}
		return r.Cmp(bigN) < 0 && s.Cmp(bigN) < 0 && (v == 0 || v == 1)
	}
	for _, r := range vals {
		for _, s := range vals {
			for _, v := range []byte{0, 1, 2, 3, 4, 27, 28, 255} {
				_, e1 := ParseValues(b32(r), b32(s), v, Strict)
				_, e2 := ParseValues(b32(r), b32(s), v, RecoveryCompatible)
				if (e1 == nil) != ref(v, r, s, true) || (e2 == nil) != ref(v, r, s, false) {
					t.Fatalf("r=%x s=%x v=%d strict=%v relax=%v", r, s, v, e1 == nil, e2 == nil)
				}
			}
		}
	}
	if _, err := ParseValues(b32(one), b32(one), 0, Rule(7)); err == nil {
		t.Fatal("unknown rule accepted")
	}
	if _, err := Parse(make([]byte, 64), Strict); err == nil {
		t.Fatal("wrong length accepted")
	}
}

func TestRecoverUnderBothRules(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 30; i++ {
		priv, _ := secp256k1.GeneratePrivateKey(rng)
		pub, _ := priv.PublicKey()
		var d [32]byte
		rng.Read(d[:])
		sig, _ := secp256k1.Sign(priv, d)
		v, _ := sig.RecoveryID()
		if v > 1 {
			continue
		}
		r, s := sig.R(), sig.S()
		for _, rule := range []Rule{Strict, RecoveryCompatible} {
			got, err := Recover(d, r, s, v, rule)
			if err != nil || !got.Equal(pub) {
				t.Fatal("recovery failed")
			}
		}
		hs := b32(new(big.Int).Sub(bigN, new(big.Int).SetBytes(s[:])))
		if _, err := Recover(d, r, hs, v^1, Strict); err == nil {
			t.Fatal("Strict accepted high-S")
		}
		got, err := Recover(d, r, hs, v^1, RecoveryCompatible)
		if err != nil || !got.Equal(pub) {
			t.Fatal("RecoveryCompatible did not recover high-S")
		}
		if _, err := Recover(d, r, s, v|2, RecoveryCompatible); err == nil {
			t.Fatal("v >= 2 accepted at the transaction layer")
		}
	}
}

func TestLegacyV(t *testing.T) {
	for v := 0; v < 256; v++ {
		e, err := LegacyV(byte(v))
		if (err == nil) != (v <= 1) || (err == nil && e != byte(v)+27) {
			t.Fatalf("LegacyV(%d)", v)
		}
		d, err := FromLegacyV(byte(v))
		if (err == nil) != (v == 27 || v == 28) || (err == nil && d != byte(v-27)) {
			t.Fatalf("FromLegacyV(%d)", v)
		}
	}
}

func TestChainV(t *testing.T) {
	cases := []struct {
		v     byte
		chain uint64
		want  uint64
		ok    bool
	}{
		{0, 1, 37, true}, {1, 1, 38, true},
		{0, 1337, 2709, true}, {1, 1337, 2710, true},
		{0, maxChainID, 1<<64 - 3, true}, {1, maxChainID, 1<<64 - 2, true},
		{0, maxChainID + 1, 0, false}, {0, 0, 0, false}, {2, 1, 0, false},
	}
	for _, c := range cases {
		got, err := ChainV(c.v, c.chain)
		if (err == nil) != c.ok || got != c.want {
			t.Fatalf("ChainV(%d, %d) = %d, %v", c.v, c.chain, got, err)
		}
		if c.ok {
			back, err := FromChainV(got, c.chain)
			if err != nil || back != c.v {
				t.Fatalf("FromChainV(%d, %d)", got, c.chain)
			}
		}
	}
	for _, bad := range []uint64{0, 27, 28, 35, 36, 39, 1<<64 - 1} {
		if _, err := FromChainV(bad, 1); err == nil {
			t.Fatalf("FromChainV(%d, 1) accepted", bad)
		}
	}
	if _, err := FromChainV(37, 0); err == nil {
		t.Fatal("chain 0 accepted")
	}
	if _, err := FromChainV(2709, 1); err == nil {
		t.Fatal("value for another chain accepted")
	}
}

// The y-parity compact form is r || (yParity·2^255 + s), as written in the
// package documentation; checked in math/big for random keys and digests
// of both parities, with a round trip and recovery of the signer. (The
// signatures themselves are covered by the RFC 6979, Wycheproof and
// libsecp256k1 tests.)
func TestCompactYParityLayout(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	seen := [2]int{}
	for i := 0; i < 400; i++ {
		priv, _ := secp256k1.GeneratePrivateKey(rng)
		pub, _ := priv.PublicKey()
		var d [32]byte
		rng.Read(d[:])
		sig, err := secp256k1.Sign(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := sig.RecoveryID()
		if v > 1 {
			continue
		}
		seen[v]++
		r, s := sig.R(), sig.S()
		want := new(big.Int).SetBytes(s[:])
		if v == 1 {
			want.SetBit(want, 255, 1)
		}
		c, err := CompactYParity(sig)
		if err != nil {
			t.Fatal(err)
		}
		if [32]byte(c[:32]) != r || [32]byte(c[32:]) != b32(want) {
			t.Fatalf("case %d: compact form differs from r || (yParity·2^255 + s)", i)
		}
		back, err := ParseCompactYParity(c[:])
		if err != nil {
			t.Fatal(err)
		}
		bb, _ := back.Recoverable()
		sb, _ := sig.Recoverable()
		if bb != sb {
			t.Fatal("compact round trip")
		}
		if rec, err := secp256k1.RecoverPublicKey(d, back); err != nil || !rec.Equal(pub) {
			t.Fatal("compact form does not recover the signer")
		}
	}
	if seen[0] < 100 || seen[1] < 100 {
		t.Fatalf("parities not both covered: %v", seen)
	}
}

// The y-parity compact form and the generic r || s form are different
// formats. They coincide only when yParity is 0; with yParity 1 the
// generic strict parser rejects the y-parity bytes (the top bit makes s
// high or >= n).
func TestCompactFormsAreDistinct(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	seen := [2]bool{}
	for i := 0; i < 200 && !(seen[0] && seen[1]); i++ {
		priv, _ := secp256k1.GeneratePrivateKey(rng)
		var d [32]byte
		rng.Read(d[:])
		sig, _ := secp256k1.Sign(priv, d)
		v, _ := sig.RecoveryID()
		if v > 1 {
			continue
		}
		seen[v] = true
		c, _ := CompactYParity(sig)
		generic, _ := sig.Compact()
		if v == 0 {
			if c != generic {
				t.Fatal("yParity 0 must leave r || s unchanged")
			}
			continue
		}
		if c == generic {
			t.Fatal("yParity 1 must set the top bit")
		}
		if _, err := secp256k1.ParseSignature(c[:]); err == nil {
			t.Fatal("generic strict parser accepted y-parity bytes with yParity 1")
		}
	}
	if !seen[0] || !seen[1] {
		t.Fatal("test did not cover both parities")
	}
}

func TestCompactYParityRejects(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	priv, _ := secp256k1.GeneratePrivateKey(rng)
	d := [32]byte{9}
	sig, _ := secp256k1.Sign(priv, d)
	// No recovery identifier.
	cmp, _ := sig.Compact()
	noV, _ := secp256k1.ParseSignature(cmp[:])
	if _, err := CompactYParity(noV); err == nil {
		t.Fatal("signature without recovery identifier encoded")
	}
	// High-S.
	rb, _ := sig.Recoverable()
	s := new(big.Int).SetBytes(rb[32:64])
	hs := b32(new(big.Int).Sub(bigN, s))
	copy(rb[32:64], hs[:])
	rb[64] ^= 1
	high, err := secp256k1.ParseRecoverableSignatureAllowHighS(rb[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompactYParity(high); err == nil {
		t.Fatal("high-S encoded")
	}
	// Zero value.
	if _, err := CompactYParity(secp256k1.Signature{}); err == nil {
		t.Fatal("zero signature encoded")
	}
	// Parsing: wrong length, r = 0, s = 0 after clearing the parity bit,
	// s high after clearing it.
	if _, err := ParseCompactYParity(make([]byte, 65)); err == nil {
		t.Fatal("wrong length")
	}
	bad := make([]byte, 64)
	bad[31], bad[32] = 1, 0x80
	if _, err := ParseCompactYParity(bad); err == nil {
		t.Fatal("s = 0 accepted")
	}
	hb := b32(new(big.Int).Add(halfN, big.NewInt(1)))
	copy(bad[32:], hb[:])
	if _, err := ParseCompactYParity(bad); err == nil {
		t.Fatal("high s accepted")
	}
}

func FuzzParseCompactYParity(f *testing.F) {
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, b []byte) {
		sig, err := ParseCompactYParity(b)
		if err != nil {
			return
		}
		c, err := CompactYParity(sig)
		if err != nil || string(c[:]) != string(b) {
			t.Fatal("accepted input does not round-trip")
		}
	})
}

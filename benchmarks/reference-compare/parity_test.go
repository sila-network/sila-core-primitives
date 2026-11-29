// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package referencecompare

// Parity tests for the transaction-layer behaviour required by the owner
// (PR #3): account addresses, raw public-key recovery, the strict versus
// recovery-compatible split, the legacy-offset and chain-bound recovery
// values, and hedged nonces. References (test oracles only):
// libsecp256k1 (libsecp256k1_oracle.py), decred secp256k1 v4.0.1, the
// Keccak-256 of golang.org/x/crypto/sha3, and the rules as written in
// package txsig and docs/SECP256K1-SIGNATURE-CONTRACT.md.

import (
	"bytes"
	"math/big"
	"math/rand"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/sila-network/sila-core-primitives/account"
	sila "github.com/sila-network/sila-core-primitives/secp256k1"
	"github.com/sila-network/sila-core-primitives/txsig"
	"golang.org/x/crypto/sha3"
)

var halfOrder = new(big.Int).Rsh(orderN, 1)

func fill32(v *big.Int) []byte {
	out := make([]byte, 32)
	if v.Sign() >= 0 && v.BitLen() <= 256 {
		v.FillBytes(out)
	}
	return out
}

// Address: last 20 bytes of Keccak-256(X || Y), with the public key from
// decred and the Keccak-256 of golang.org/x/crypto/sha3.
func TestParityAddress(t *testing.T) {
	rng := rand.New(rand.NewSource(100))
	for i := 0; i < 1000; i++ {
		priv, kb, _ := randomKeyAndDigest(t, rng)
		pub, _ := priv.PublicKey()
		got, err := account.FromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		u := secp256k1.PrivKeyFromBytes(kb[:]).PubKey().SerializeUncompressed()
		h := sha3.NewLegacyKeccak256()
		h.Write(u[1:])
		if want := h.Sum(nil)[12:]; !bytes.Equal(got[:], want) {
			t.Fatalf("case %d: address %x, reference %x", i, got, want)
		}
	}
}

// recoveryCases builds 65-byte inputs for raw recovery: valid low-S and
// high-S signatures with every v, small r (so that v = 2/3 can succeed),
// boundary r and s, and random bytes.
func recoveryCases(t *testing.T, rng *rand.Rand, n int) (digests [][32]byte, sigs [][]byte) {
	edges := []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(2), halfOrder,
		new(big.Int).Add(halfOrder, big.NewInt(1)), new(big.Int).Sub(orderN, big.NewInt(1)),
		orderN, new(big.Int).Add(orderN, big.NewInt(1)),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))}
	add := func(d [32]byte, sig []byte) {
		digests = append(digests, d)
		sigs = append(sigs, sig)
	}
	for i := 0; i < n; i++ {
		priv, _, d := randomKeyAndDigest(t, rng)
		sig, _ := sila.Sign(priv, d)
		rb, _ := sig.Recoverable()
		for v := byte(0); v < 6; v++ {
			b := append([]byte(nil), rb[:]...)
			b[64] = v
			add(d, b)
			h := append([]byte(nil), b...)
			s := new(big.Int).SetBytes(h[32:64])
			copy(h[32:64], fill32(new(big.Int).Sub(orderN, s)))
			add(d, h)
		}
		// Small r with every v (v = 2/3 succeeds when r + n < p and r + n
		// is an x-coordinate on the curve).
		small := make([]byte, 65)
		small[31] = byte(rng.Intn(255) + 1)
		rng.Read(small[32:64])
		small[32] &= 0x7f
		for v := byte(0); v < 4; v++ {
			b := append([]byte(nil), small...)
			b[64] = v
			add(d, b)
		}
		// Boundary r and s.
		r := edges[rng.Intn(len(edges))]
		s := edges[rng.Intn(len(edges))]
		b := make([]byte, 65)
		copy(b[:32], fill32(r))
		copy(b[32:64], fill32(s))
		b[64] = byte(rng.Intn(5))
		add(d, b)
		// Random bytes.
		rnd := make([]byte, 65)
		rng.Read(rnd)
		rnd[64] &= 3
		add(d, rnd)
	}
	return
}

// Generic raw recovery (secp256k1.ParseRecoverableSignatureAllowHighS +
// RecoverPublicKey, v in 0..3) == libsecp256k1 recovery (parse_compact +
// recover; v >= 4 rejected).
func TestParityRawRecovery(t *testing.T) {
	rng := rand.New(rand.NewSource(101))
	digests, sigs := recoveryCases(t, rng, 300)
	reqs := make([]libsecpRequest, len(sigs))
	for i := range sigs {
		reqs[i] = libsecpRequest{Op: "recover", Msg: hx(digests[i][:]), Sig: hx(sigs[i])}
	}
	res := libsecp(t, reqs)
	okCount, v23 := 0, 0
	for i := range sigs {
		var got []byte
		sig, serr := sila.ParseRecoverableSignatureAllowHighS(sigs[i])
		if serr == nil {
			var pub sila.PublicKey
			pub, serr = sila.RecoverPublicKey(digests[i], sig)
			if serr == nil {
				u, _ := pub.Uncompressed()
				got = u[:]
			}
		}
		lok := !isLibsecpError(res[i])
		if lok != (serr == nil) {
			t.Fatalf("case %d (%x): libsecp256k1 %q, SILA err=%v", i, sigs[i], res[i].Err, serr)
		}
		if lok {
			if hx(got) != res[i].Pub {
				t.Fatalf("case %d: recovered keys differ", i)
			}
			okCount++
			if sigs[i][64] >= 2 {
				v23++
			}
		}
	}
	t.Logf("%d inputs, %d recovered identically (%d with v = 2/3), the rest rejected by both", len(sigs), okCount, v23)
	if v23 == 0 {
		t.Fatal("no successful v = 2/3 recovery exercised")
	}
}

// validValues is the rule of package txsig as written there and in
// docs/SECP256K1-SIGNATURE-CONTRACT.md, in math/big: 1 <= r < n,
// 1 <= s < n (Strict: s <= (n-1)/2), v in {0, 1}.
func validValues(v byte, r, s *big.Int, strict bool) bool {
	one := big.NewInt(1)
	if r.Cmp(one) < 0 || r.Cmp(orderN) >= 0 || s.Cmp(one) < 0 || s.Cmp(orderN) >= 0 {
		return false
	}
	if strict && s.Cmp(halfOrder) > 0 {
		return false
	}
	return v == 0 || v == 1
}

// Transaction-layer value checks == the written rules (validValues).
func TestParityValidateSignatureValues(t *testing.T) {
	rng := rand.New(rand.NewSource(102))
	one := big.NewInt(1)
	vals := []*big.Int{big.NewInt(0), one, halfOrder, new(big.Int).Add(halfOrder, one),
		new(big.Int).Sub(orderN, one), orderN, new(big.Int).Add(orderN, one),
		new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)}
	for i := 0; i < 64; i++ {
		var b [32]byte
		rng.Read(b[:])
		vals = append(vals, new(big.Int).SetBytes(b[:]))
	}
	n := 0
	for _, r := range vals {
		for _, s := range vals {
			for _, v := range []byte{0, 1, 2, 3, 27, 28} {
				var rb, sb [32]byte
				copy(rb[:], fill32(r))
				copy(sb[:], fill32(s))
				for _, c := range []struct {
					rule   txsig.Rule
					strict bool
				}{{txsig.Strict, true}, {txsig.RecoveryCompatible, false}} {
					_, err := txsig.ParseValues(rb, sb, v, c.rule)
					if (err == nil) != validValues(v, r, s, c.strict) {
						t.Fatalf("r=%x s=%x v=%d strict=%v: SILA %v", r, s, v, c.strict, err == nil)
					}
					n++
				}
			}
		}
	}
	t.Logf("%d (r, s, v, rule) combinations agree", n)
}

// Legacy-offset (27/28) and chain-bound (v + 35 + 2·chainID) values, end
// to end: SILA signs a digest, the encoded value follows the written
// formula (math/big), decodes back only for the same chain, and
// txsig.Recover returns the key that libsecp256k1 recovers. A high-S form
// is rejected by txsig Strict and recovered identically by txsig
// RecoveryCompatible and libsecp256k1. (No transaction encoding is
// involved: SILA's is not yet specified, contract §7.)
func TestParityTransactionRecoveryValues(t *testing.T) {
	rng := rand.New(rand.NewSource(103))
	type hcase struct {
		h   [32]byte
		hb  []byte
		pub sila.PublicKey
		r32 [32]byte
		s32 [32]byte
		dv  byte
	}
	var hcs []hcase
	for i := 0; i < 200; i++ {
		priv, _, h := randomKeyAndDigest(t, rng)
		pub, _ := priv.PublicKey()
		chainID := uint64(rng.Int63n(1<<40) + 1)
		if i%4 == 0 {
			chainID = 1
		}
		sig, err := sila.Sign(priv, h)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := sig.RecoveryID()
		if v > 1 {
			t.Fatal("v >= 2 from Sign (probability 2^-127)")
		}
		rb, _ := sig.Recoverable()
		r32, s32 := sig.R(), sig.S()
		// Legacy offset form.
		lv, err := txsig.LegacyV(v)
		if err != nil || lv != v+27 {
			t.Fatalf("LegacyV(%d) = %d, %v", v, lv, err)
		}
		if dv, err := txsig.FromLegacyV(lv); err != nil || dv != v {
			t.Fatal("legacy value does not decode")
		}
		// Chain-bound form: v + 35 + 2·chainID, decoded only for chainID.
		cv, err := txsig.ChainV(v, chainID)
		want := new(big.Int).Add(big.NewInt(int64(v)+35), new(big.Int).Lsh(new(big.Int).SetUint64(chainID), 1))
		if err != nil || !want.IsUint64() || cv != want.Uint64() {
			t.Fatalf("ChainV(%d, %d) = %d, want %v (%v)", v, chainID, cv, want, err)
		}
		if dv, err := txsig.FromChainV(cv, chainID); err != nil || dv != v {
			t.Fatal("chain-bound value does not decode")
		}
		if _, err := txsig.FromChainV(cv, chainID+1); err == nil {
			t.Fatal("chain-bound value accepted for another chain")
		}
		rec, err := txsig.Recover(h, r32, s32, v, txsig.Strict)
		if err != nil || !rec.Equal(pub) {
			t.Fatal("txsig.Recover differs")
		}
		// High-S form: rejected by Strict, recovered by RecoveryCompatible.
		hs := new(big.Int).Sub(orderN, new(big.Int).SetBytes(s32[:]))
		hb := append([]byte(nil), rb[:]...)
		copy(hb[32:64], fill32(hs))
		hb[64] ^= 1
		var hs32 [32]byte
		hs.FillBytes(hs32[:])
		if _, err := txsig.Recover(h, r32, hs32, v^1, txsig.Strict); err == nil {
			t.Fatal("txsig Strict accepted high-S")
		}
		hcs = append(hcs, hcase{h, hb, pub, r32, hs32, v ^ 1})
	}
	reqs := make([]libsecpRequest, 0, 2*len(hcs))
	for _, c := range hcs {
		lo := append([]byte(nil), c.hb...)
		// The low-S original: undo the malleation.
		copy(lo[32:64], fill32(new(big.Int).Sub(orderN, new(big.Int).SetBytes(c.s32[:]))))
		lo[64] ^= 1
		reqs = append(reqs, libsecpRequest{Op: "recover", Msg: hx(c.h[:]), Sig: hx(lo)},
			libsecpRequest{Op: "recover", Msg: hx(c.h[:]), Sig: hx(c.hb)})
	}
	res := libsecp(t, reqs)
	for i, c := range hcs {
		u, _ := c.pub.Uncompressed()
		if isLibsecpError(res[2*i]) || res[2*i].Pub != hx(u[:]) {
			t.Fatalf("case %d: libsecp256k1 recovers another key", i)
		}
		spub, serr := txsig.Recover(c.h, c.r32, c.s32, c.dv, txsig.RecoveryCompatible)
		if serr != nil || isLibsecpError(res[2*i+1]) {
			t.Fatal("recovery-compatible high-S recovery failed")
		}
		su, _ := spub.Uncompressed()
		if res[2*i+1].Pub != hx(su[:]) || !spub.Equal(c.pub) {
			t.Fatal("recovery-compatible high-S keys differ")
		}
	}
}

// Hedged signing: the nonce of SignWithExtraEntropy equals decred's
// NonceRFC6979 with the same 32 bytes of extra data (the layout that
// libsecp256k1 also uses for its nonce-function data), checked through r.
// decred uses the unreduced digest, so digests are kept below n.
func TestParityHedgedNonce(t *testing.T) {
	rng := rand.New(rand.NewSource(104))
	for i := 0; i < 300; i++ {
		priv, kb, d := randomKeyAndDigest(t, rng)
		if new(big.Int).SetBytes(d[:]).Cmp(orderN) >= 0 {
			continue
		}
		var extra [32]byte
		rng.Read(extra[:])
		sig, err := sila.SignWithExtraEntropy(priv, d, extra)
		if err != nil {
			t.Fatal(err)
		}
		k := secp256k1.NonceRFC6979(kb[:], d[:], extra[:], nil, 0)
		var R secp256k1.JacobianPoint
		secp256k1.ScalarBaseMultNonConst(k, &R)
		R.ToAffine()
		var x [32]byte
		R.X.PutBytesUnchecked(x[:])
		r := new(big.Int).Mod(new(big.Int).SetBytes(x[:]), orderN)
		sr := sig.R()
		if r.Cmp(new(big.Int).SetBytes(sr[:])) != 0 {
			t.Fatalf("case %d: hedged nonce differs from decred NonceRFC6979", i)
		}
	}
}

// Private-key validation == libsecp256k1 seckey_verify on exactly 32 bytes
// (1 <= d < n).
func TestParityPrivateKeyValidation(t *testing.T) {
	rng := rand.New(rand.NewSource(105))
	one := big.NewInt(1)
	var inputs [][]byte
	for _, v := range []*big.Int{big.NewInt(0), one, big.NewInt(2), halfOrder, new(big.Int).Sub(orderN, one),
		orderN, new(big.Int).Add(orderN, one), new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)} {
		inputs = append(inputs, fill32(v))
	}
	for i := 0; i < 2000; i++ {
		b := make([]byte, 32)
		rng.Read(b)
		if i%4 == 0 {
			for j := 0; j < 16; j++ {
				b[j] = 0xff // near or above n
			}
		}
		inputs = append(inputs, b)
	}
	inputs = append(inputs, nil, make([]byte, 31), append(fill32(one), 0), append([]byte{0}, fill32(one)...))
	reqs := make([]libsecpRequest, len(inputs))
	for i, in := range inputs {
		reqs[i] = libsecpRequest{Op: "seckey", Key: hx(in)}
	}
	res := libsecp(t, reqs)
	for i, in := range inputs {
		_, serr := sila.ParsePrivateKey(in)
		if res[i].OK != (serr == nil) {
			t.Fatalf("%x: libsecp256k1 %v, SILA err=%v", in, res[i].OK, serr)
		}
	}
}

// Public-key derivation and encodings == libsecp256k1 pubkey_create and
// serialize; parsing == libsecp256k1 pubkey_parse restricted to the SEC 1
// prefixes 0x02/0x03 (33 bytes) and 0x04 (65 bytes) — SILA, like decred,
// rejects the hybrid 0x06/0x07 form that libsecp256k1 also accepts — on
// valid, corrupted, off-curve, out-of-range and wrong-prefix inputs.
func TestParityPublicKeys(t *testing.T) {
	rng := rand.New(rand.NewSource(106))
	p, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	var inputs [][]byte
	var keyReqs []libsecpRequest
	var encs [][2][]byte
	for i := 0; i < 500; i++ {
		priv, kb, _ := randomKeyAndDigest(t, rng)
		pub, _ := priv.PublicKey()
		u, _ := pub.Uncompressed()
		c, _ := pub.Compressed()
		keyReqs = append(keyReqs, libsecpRequest{Op: "pubkey", Key: hx(kb[:])})
		encs = append(encs, [2][]byte{u[:], c[:]})
		inputs = append(inputs, u[:], c[:])
		// Prefix variants, a flipped bit, coordinates moved out of range.
		for _, pre := range []byte{0, 1, 2, 3, 4, 5, 6, 7} {
			v := append([]byte(nil), u[:]...)
			v[0] = pre
			inputs = append(inputs, v)
			w := append([]byte(nil), c[:]...)
			w[0] = pre
			inputs = append(inputs, w)
		}
		f := append([]byte(nil), u[:]...)
		f[1+rng.Intn(64)] ^= 1 << uint(rng.Intn(8))
		inputs = append(inputs, f)
		x := new(big.Int).SetBytes(u[1:33])
		if xp := new(big.Int).Add(x, p); xp.BitLen() <= 256 {
			o := append([]byte(nil), u[:]...)
			copy(o[1:33], fill32(xp))
			inputs = append(inputs, o)
			oc := append([]byte(nil), c[:]...)
			copy(oc[1:33], fill32(xp))
			inputs = append(inputs, oc)
		}
		y := new(big.Int).SetBytes(u[33:65])
		if yp := new(big.Int).Add(y, p); yp.BitLen() <= 256 {
			o := append([]byte(nil), u[:]...)
			copy(o[33:65], fill32(yp))
			inputs = append(inputs, o)
		}
	}
	for i := 0; i < 500; i++ {
		r := make([]byte, 33)
		rng.Read(r[1:])
		r[0] = 2 + byte(i&1)
		inputs = append(inputs, r) // random x: on the curve about half the time
	}
	inputs = append(inputs, []byte{0}, make([]byte, 65), make([]byte, 33))
	kres := libsecp(t, keyReqs)
	for i, e := range encs {
		if kres[i].U != hx(e[0]) || kres[i].C != hx(e[1]) {
			t.Fatalf("public key encodings differ for case %d", i)
		}
	}
	reqs := make([]libsecpRequest, len(inputs))
	for i, in := range inputs {
		reqs[i] = libsecpRequest{Op: "parsepub", Pub: hx(in)}
	}
	res := libsecp(t, reqs)
	accepted := 0
	for i, in := range inputs {
		sec1 := (len(in) == 33 && (in[0] == 2 || in[0] == 3)) || (len(in) == 65 && in[0] == 4)
		lok := !isLibsecpError(res[i]) && sec1
		k, err := sila.ParsePublicKey(in)
		if lok != (err == nil) {
			t.Fatalf("%x: libsecp256k1 %v, SILA %v", in, lok, err == nil)
		}
		if lok {
			accepted++
			// Both decode to the same point.
			sx, sy, _ := k.Coordinates()
			if res[i].U != "04"+hx(sx[:])+hx(sy[:]) {
				t.Fatalf("%x decodes to different points", in)
			}
		}
	}
	t.Logf("%d inputs, %d accepted by both, the rest rejected by both", len(inputs), accepted)
}

// The y-parity compact form of txsig == r || (recid·2^255 + s) built from
// libsecp256k1's own recoverable signature (recid 0 or 1), and it decodes
// back to a signature that recovers the libsecp256k1 key.
func TestParityCompactYParity(t *testing.T) {
	rng := rand.New(rand.NewSource(107))
	type sample struct {
		priv *sila.PrivateKey
		d    [32]byte
	}
	var cases []sample
	var reqs []libsecpRequest
	for i := 0; i < 500; i++ {
		priv, kb, d := randomKeyAndDigest(t, rng)
		cases = append(cases, sample{priv, d})
		reqs = append(reqs, libsecpRequest{Op: "sign", Key: hx(kb[:]), Msg: hx(d[:])}, libsecpRequest{Op: "pubkey", Key: hx(kb[:])})
	}
	res := libsecp(t, reqs)
	parity := [2]int{}
	for i, c := range cases {
		lib := res[2*i].bytes(t, res[2*i].Sig)
		if lib[64] > 1 {
			continue
		}
		parity[lib[64]]++
		want := append([]byte(nil), lib[:64]...)
		want[32] |= lib[64] << 7
		sig, _ := sila.Sign(c.priv, c.d)
		got, err := txsig.CompactYParity(sig)
		if err != nil || !bytes.Equal(got[:], want) {
			t.Fatalf("case %d: compact form %x, from libsecp256k1 %x (%v)", i, got, want, err)
		}
		back, err := txsig.ParseCompactYParity(want)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := sila.RecoverPublicKey(c.d, back)
		u, _ := rec.Uncompressed()
		if err != nil || hx(u[:]) != res[2*i+1].U {
			t.Fatalf("case %d: decoded compact form does not recover the libsecp256k1 key", i)
		}
	}
	if parity[0] < 100 || parity[1] < 100 {
		t.Fatalf("parities not both covered: %v", parity)
	}
}

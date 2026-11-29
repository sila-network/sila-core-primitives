// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package referencecompare

// Differential tests of SILA secp256k1 against two independent external
// implementations, used here only as test oracles:
//
//   - libsecp256k1 (C, bitcoin-core/secp256k1), called through
//     libsecp256k1_oracle.py (the cffi bindings of the coincurve package,
//     which bundle the library);
//   - decred dcrd secp256k1/v4 v4.0.1 (pure Go).
//
// Both produce deterministic RFC 6979 low-S signatures. The SILA signature
// (r, s, v) must be byte-identical to libsecp256k1 for every digest, and to
// decred for digests below n (see TestSecp256k1DigestAboveOrder).

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	decredecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	sila "github.com/sila-network/sila-core-primitives/secp256k1"
)

var orderN, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)

func randomKeyAndDigest(t *testing.T, rng *rand.Rand) (*sila.PrivateKey, [32]byte, [32]byte) {
	t.Helper()
	priv, err := sila.GeneratePrivateKey(rng)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := priv.Bytes()
	var d [32]byte
	rng.Read(d[:])
	return priv, kb, d
}

// libsecpRequest is one oracle request; see libsecp256k1_oracle.py.
type libsecpRequest struct {
	Op  string `json:"op"`
	Key string `json:"key,omitempty"`
	Msg string `json:"msg,omitempty"`
	Sig string `json:"sig,omitempty"`
	Pub string `json:"pub,omitempty"`
}

// libsecpResponse holds the fields any oracle operation returns.
type libsecpResponse struct {
	OK        bool   `json:"ok"`
	U         string `json:"u"`
	C         string `json:"c"`
	Sig       string `json:"sig"`
	Pub       string `json:"pub"`
	Err       string `json:"err"`
	Coincurve string `json:"coincurve"`
}

func (r libsecpResponse) bytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// libsecp runs the libsecp256k1 oracle on reqs and returns one response
// per request. The Python interpreter with coincurve installed is given by
// SILA_LIBSECP256K1_PYTHON. Without it the test is skipped, unless
// SILA_REQUIRE_ORACLES=1 (set in CI), which makes a missing oracle a
// failure.
func libsecp(t *testing.T, reqs []libsecpRequest) []libsecpResponse {
	t.Helper()
	py := os.Getenv("SILA_LIBSECP256K1_PYTHON")
	if py == "" {
		if os.Getenv("SILA_REQUIRE_ORACLES") == "1" {
			t.Fatal("SILA_LIBSECP256K1_PYTHON is not set but SILA_REQUIRE_ORACLES=1")
		}
		t.Skip("libsecp256k1 oracle not configured (set SILA_LIBSECP256K1_PYTHON)")
	}
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, r := range reqs {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(py, "-I", "libsecp256k1_oracle.py")
	cmd.Stdin = &in
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("libsecp256k1 oracle: %v\n%s", err, stderr.String())
	}
	var res []libsecpResponse
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		var r libsecpResponse
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		res = append(res, r)
	}
	if len(res) != len(reqs) {
		t.Fatalf("libsecp256k1 oracle answered %d of %d requests", len(res), len(reqs))
	}
	return res
}

func hx(b []byte) string { return hex.EncodeToString(b) }

// TestLibsecp256k1OracleIdentity records which library build answered and
// checks it against a published fact (the generator point is 1·G), so a
// misconfigured oracle cannot pass silently.
func TestLibsecp256k1OracleIdentity(t *testing.T) {
	one := make([]byte, 32)
	one[31] = 1
	res := libsecp(t, []libsecpRequest{{Op: "info"}, {Op: "pubkey", Key: hx(one)}})
	t.Logf("libsecp256k1 oracle: coincurve %s", res[0].Coincurve)
	const g = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	if res[1].U != g {
		t.Fatalf("oracle returns %s for 1·G", res[1].U)
	}
}

func TestSecp256k1SignaturesMatchLibsecp256k1AndDecred(t *testing.T) {
	rng := rand.New(rand.NewSource(20261109))
	type sample struct {
		priv *sila.PrivateKey
		kb   [32]byte
		d    [32]byte
	}
	var cases []sample
	var reqs []libsecpRequest
	for i := 0; i < 1000; i++ {
		priv, kb, d := randomKeyAndDigest(t, rng)
		cases = append(cases, sample{priv, kb, d})
		reqs = append(reqs, libsecpRequest{Op: "sign", Key: hx(kb[:]), Msg: hx(d[:])}, libsecpRequest{Op: "pubkey", Key: hx(kb[:])})
	}
	// Second round: libsecp256k1 verifies and recovers the SILA signatures.
	silaRecs := make([][65]byte, len(cases))
	for i, c := range cases {
		sig, err := sila.Sign(c.priv, c.d)
		if err != nil {
			t.Fatal(err)
		}
		silaRecs[i], _ = sig.Recoverable()
	}
	res := libsecp(t, reqs)
	var reqs2 []libsecpRequest
	for i, c := range cases {
		silaRec := silaRecs[i]
		libSig := res[2*i].bytes(t, res[2*i].Sig)
		libPub := res[2*i+1].bytes(t, res[2*i+1].U)
		if !bytes.Equal(libSig, silaRec[:]) {
			t.Fatalf("case %d: SILA %x != libsecp256k1 %x", i, silaRec, libSig)
		}

		// decred: header (27 + recid [+4 if compressed]) || r || s; equal for
		// digests < n (practically all random digests).
		dk := secp256k1.PrivKeyFromBytes(c.kb[:])
		dc := decredecdsa.SignCompact(dk, c.d[:], false)
		dv := dc[0] - 27
		if new(big.Int).SetBytes(c.d[:]).Cmp(orderN) < 0 && (!bytes.Equal(dc[1:], silaRec[:64]) || dv != silaRec[64]) {
			t.Fatalf("case %d: SILA %x != decred %x", i, silaRec, dc)
		}

		// Public keys agree.
		pub, _ := c.priv.PublicKey()
		pu, _ := pub.Uncompressed()
		if !bytes.Equal(libPub, pu[:]) || !bytes.Equal(dk.PubKey().SerializeUncompressed(), pu[:]) {
			t.Fatalf("case %d: public key mismatch", i)
		}
		dpub, _, err := decredecdsa.RecoverCompact(dc, c.d[:])
		if err != nil || !bytes.Equal(dpub.SerializeUncompressed(), pu[:]) {
			t.Fatal("decred recovery")
		}
		ls, err := sila.ParseRecoverableSignature(libSig)
		if err != nil || !sila.Verify(pub, c.d, ls) {
			t.Fatal("SILA rejects libsecp256k1 signature")
		}
		sk, err := sila.RecoverPublicKey(c.d, ls)
		if err != nil || !sk.Equal(pub) {
			t.Fatal("SILA recovery of libsecp256k1 signature")
		}
		reqs2 = append(reqs2, libsecpRequest{Op: "verify", Pub: hx(pu[:]), Msg: hx(c.d[:]), Sig: hx(silaRec[:64])},
			libsecpRequest{Op: "recover", Msg: hx(c.d[:]), Sig: hx(silaRec[:])})
	}
	// Cross verification and recovery of the SILA signatures by libsecp256k1.
	res2 := libsecp(t, reqs2)
	for i := range cases {
		if !res2[2*i].OK {
			t.Fatalf("case %d: libsecp256k1 rejects SILA signature", i)
		}
		pub, _ := cases[i].priv.PublicKey()
		pu, _ := pub.Uncompressed()
		if res2[2*i+1].Err != "" || res2[2*i+1].Pub != hx(pu[:]) {
			t.Fatalf("case %d: libsecp256k1 recovery of SILA signature", i)
		}
	}
}

// For digests >= n, RFC 6979 §2.3.4 feeds bits2octets(h) = int(h) mod n to
// the nonce generator. SILA and libsecp256k1 both do this and must stay
// byte-identical; decred v4.0.1 feeds the raw digest bytes, so its nonce
// (and r) differs. Every signature must still verify under every
// implementation. This was measured: 50/50 equal to libsecp256k1, 0/50 to
// decred.
func TestSecp256k1DigestAboveOrder(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	type sample struct {
		priv *sila.PrivateKey
		kb   [32]byte
		d    [32]byte
		rc   [65]byte
		pu   [65]byte
	}
	var cases []sample
	var reqs []libsecpRequest
	for i := 0; i < 50; i++ {
		priv, kb, _ := randomKeyAndDigest(t, rng)
		var d [32]byte
		x := new(big.Int).Add(orderN, big.NewInt(int64(rng.Intn(1<<30))))
		x.FillBytes(d[:])
		sig, _ := sila.Sign(priv, d)
		rc, _ := sig.Recoverable()
		pub, _ := priv.PublicKey()
		pu, _ := pub.Uncompressed()
		cases = append(cases, sample{priv, kb, d, rc, pu})
		reqs = append(reqs, libsecpRequest{Op: "sign", Key: hx(kb[:]), Msg: hx(d[:])},
			libsecpRequest{Op: "verify", Pub: hx(pu[:]), Msg: hx(d[:]), Sig: hx(rc[:64])})
	}
	res := libsecp(t, reqs)
	for i, c := range cases {
		if res[2*i].Sig != hx(c.rc[:]) {
			t.Fatalf("case %d: SILA != libsecp256k1 for digest >= n", i)
		}
		if !res[2*i+1].OK {
			t.Fatal("libsecp256k1 rejects SILA signature (digest >= n)")
		}
		pub, _ := c.priv.PublicKey()
		dk := secp256k1.PrivKeyFromBytes(c.kb[:])
		dc := decredecdsa.SignCompact(dk, c.d[:], false)
		ds, err := sila.ParseRecoverableSignature(append(append([]byte{}, dc[1:]...), dc[0]-27))
		if err != nil || !sila.Verify(pub, c.d, ds) {
			t.Fatal("SILA rejects decred signature (digest >= n)")
		}
		if k, err := sila.RecoverPublicKey(c.d, ds); err != nil || !k.Equal(pub) {
			t.Fatal("SILA recovery of decred signature (digest >= n)")
		}
		var r, s secp256k1.ModNScalar
		r.SetByteSlice(c.rc[:32])
		s.SetByteSlice(c.rc[32:64])
		if !decredecdsa.NewSignature(&r, &s).Verify(c.d[:], dk.PubKey()) {
			t.Fatal("decred rejects SILA signature (digest >= n)")
		}
	}
}

// Negative differential: tampered and random signatures get the same
// verdict from SILA and libsecp256k1 (which also enforces low-S).
func TestSecp256k1VerifyVerdictsMatchLibsecp256k1(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	var reqs []libsecpRequest
	var silaOK []bool
	kinds := make([]int, 0, 2000)
	for i := 0; i < 2000; i++ {
		priv, _, d := randomKeyAndDigest(t, rng)
		pub, _ := priv.PublicKey()
		pu, _ := pub.Uncompressed()
		sig, _ := sila.Sign(priv, d)
		c, _ := sig.Compact()
		cand := c
		switch i % 5 {
		case 0: // unchanged
		case 1: // single bit flip
			cand[rng.Intn(64)] ^= 1 << uint(rng.Intn(8))
		case 2: // high-S malleation
			s := new(big.Int).SetBytes(cand[32:])
			new(big.Int).Sub(orderN, s).FillBytes(cand[32:])
		case 3: // random bytes
			rng.Read(cand[:])
		case 4: // wrong digest
			d[rng.Intn(32)] ^= 1
		}
		ok := false
		if s, err := sila.ParseSignature(cand[:]); err == nil {
			ok = sila.Verify(pub, d, s)
		}
		silaOK = append(silaOK, ok)
		kinds = append(kinds, i%5)
		reqs = append(reqs, libsecpRequest{Op: "verify", Pub: hx(pu[:]), Msg: hx(d[:]), Sig: hx(cand[:])})
	}
	res := libsecp(t, reqs)
	agreeReject, agreeAccept := 0, 0
	for i := range reqs {
		if silaOK[i] != res[i].OK {
			t.Fatalf("case %d (kind %d): SILA %v, libsecp256k1 %v for %s", i, kinds[i], silaOK[i], res[i].OK, reqs[i].Sig)
		}
		if silaOK[i] {
			agreeAccept++
		} else {
			agreeReject++
		}
	}
	if agreeAccept < 300 || agreeReject < 1000 {
		t.Fatalf("unbalanced test: %d accepts, %d rejects", agreeAccept, agreeReject)
	}
}

// Public-key parsing agrees with decred on valid and invalid SEC 1 input
// (decred also rejects hybrid 0x06/0x07 encodings).
func TestSecp256k1PublicKeyParsingMatchesDecred(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	for i := 0; i < 4000; i++ {
		var in []byte
		priv, _, _ := randomKeyAndDigest(t, rng)
		pub, _ := priv.PublicKey()
		switch i % 4 {
		case 0:
			c, _ := pub.Compressed()
			in = c[:]
		case 1:
			u, _ := pub.Uncompressed()
			in = u[:]
		case 2: // random x with a valid prefix: about half are on the curve
			in = make([]byte, 33)
			rng.Read(in)
			in[0] = 2 + byte(rng.Intn(2))
		case 3: // corrupted uncompressed key
			u, _ := pub.Uncompressed()
			u[1+rng.Intn(64)] ^= 1 << uint(rng.Intn(8))
			in = u[:]
		}
		sp, serr := sila.ParsePublicKey(in)
		dp, derr := secp256k1.ParsePubKey(in)
		if (serr == nil) != (derr == nil) {
			t.Fatalf("case %d: SILA err=%v decred err=%v for %x", i, serr, derr, in)
		}
		if serr == nil {
			u, _ := sp.Uncompressed()
			if !bytes.Equal(u[:], dp.SerializeUncompressed()) {
				t.Fatalf("case %d: decoded points differ", i)
			}
		}
	}
}

// isLibsecpError reports whether a response is an oracle error.
func isLibsecpError(r libsecpResponse) bool { return strings.TrimSpace(r.Err) != "" }

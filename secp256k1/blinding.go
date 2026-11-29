// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package secp256k1

// Side-channel blinding for the secret-dependent computations (finding
// S-8 in docs/SECP256K1-SECURITY-REVIEW.md).
//
// The constant-time code has no secret-dependent branch or memory access
// (checked on the compiled code), but processors may still take slightly
// different time depending on the operand VALUES (data-dependent
// instruction timing, which Arm only rules out under PSTATE.DIT and x86
// only under DOIT). Blinding makes the operands that reach the arithmetic
// statistically independent of the secret, whatever the processor does:
//
//   - k·G (and d·G) is computed as (k + t)·G + (−t·G) for a secret t
//     that is fresh for every computation (derived with HMAC from the
//     secret RFC 6979 key, or from the private key, and fresh random
//     bytes; finding S-20): the digits processed by the fixed-base
//     multiplication, and with them the selected table points that enter
//     its field multiplications, are those of k + t and t, which change
//     with every call, also for a repeated nonce;
//   - the nonce is created as shares k = k1 + k2 (canonical domain, no
//     multiplication); k⁻¹·e is computed as (k1·ρ + k2·ρ)⁻¹·(ρ·e) for a
//     per-signature secret ρ derived from the RFC 6979 state, so neither k
//     nor k⁻¹ is ever a multiplication operand;
//   - the private key is stored as shares d = d1 + d2 (privatekey.go).
//
// Neither changes any result: (k + t)·G − t·G = k·G and (k·ρ)⁻¹·ρ = k⁻¹,
// so signatures stay byte-identical to deterministic RFC 6979.

import (
	cryptorand "crypto/rand"
	"io"
)

// randomSource is the randomness used for the fresh per-call bytes and
// for private-key masks. It is crypto/rand.Reader; tests replace it to
// exercise the failure paths.
var randomSource io.Reader = cryptorand.Reader

// scalarBaseMultShares sets r = (c1 + c2)·G for a secret given as two
// canonical shares, blinded by the secret t (canonical, < n), which the
// caller makes fresh for every call (finding S-20). It computes
// ((c1 + t) + c2)·G + (−t·G): the sum is formed with modular additions
// only (no multiplication takes it as an operand), and both fixed-base
// multiplications run with the projective randomiser lambda (fresh per
// call; see scalarBaseMultCanonical). The table points selected by the
// digits of c1 + t + c2 and of t, which enter the field multiplications
// unrandomised, therefore change with t, also when c1 + c2 repeats.
// t = 0 is valid (0·G is the identity, handled by the complete formulas).
// Constant time.
func (r *point) scalarBaseMultShares(c1, c2, t *limbs, lambda *fieldElement) *point {
	var s limbs
	var tG point
	scalarN.add(&s, c1, t)
	scalarN.add(&s, &s, c2)
	r.scalarBaseMultCanonical(&s, lambda)
	tG.scalarBaseMultCanonical(t, lambda)
	tG.neg(&tG)
	r.add(r, &tG)
	clear(s[:])
	return r
}

// scalarBaseMultSharesPair computes k·G twice for the fault check of Sign
// (findings S-18, S-20), for a secret k = c1 + c2 given as canonical shares
// and a fresh secret blinding t (canonical, < n):
//
//	r1 = (c1 + t + c2)·G − T,  r2 = (c1 − t + c2)·G + T,  T = t·G.
//
// The three fixed-base multiplications take the digits of k + t, k − t
// and t, which all change with t (also for a repeated k), and the two
// results share no intermediate value other than T, which enters them
// with opposite signs: a wrong T' = T + E gives r1 = k·G − E and
// r2 = k·G + E, which differ for every E ≠ 0 (the group has prime order),
// so a fault in T is detected like a fault in either multiplication.
// lambda1 randomises the multiplications of r1 and T, lambda2 that of r2.
// The sums are formed with modular additions and subtractions only.
// Constant time.
func scalarBaseMultSharesPair(r1, r2 *point, c1, c2, t *limbs, lambda1, lambda2 *fieldElement) {
	var s limbs
	var tG, negT point
	scalarN.add(&s, c1, t)
	scalarN.add(&s, &s, c2)
	r1.scalarBaseMultCanonical(&s, lambda1)
	scalarN.sub(&s, c1, t)
	scalarN.add(&s, &s, c2)
	r2.scalarBaseMultCanonical(&s, lambda2)
	tG.scalarBaseMultCanonical(t, lambda1)
	negT.neg(&tG)
	r1.add(r1, &negT)
	r2.add(r2, &tG)
	clear(s[:])
}

// projectiveRandomiser returns the field element m (a secret mask below n,
// hence below p) or 1 when m = 0, in constant time.
func projectiveRandomiser(m *limbs) fieldElement {
	var f fieldElement
	f.v = *m
	one := fieldFromUint(1)
	f.selectFrom(&one, &f, f.isZero())
	return f
}

// invMaskedShares sets z = (k·rho)⁻¹ for a secret k given as shares
// k = k1 + k2 and a secret, non-zero rho: it computes t = k1·rho + k2·rho
// (multiplications of pseudo-random shares) and inverts t, which is
// uniformly distributed for every k. k itself is never a multiplication
// operand. Multiplying the result by rho gives k⁻¹ (constant time).
func (z *scalar) invMaskedShares(k1, k2, rho *scalar) *scalar {
	var t, u scalar
	t.mul(k1, rho)
	u.mul(k2, rho)
	t.add(&t, &u)
	z.inv(&t)
	t.zero()
	u.zero()
	return z
}

// derivedMaskLimbs returns a secret mask in [0, n), canonical limbs,
// derived from a 32-byte secret seed with a domain-separated HMAC-SHA-256
// (no multiplication).
//
// fresh, when not nil, is mixed into the HMAC message: the per-signature
// random bytes that make the masks of repeated signatures over the same
// key and digest independent (findings S-12, S-13).
func derivedMaskLimbs(seed *[32]byte, label byte, fresh *[32]byte) limbs {
	in := [1]byte{label}
	var fr []byte
	if fresh != nil {
		fr = fresh[:]
	}
	h := hmacSHA256(seed, []byte("SILA-secp256k1-mask"), in[:], fr)
	m := limbsFromBytes(&h)
	scalarN.reduceOnce(&m, &m, 0) // any 256-bit value is < 2n
	clear(h[:])
	return m
}

// derivedBlinding returns a secret scalar in [1, n-1] derived from a
// 32-byte secret seed with a domain-separated HMAC-SHA-256: the
// per-signature inversion blinding rho.
//
// fresh, when not nil, is mixed into the HMAC message (see
// derivedMaskLimbs).
func derivedBlinding(seed *[32]byte, label byte, fresh *[32]byte) scalar {
	var s scalar
	in := [1]byte{label}
	var fr []byte
	if fresh != nil {
		fr = fresh[:]
	}
	h := hmacSHA256(seed, []byte("SILA-secp256k1-blinding"), in[:], fr)
	for ctr := byte(0); ; ctr++ {
		if s.setBytesCanonical(&h)&(1^s.isZero()) == 1 {
			break
		}
		// Probability about 2^-128: derive again.
		c := [1]byte{ctr}
		h = hmacSHA256(seed, h[:], c[:])
	}
	clear(h[:])
	return s
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Ibrahim

package secp256k1

// 320-bit two's-complement helpers for the divstep inversions
// (inv_ct.go, constant time; vartime_inv.go, public inputs only). Every
// function here is straight-line and branch-free.

import "math/bits"

// wide is a 320-bit two's-complement integer, little-endian words.
type wide [5]uint64

func wideFromLimbs(x *limbs) wide { return wide{x[0], x[1], x[2], x[3], 0} }

func wideAdd(a, b *wide) wide {
	var r wide
	var c uint64
	r[0], c = bits.Add64(a[0], b[0], 0)
	r[1], c = bits.Add64(a[1], b[1], c)
	r[2], c = bits.Add64(a[2], b[2], c)
	r[3], c = bits.Add64(a[3], b[3], c)
	r[4], _ = bits.Add64(a[4], b[4], c)
	return r
}

func wideSub(a, b *wide) wide {
	var r wide
	var c uint64
	r[0], c = bits.Sub64(a[0], b[0], 0)
	r[1], c = bits.Sub64(a[1], b[1], c)
	r[2], c = bits.Sub64(a[2], b[2], c)
	r[3], c = bits.Sub64(a[3], b[3], c)
	r[4], _ = bits.Sub64(a[4], b[4], c)
	return r
}

// wideMulWord returns a·k mod 2^320 for an unsigned word k.
func wideMulWord(a *wide, k uint64) wide {
	h0, l0 := bits.Mul64(a[0], k)
	h1, l1 := bits.Mul64(a[1], k)
	h2, l2 := bits.Mul64(a[2], k)
	h3, l3 := bits.Mul64(a[3], k)
	var r wide
	var c uint64
	r[0] = l0
	r[1], c = bits.Add64(l1, h0, 0)
	r[2], c = bits.Add64(l2, h1, c)
	r[3], c = bits.Add64(l3, h2, c)
	r[4] = a[4]*k + h3 + c
	return r
}

// wideMulAdd returns a + k·m mod 2^320 for m < 2^256 and an unsigned k.
func wideMulAdd(a *wide, m *limbs, k uint64) wide {
	h0, l0 := bits.Mul64(m[0], k)
	h1, l1 := bits.Mul64(m[1], k)
	h2, l2 := bits.Mul64(m[2], k)
	h3, l3 := bits.Mul64(m[3], k)
	var r wide
	var c uint64
	r[0], c = bits.Add64(a[0], l0, 0)
	r[1], c = bits.Add64(a[1], l1, c)
	r[2], c = bits.Add64(a[2], l2, c)
	r[3], c = bits.Add64(a[3], l3, c)
	r[4] = a[4] + h3 + c
	r[1], c = bits.Add64(r[1], h0, 0)
	r[2], c = bits.Add64(r[2], h1, c)
	r[3], c = bits.Add64(r[3], h2, c)
	r[4] += c
	return r
}

// wideShr62 returns a / 2^62 (arithmetic shift; exact when the low 62 bits
// are zero).
func wideShr62(a *wide) wide {
	return wide{
		a[0]>>62 | a[1]<<2,
		a[1]>>62 | a[2]<<2,
		a[2]>>62 | a[3]<<2,
		a[3]>>62 | a[4]<<2,
		uint64(int64(a[4]) >> 62),
	}
}

// inv62 returns m^-1 mod 2^62 for odd m (Newton iteration).
func inv62(m0 uint64) uint64 {
	inv := uint64(1)
	for i := 0; i < 6; i++ {
		inv *= 2 - m0*inv
	}
	return inv & (1<<62 - 1)
}

var (
	fieldPInv62  = inv62(fieldP.m[0])
	scalarNInv62 = inv62(scalarN.m[0])
	// scalarR3 is R^3 mod n (R = 2^256): Montgomery-multiplying the plain
	// inverse of a Montgomery value aR by R^3 gives a^-1·R.
	scalarR3 = func() limbs {
		var r3 limbs
		scalarN.mul(&r3, &scalarN.r2, &scalarN.r2) // R^4/R = R^3
		return r3
	}()
)

// s62 is a signed integer sum v[i]·2^(62·i) for the divstep inversions:
// v[0..3] in [0, 2^62), v[4] signed. Products of a 62-bit limb and a
// matrix entry (|u| <= 2^62) are accumulated in 128 bits and shifted by
// 62, so the updates need no carry chain across the limbs (the 64-bit
// wide form above needs one per word). Every function here is
// straight-line and branch-free (no loop).
type s62 [5]int64

const mask62 = 1<<62 - 1

func s62FromLimbs(x *limbs) s62 {
	return s62{
		int64(x[0] & mask62),
		int64((x[0]>>62 | x[1]<<2) & mask62),
		int64((x[1]>>60 | x[2]<<4) & mask62),
		int64((x[2]>>58 | x[3]<<6) & mask62),
		int64(x[3] >> 56),
	}
}

// s62ToLimbs returns a for 0 <= a < 2^256.
func s62ToLimbs(a *s62) limbs {
	v0, v1, v2, v3, v4 := uint64(a[0]), uint64(a[1]), uint64(a[2]), uint64(a[3]), uint64(a[4])
	return limbs{v0 | v1<<62, v1>>2 | v2<<60, v2>>4 | v3<<58, v3>>6 | v4<<56}
}

// mulAcc returns (hi, lo) + a·b for a 128-bit two's-complement (hi, lo)
// and signed a, b.
func mulAcc(hi int64, lo uint64, a, b int64) (int64, uint64) {
	h, l := bits.Mul64(uint64(a), uint64(b))
	h -= uint64(a>>63) & uint64(b)
	h -= uint64(b>>63) & uint64(a)
	var c uint64
	lo, c = bits.Add64(lo, l, 0)
	return hi + int64(h) + int64(c), lo
}

// shr62 returns (hi, lo) >> 62 (arithmetic).
func shr62(hi int64, lo uint64) (int64, uint64) {
	return hi >> 62, lo>>62 | uint64(hi)<<2
}

// s62Update sets (a, b) <- (u·a + v·b, q·a + r·b) / 2^62 for a transition
// matrix whose combinations are divisible by 2^62 (the f, g update of a
// divstep batch).
func s62Update(a, b *s62, u, v, q, r int64) {
	ah, al := mulAcc(0, 0, u, a[0])
	ah, al = mulAcc(ah, al, v, b[0])
	bh, bl := mulAcc(0, 0, q, a[0])
	bh, bl = mulAcc(bh, bl, r, b[0])
	ah, al = shr62(ah, al)
	bh, bl = shr62(bh, bl)
	ah, al = mulAcc(ah, al, u, a[1])
	ah, al = mulAcc(ah, al, v, b[1])
	bh, bl = mulAcc(bh, bl, q, a[1])
	bh, bl = mulAcc(bh, bl, r, b[1])
	a[0], b[0] = int64(al&mask62), int64(bl&mask62)
	ah, al = shr62(ah, al)
	bh, bl = shr62(bh, bl)
	ah, al = mulAcc(ah, al, u, a[2])
	ah, al = mulAcc(ah, al, v, b[2])
	bh, bl = mulAcc(bh, bl, q, a[2])
	bh, bl = mulAcc(bh, bl, r, b[2])
	a[1], b[1] = int64(al&mask62), int64(bl&mask62)
	ah, al = shr62(ah, al)
	bh, bl = shr62(bh, bl)
	ah, al = mulAcc(ah, al, u, a[3])
	ah, al = mulAcc(ah, al, v, b[3])
	bh, bl = mulAcc(bh, bl, q, a[3])
	bh, bl = mulAcc(bh, bl, r, b[3])
	a[2], b[2] = int64(al&mask62), int64(bl&mask62)
	ah, al = shr62(ah, al)
	bh, bl = shr62(bh, bl)
	ah, al = mulAcc(ah, al, u, a[4])
	ah, al = mulAcc(ah, al, v, b[4])
	bh, bl = mulAcc(bh, bl, q, a[4])
	bh, bl = mulAcc(bh, bl, r, b[4])
	a[3], b[3] = int64(al&mask62), int64(bl&mask62)
	ah, al = shr62(ah, al)
	bh, bl = shr62(bh, bl)
	a[4], b[4] = int64(al), int64(bl)
}

// s62UpdateMod sets (d, e) <- (u·d + v·e + md·m, q·d + r·e + me·m) / 2^62,
// with md, me in [0, 2^62) chosen so that the numerators are divisible by
// 2^62 (mInv62 = m^-1 mod 2^62), and then brings each result from
// (-m, 2m) into (-m, m) with one conditional subtraction of m. For
// -m < d, e < m and |u| + |v|, |q| + |r| <= 2^62 the numerators lie in
// (-2^62·m, 2^63·m).
func s62UpdateMod(d, e *s62, u, v, q, r int64, m *s62, mInv62 uint64) {
	dh, dl := mulAcc(0, 0, u, d[0])
	dh, dl = mulAcc(dh, dl, v, e[0])
	eh, el := mulAcc(0, 0, q, d[0])
	eh, el = mulAcc(eh, el, r, e[0])
	md := int64((-dl * mInv62) & mask62)
	me := int64((-el * mInv62) & mask62)
	dh, dl = mulAcc(dh, dl, md, m[0])
	eh, el = mulAcc(eh, el, me, m[0])
	dh, dl = shr62(dh, dl)
	eh, el = shr62(eh, el)
	var x, y s62
	dh, dl = mulAcc(dh, dl, u, d[1])
	dh, dl = mulAcc(dh, dl, v, e[1])
	dh, dl = mulAcc(dh, dl, md, m[1])
	eh, el = mulAcc(eh, el, q, d[1])
	eh, el = mulAcc(eh, el, r, e[1])
	eh, el = mulAcc(eh, el, me, m[1])
	x[0], y[0] = int64(dl&mask62), int64(el&mask62)
	dh, dl = shr62(dh, dl)
	eh, el = shr62(eh, el)
	dh, dl = mulAcc(dh, dl, u, d[2])
	dh, dl = mulAcc(dh, dl, v, e[2])
	dh, dl = mulAcc(dh, dl, md, m[2])
	eh, el = mulAcc(eh, el, q, d[2])
	eh, el = mulAcc(eh, el, r, e[2])
	eh, el = mulAcc(eh, el, me, m[2])
	x[1], y[1] = int64(dl&mask62), int64(el&mask62)
	dh, dl = shr62(dh, dl)
	eh, el = shr62(eh, el)
	dh, dl = mulAcc(dh, dl, u, d[3])
	dh, dl = mulAcc(dh, dl, v, e[3])
	dh, dl = mulAcc(dh, dl, md, m[3])
	eh, el = mulAcc(eh, el, q, d[3])
	eh, el = mulAcc(eh, el, r, e[3])
	eh, el = mulAcc(eh, el, me, m[3])
	x[2], y[2] = int64(dl&mask62), int64(el&mask62)
	dh, dl = shr62(dh, dl)
	eh, el = shr62(eh, el)
	dh, dl = mulAcc(dh, dl, u, d[4])
	dh, dl = mulAcc(dh, dl, v, e[4])
	dh, dl = mulAcc(dh, dl, md, m[4])
	eh, el = mulAcc(eh, el, q, d[4])
	eh, el = mulAcc(eh, el, r, e[4])
	eh, el = mulAcc(eh, el, me, m[4])
	x[3], y[3] = int64(dl&mask62), int64(el&mask62)
	dh, dl = shr62(dh, dl)
	eh, el = shr62(eh, el)
	x[4], y[4] = int64(dl), int64(el)
	s62ReduceOnce(d, &x, m)
	s62ReduceOnce(e, &y, m)
}

// s62ReduceOnce sets z = a - m if a >= m, else z = a, for -m < a < 2m.
func s62ReduceOnce(z, a, m *s62) {
	var t s62
	w := a[0] - m[0]
	t[0] = w & mask62
	w = a[1] - m[1] + w>>62
	t[1] = w & mask62
	w = a[2] - m[2] + w>>62
	t[2] = w & mask62
	w = a[3] - m[3] + w>>62
	t[3] = w & mask62
	t[4] = a[4] - m[4] + w>>62
	keep := t[4] >> 63 // all ones iff a - m < 0
	z[0] = t[0] ^ ((t[0] ^ a[0]) & keep)
	z[1] = t[1] ^ ((t[1] ^ a[1]) & keep)
	z[2] = t[2] ^ ((t[2] ^ a[2]) & keep)
	z[3] = t[3] ^ ((t[3] ^ a[3]) & keep)
	z[4] = t[4] ^ ((t[4] ^ a[4]) & keep)
}

// s62CondNegAddM returns (neg ? -a : a) mod m in [0, m) for -m < a < m,
// where neg is 0 or all ones.
func s62CondNegAddM(a *s62, neg int64, m *s62) limbs {
	var n s62
	w := (a[0] ^ neg) - neg
	n[0] = w & mask62
	w = (a[1] ^ neg) - neg + w>>62
	n[1] = w & mask62
	w = (a[2] ^ neg) - neg + w>>62
	n[2] = w & mask62
	w = (a[3] ^ neg) - neg + w>>62
	n[3] = w & mask62
	n[4] = (a[4] ^ neg) - neg + w>>62
	sign := n[4] >> 63 // all ones iff the result is negative: add m
	w = n[0] + m[0]&sign
	n[0] = w & mask62
	w = n[1] + m[1]&sign + w>>62
	n[1] = w & mask62
	w = n[2] + m[2]&sign + w>>62
	n[2] = w & mask62
	w = n[3] + m[3]&sign + w>>62
	n[3] = w & mask62
	n[4] = n[4] + m[4]&sign + w>>62
	out := s62ToLimbs(&n)
	clear(n[:])
	return out
}

// SPDX-License-Identifier: Apache-2.0

// Head-to-head benchmark: SILA keccak vs the legacy Keccak-256 of
// golang.org/x/crypto/sha3 (an independent implementation by the Go
// project). Both are driven through equivalent call patterns on identical
// inputs.
package referencecompare

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"

	sila "github.com/sila-network/sila-core-primitives/keccak"
	"golang.org/x/crypto/sha3"
)

var sizes = []int{32, 64, 128, 136, 256, 512, 1024, 4096, 16384, 65536, 1 << 20}

func input(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*131 + 7)
	}
	return b
}

var sink [32]byte

// xcryptoSum256 is the one-shot Keccak-256 of the reference implementation.
func xcryptoSum256(data []byte) (out [32]byte) {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	h.Sum(out[:0])
	return
}

// One-shot API: sila.Sum256 vs a fresh x/crypto legacy Keccak-256 hasher.
func BenchmarkOneShot(b *testing.B) {
	for _, n := range sizes {
		data := input(n)
		b.Run(fmt.Sprintf("impl=sila/size=%d", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				sink = sila.Sum256(data)
			}
		})
		b.Run(fmt.Sprintf("impl=xcrypto/size=%d", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				sink = xcryptoSum256(data)
			}
		})
	}
}

// Streaming API with a reused hasher: Reset/Write/Sum on both sides.
func BenchmarkStreaming(b *testing.B) {
	for _, n := range sizes {
		data := input(n)
		out := make([]byte, 0, 32)
		b.Run(fmt.Sprintf("impl=sila/size=%d", n), func(b *testing.B) {
			h := sila.New()
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				h.Reset()
				h.Write(data)
				out = h.Sum(out[:0])
			}
		})
		b.Run(fmt.Sprintf("impl=xcrypto/size=%d", n), func(b *testing.B) {
			h := sha3.NewLegacyKeccak256()
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				h.Reset()
				h.Write(data)
				out = h.Sum(out[:0])
			}
		})
	}
}

// Equivalence guard: benchmarks are meaningless if outputs differ.
func TestSameOutput(t *testing.T) {
	for n := 0; n <= 2048; n++ {
		d := input(n)
		s := sila.Sum256(d)
		g := xcryptoSum256(d)
		if s != g {
			t.Fatalf("mismatch at len %d", n)
		}
	}
}

// Randomized equivalence against the reference, one-shot and streaming
// with random chunking, up to ~70 KB per message.
func TestRandomAgainstReference(t *testing.T) {
	rng := rand.New(rand.NewSource(20261108))
	for iter := 0; iter < 2000; iter++ {
		n := rng.Intn(70000)
		if iter%2 == 0 {
			n = rng.Intn(4 * 136)
		}
		d := make([]byte, n)
		rng.Read(d)
		g := xcryptoSum256(d)
		s := sila.Sum256(d)
		if s != g {
			t.Fatalf("one-shot mismatch len=%d", n)
		}
		h := sila.New()
		for rest := d; len(rest) > 0; {
			k := 1 + rng.Intn(len(rest))
			h.Write(rest[:k])
			rest = rest[k:]
		}
		if !bytes.Equal(h.Sum(nil), g[:]) {
			t.Fatalf("streaming mismatch len=%d", n)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0

package keccak

import (
	"bytes"
	"math/rand"
	"sync"
	"testing"
)

// Inputs that start at every byte offset within a word must hash the same
// as an aligned copy (the kernels use unaligned 8-byte loads).
func TestUnalignedInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(21))
	buf := make([]byte, 8+5*Rate+8)
	rng.Read(buf)
	for _, n := range []int{0, 1, 8, Rate - 1, Rate, Rate + 1, 3*Rate + 5, 5 * Rate} {
		ref := Sum256(append([]byte(nil), buf[:n]...))
		for off := 0; off < 8; off++ {
			if Sum256(buf[off:off+n]) != Sum256(append([]byte(nil), buf[off:off+n]...)) {
				t.Fatalf("n=%d off=%d: unaligned result differs from aligned copy", n, off)
			}
		}
		if Sum256(buf[:n]) != ref {
			t.Fatal("aliasing changed result")
		}
	}
}

// Many goroutines hashing concurrently (one-shot and separate Digests)
// must each get the reference answer; run with -race in CI.
func TestConcurrentUse(t *testing.T) {
	rng := rand.New(rand.NewSource(22))
	msgs := make([][]byte, 64)
	want := make([][32]byte, len(msgs))
	for i := range msgs {
		msgs[i] = make([]byte, rng.Intn(4*Rate))
		rng.Read(msgs[i])
		want[i] = referenceSum(msgs[i])
	}
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			h := New()
			for iter := 0; iter < 200; iter++ {
				i := (g*31 + iter) % len(msgs)
				if Sum256(msgs[i]) != want[i] {
					errs <- "Sum256"
					return
				}
				h.Reset()
				h.Write(msgs[i])
				if !bytes.Equal(h.Sum(nil), want[i][:]) {
					errs <- "Digest"
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent %s mismatch", e)
	}
}

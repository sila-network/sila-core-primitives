// Separate module: the SILA module itself has no dependencies. This module
// exists only to compare SILA with independent implementations, used as
// test oracles and benchmark references (decred secp256k1, the Keccak-256
// of golang.org/x/crypto/sha3, and libsecp256k1 through
// libsecp256k1_oracle.py). It is never part of a SILA build.
module github.com/sila-network/sila-core-primitives/benchmarks/reference-compare

go 1.25.0

require (
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.0.1
	github.com/sila-network/sila-core-primitives v0.0.0
)

require (
	golang.org/x/crypto v0.55.0
	golang.org/x/sys v0.47.0 // indirect
)

replace github.com/sila-network/sila-core-primitives => ../..

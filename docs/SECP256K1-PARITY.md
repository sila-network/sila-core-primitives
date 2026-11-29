# SILA secp256k1 — functional parity matrix

This file records how the behaviour of the SILA packages `secp256k1`,
`txsig` and `account` was compared with independent reference
implementations. The references are used **only as test oracles** in the
separate module `benchmarks/reference-compare` (its own `go.mod`). The SILA
module has no third-party dependencies, contains no code from the
references, and works offline: it does not connect to, or depend on, any
blockchain network. `TestIndependentProductionCode` enforces this for the
production files (standard-library and SILA imports only, no external
project names, no requirements in `go.mod`).

References:

| Name in this file | What it is | Version |
|---|---|---|
| libsecp256k1 | bitcoin-core/secp256k1 (C), called directly through the cffi bindings of coincurve (MIT OR Apache-2.0) by `libsecp256k1_oracle.py` | as bundled in coincurve 21.0.0 |
| decred | `github.com/decred/dcrd/dcrec/secp256k1/v4` (pure Go) | v4.0.1 |
| x/crypto | the legacy Keccak-256 of `golang.org/x/crypto/sha3` (Go project) | v0.55.0 |
| written rules | the value rules and recovery-value formulas as written in package `txsig` and [`SECP256K1-SIGNATURE-CONTRACT.md`](SECP256K1-SIGNATURE-CONTRACT.md), evaluated in `math/big` | this commit |
| Wycheproof | C2SP Project Wycheproof ECDSA secp256k1 vectors (Apache-2.0) | see `secp256k1/testdata/wycheproof/README.md` |

Specifications used for the rule definitions: SEC 1 v2.0 and SEC 2 v2.0;
RFC 6979; the SILA signature contract.

Until 2026-11-29 the comparison module was `benchmarks/geth-compare` and
used go-ethereum v1.17.10 (`crypto`, `core/types`, and libsecp256k1
through its cgo binding) as an additional reference, together with two
ERC-2098 signature vectors in the txsig tests. They were removed by owner
decision; the results recorded with them are kept unchanged in
`benchmarks/geth-compare/results/` and in the dated documents. Every case
of the matrix below now has an independent reference; the
transaction-encoding interoperability that only go-ethereum's transaction
types provided is not a SILA function (see the last section).

## Matrix

"Identical" means equal bytes for outputs and equal accept/reject
decisions for inputs, on every case of the test.

| # | Case | SILA interface | Reference | Test (module) | Result |
|---|---|---|---|---|---|
| 1 | Private-key validation: 32 bytes, 1 ≤ d < n; edge values 0, 1, n−1, n, n+1, 2^256−1; wrong lengths | `secp256k1.ParsePrivateKey` | libsecp256k1 `ec_seckey_verify` on exactly 32 bytes | `TestParityPrivateKeyValidation` (reference-compare) | 2012 inputs identical |
| 2 | Public-key derivation, uncompressed and compressed encodings | `PrivateKey.PublicKey`, `PublicKey.Uncompressed`, `.Compressed` | libsecp256k1 `ec_pubkey_create`, `ec_pubkey_serialize` | `TestParityPublicKeys` | 500 keys identical |
| 3 | Public-key parsing: valid, prefixes 00–07, flipped bits, x or y + p, random x, infinity | `secp256k1.ParsePublicKey` | libsecp256k1 `ec_pubkey_parse`, restricted to the SEC 1 prefixes 02/03/04 (libsecp256k1 also accepts the hybrid 06/07 form, which SILA and decred reject) | `TestParityPublicKeys` | 10003 inputs identical, same decoded points |
| 4 | Public-key parsing, broader corpus | `ParsePublicKey` | decred `ParsePubKey` | `TestSecp256k1PublicKeyParsingMatchesDecred` | 4000 identical |
| 5 | Deterministic signing (RFC 6979, low-S, recovery id), random keys and digests | `secp256k1.Sign` | libsecp256k1 `ecdsa_sign_recoverable` (default RFC 6979 nonce), decred `SignCompact`; cross-verification and recovery in both directions | `TestSecp256k1SignaturesMatchLibsecp256k1AndDecred` | 1000/1000 byte-identical (r, s, v) |
| 6 | Signing with digest ≥ n | `Sign` | libsecp256k1 | `TestSecp256k1DigestAboveOrder` | 50/50 identical; decred differs by design (unreduced digest), all cross-verify |
| 7 | Strict verification: valid, 512 bit flips, high-S, random, wrong digest | `secp256k1.Verify` | libsecp256k1 `ecdsa_signature_parse_compact` + `ecdsa_verify` | `TestSecp256k1VerifyVerdictsMatchLibsecp256k1` | 2000/2000 identical |
| 8 | Verification vectors | `Verify`, strict DER test parser | Wycheproof "bitcoin" (low-S) | `TestWycheproof*` (secp256k1) | 464/464 identical |
| 9 | Verification vectors, generic ECDSA | `Verify` | Wycheproof "p1363" | `TestWycheproof*` | 252/252, except 72 valid high-S that SILA rejects by contract (strict context) |
| 10 | Raw public-key recovery: valid, high-S, v = 0..5, small r for v = 2/3, boundary r/s, random | `ParseRecoverableSignatureAllowHighS` + `RecoverPublicKey` | libsecp256k1 `ecdsa_recoverable_signature_parse_compact` + `ecdsa_recover` (v ≥ 4 rejected) | `TestParityRawRecovery` | 5400 inputs identical: 1923 recovered (328 with v = 2/3), rest rejected by both |
| 11 | Value rules for (r, s, v) in the strict and recovery-compatible contexts | `txsig.ParseValues` (`Strict`, `RecoveryCompatible`) | written rules | `TestParityValidateSignatureValues`, `TestParseValuesRules` (txsig) | 62208 combinations identical |
| 12 | Legacy-offset recovery value 27/28 | `txsig.LegacyV`, `FromLegacyV` | written formula v + 27 | `TestParityTransactionRecoveryValues`, `TestLegacyV` (txsig) | 200 signatures: value and decoding identical |
| 13 | Chain-bound recovery value v + 35 + 2·chainID, decoded only for its chain | `txsig.ChainV`, `FromChainV` | written formula in `math/big` (random chain IDs) | `TestParityTransactionRecoveryValues`, `TestChainV` (txsig) | 200 signatures identical; another chain rejected |
| 14 | Strict recovery; high-S rejected by `Strict`, recovered by `RecoveryCompatible` | `txsig.Recover` | libsecp256k1 `ecdsa_recover` | `TestParityTransactionRecoveryValues` | identical keys |
| 15 | 64-byte compact form with y-parity, distinct from r ‖ s | `txsig.CompactYParity`, `ParseCompactYParity` | r ‖ (recid·2^255 + s) built from libsecp256k1's recoverable signature; written formula in `math/big` | `TestParityCompactYParity`, `TestCompactYParityLayout`, `TestCompactFormsAreDistinct`, `TestCompactYParityRejects`, `FuzzParseCompactYParity` | 500 libsecp256k1 signatures identical (both parities); v = 1 bytes rejected by the generic strict parser |
| 16 | Account address = last 20 bytes of Keccak-256(X ‖ Y) | `account.FromPublicKey` (SILA Keccak-256) | decred public key + x/crypto Keccak-256 | `TestParityAddress` | 1000/1000 identical |
| 17 | Additional-data (hedged) nonces, RFC 6979 §3.6 | `SignWithExtraEntropy` | decred `NonceRFC6979(extra)`; an independent `crypto/hmac` reference | `TestParityHedgedNonce`, `TestSignWithExtraEntropy` | 300 + 30 identical nonces |

## Deliberate, documented differences

| Behaviour | SILA | Reference | Reason |
|---|---|---|---|
| `Verify` on a high-S signature | rejects | libsecp256k1 rejects; generic ECDSA (Wycheproof p1363) accepts | strict (non-malleable) context; callers that accept high-S can use `Normalize` first |
| v = 2 or 3 | accepted only by the generic `secp256k1` recovery | libsecp256k1 recovery accepts | the transaction layer (`txsig`) never accepts 2/3 |
| Digest ≥ n in signing | `digest mod n` in RFC 6979 (same as libsecp256k1) | decred uses the unreduced digest | follows RFC 6979 bits2octets |

## Not covered by this library (protocol decisions)

The SILA transaction encoding, chain identifier, domain separators,
typed-transaction scheme and textual address format are not defined by the
project yet (contract §7). End-to-end vectors for them therefore do not
exist; they will be added from the approved SILA specification, not
borrowed from another network. The library does not invent them: `txsig.ChainV` takes the
chain identifier as a parameter, `account` returns 20 raw bytes, and every
signing function takes a 32-byte digest chosen by the caller.

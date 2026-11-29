#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Ibrahim
"""Test oracle: libsecp256k1 (bitcoin-core/secp256k1, C) through the cffi
bindings of the coincurve package (MIT OR Apache-2.0), which bundle the
library. Used only by the differential tests of this comparison module;
never part of a SILA build.

The library functions are called directly, so the oracle has exactly the
library's semantics (coincurve's convenience layer is not used: it pads
short private keys and accepts hybrid public keys).

Protocol: one JSON request per line on stdin, one JSON response per line on
stdout, in order. Byte strings are hex.

  {"op": "info"}                          -> {"coincurve": version}
  {"op": "seckey", "key": k}              -> {"ok": bool}   (32 bytes, 1 <= k < n)
  {"op": "pubkey", "key": k}              -> {"u": 65 bytes, "c": 33 bytes}
  {"op": "sign", "key": k, "msg": m}      -> {"sig": r || s || recid}
                                             (RFC 6979 default nonce, low-S)
  {"op": "verify", "pub": p, "msg": m, "sig": r || s}
                                          -> {"ok": bool}   (parse_compact + verify)
  {"op": "recover", "msg": m, "sig": r || s || v}
                                          -> {"pub": 65 bytes} or {"err": reason}
  {"op": "parsepub", "pub": p}            -> {"u": 65 bytes} or {"err": reason}
"""
import json
import sys

import coincurve
from coincurve._libsecp256k1 import ffi, lib
from coincurve.context import GLOBAL_CONTEXT

CTX = GLOBAL_CONTEXT.ctx


def serialize_pub(pk, compressed):
    n = 33 if compressed else 65
    out = ffi.new("unsigned char[%d]" % n)
    ln = ffi.new("size_t *", n)
    flag = lib.SECP256K1_EC_COMPRESSED if compressed else lib.SECP256K1_EC_UNCOMPRESSED
    assert lib.secp256k1_ec_pubkey_serialize(CTX, out, ln, pk, flag) == 1
    return bytes(ffi.buffer(out, ln[0]))


def parse_pub(b):
    pk = ffi.new("secp256k1_pubkey *")
    if lib.secp256k1_ec_pubkey_parse(CTX, pk, b, len(b)) != 1:
        return None
    return pk


def handle(req):
    op = req["op"]
    if op == "info":
        return {"coincurve": coincurve.__version__}
    if op == "seckey":
        k = bytes.fromhex(req.get("key", ""))
        return {"ok": len(k) == 32 and lib.secp256k1_ec_seckey_verify(CTX, k) == 1}
    if op == "pubkey":
        k = bytes.fromhex(req.get("key", ""))
        pk = ffi.new("secp256k1_pubkey *")
        assert len(k) == 32 and lib.secp256k1_ec_pubkey_create(CTX, pk, k) == 1
        return {"u": serialize_pub(pk, False).hex(), "c": serialize_pub(pk, True).hex()}
    if op == "sign":
        k, m = bytes.fromhex(req.get("key", "")), bytes.fromhex(req.get("msg", ""))
        assert len(k) == 32 and len(m) == 32
        sig = ffi.new("secp256k1_ecdsa_recoverable_signature *")
        assert lib.secp256k1_ecdsa_sign_recoverable(CTX, sig, m, k, ffi.NULL, ffi.NULL) == 1
        out = ffi.new("unsigned char[64]")
        recid = ffi.new("int *")
        lib.secp256k1_ecdsa_recoverable_signature_serialize_compact(CTX, out, recid, sig)
        return {"sig": (bytes(ffi.buffer(out, 64)) + bytes([recid[0]])).hex()}
    if op == "verify":
        p, m, s = bytes.fromhex(req.get("pub", "")), bytes.fromhex(req.get("msg", "")), bytes.fromhex(req.get("sig", ""))
        pk = parse_pub(p)
        sig = ffi.new("secp256k1_ecdsa_signature *")
        if pk is None or len(m) != 32 or len(s) != 64 or lib.secp256k1_ecdsa_signature_parse_compact(CTX, sig, s) != 1:
            return {"ok": False}
        return {"ok": lib.secp256k1_ecdsa_verify(CTX, sig, m, pk) == 1}
    if op == "recover":
        m, s = bytes.fromhex(req.get("msg", "")), bytes.fromhex(req.get("sig", ""))
        if len(m) != 32 or len(s) != 65:
            return {"err": "length"}
        if s[64] > 3:
            return {"err": "recovery id"}
        sig = ffi.new("secp256k1_ecdsa_recoverable_signature *")
        if lib.secp256k1_ecdsa_recoverable_signature_parse_compact(CTX, sig, s[:64], s[64]) != 1:
            return {"err": "parse"}
        pk = ffi.new("secp256k1_pubkey *")
        if lib.secp256k1_ecdsa_recover(CTX, pk, sig, m) != 1:
            return {"err": "recover"}
        return {"pub": serialize_pub(pk, False).hex()}
    if op == "parsepub":
        pk = parse_pub(bytes.fromhex(req.get("pub", "")))
        if pk is None:
            return {"err": "parse"}
        return {"u": serialize_pub(pk, False).hex()}
    raise ValueError("unknown op " + op)


def main():
    for line in sys.stdin:
        line = line.strip()
        if line:
            sys.stdout.write(json.dumps(handle(json.loads(line))) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()

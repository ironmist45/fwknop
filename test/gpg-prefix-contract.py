#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline prefix/HMAC contract; synthetic strings, no GPG keys or network."""

import argparse
import base64
import ctypes as C
import hashlib
import hmac
import os

# Values from lib/fko.h in the qualified Bionic5 ABI.
GPG = 2
RIJNDAEL = 1
ASYMMETRIC = 7
CBC = 2
SHA256 = 3
KEY = b"local synthetic regression fixture"
REJECT = "FKO_ERROR_INVALID_DATA_HMAC_COMPAREFAIL"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


class Library:
    def __init__(self, path):
        self.lib = C.CDLL(os.path.abspath(path))
        ctx = C.c_void_p
        pctx = C.POINTER(ctx)
        strptr = C.POINTER(C.c_char_p)
        funcs = {
            "fko_new": [pctx],
            "fko_destroy": [ctx],
            "fko_set_spa_data": [ctx, C.c_char_p],
            "fko_set_spa_encryption_type": [ctx, C.c_short],
            "fko_get_spa_data": [ctx, strptr],
            "fko_new_with_data": [
                pctx,
                C.c_char_p,
                C.c_char_p,
                C.c_int,
                C.c_int,
                C.c_char_p,
                C.c_int,
                C.c_int,
            ],
            "fko_errstr": [C.c_int],
        }
        for name, argtypes in funcs.items():
            fn = getattr(self.lib, name)
            fn.argtypes = argtypes
            fn.restype = C.c_char_p if name == "fko_errstr" else C.c_int

    def check(self, code):
        require(code == 0, self.lib.fko_errstr(code).decode())

    def outgoing(self, data, enc_type):
        ctx = C.c_void_p()
        self.check(self.lib.fko_new(C.byref(ctx)))
        try:
            self.check(self.lib.fko_set_spa_encryption_type(ctx, enc_type))
            self.check(self.lib.fko_set_spa_data(ctx, data))
            result = C.c_char_p()
            self.check(self.lib.fko_get_spa_data(ctx, C.byref(result)))
            return result.value
        finally:
            self.check(self.lib.fko_destroy(ctx))

    def incoming(self, data, mode, key=KEY):
        ctx = C.c_void_p()
        code = self.lib.fko_new_with_data(
            C.byref(ctx), data, None, 0, mode, key, len(key), SHA256
        )
        if code == 0:
            self.check(self.lib.fko_destroy(ctx))
        return self.lib.fko_errstr(code).decode()


def authenticated(payload):
    tag = hmac.new(KEY, payload, hashlib.sha256).digest()
    return payload + base64.b64encode(tag).rstrip(b"=")


def run(lib, profile):
    cases = [
        ("GPG legacy", b"hQ" + b"D" * 498, GPG, ASYMMETRIC, False),
        ("Rijndael", b"U2FsdGVkX1" + b"D" * 490, RIJNDAEL, CBC, False),
    ]
    # Synthetic boundary fixtures are not valid encrypted messages or SPA requests.
    for value in b"ABCDEFGHIJKLMNOP":
        payload = b"h" + bytes([value]) + b"D" * 498
        cases.append(("GPG short " + chr(value), payload, GPG, ASYMMETRIC, True))

    count = 0
    for label, payload, enc_type, mode, short in cases:
        full = authenticated(payload)
        offset = 10 if enc_type == RIJNDAEL else 2
        if short and profile == "candidate":
            offset = 0
        wire = lib.outgoing(full, enc_type)
        require(wire == full[offset:], label + ": client mismatch")
        expected = REJECT if short and profile == "baseline" else "Success"
        result = lib.incoming(wire, mode)
        require(expected in result, label + ": " + result)
        require(REJECT in lib.incoming(wire, mode, b"wrong key"), label + ": key")
        altered = wire[:10] + b"E" + wire[11:]
        require(REJECT in lib.incoming(altered, mode), label + ": data")
        count += 4
        if short:
            # The opposite framing convention must not authenticate this fixture.
            opposite = full if profile == "baseline" else full[2:]
            require(REJECT in lib.incoming(opposite, mode), label + ": mixed framing")
            count += 1
        print("PASS {}: {}".format(label, result))
    print("PASS {} checks; profile={}".format(count, profile))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", help="path to the local libfko shared object")
    parser.add_argument("--profile", choices=("baseline", "candidate"), required=True)
    args = parser.parse_args()
    run(Library(args.library), args.profile)


if __name__ == "__main__":
    main()

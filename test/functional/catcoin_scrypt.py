#!/usr/bin/env python3
# Copyright (c) 2026 The Catcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Catcoin proof-of-work hash for the functional test framework.

test_framework/messages.py does `import catcoin_scrypt` and calls
getPoWHash(header) to solve and check blocks, but nothing in the tree
provides that module, so no functional test could start. This is a
drop-in replacement using only the standard library.

Catcoin's proof of work is scrypt_1024_1_1_256 (src/crypto/scrypt.cpp):
scrypt with N=1024, r=1, p=1 and a 32-byte output, where the 80-byte block
header is both the password and the salt. hashlib.scrypt computes exactly
that (it needs Python built against OpenSSL 1.1 or later).
"""

import hashlib


def getPoWHash(header):
    """Return the 32-byte scrypt proof-of-work hash of an 80-byte block header."""
    header = bytes(header)
    return hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)

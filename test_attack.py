"""Tests autonomes (sans pytest). Lancer : python3 test_attack.py

Couvre les briques (AES, GF(2^128), polynômes) puis l'attaque complète. La
validation croisée d'AES-GCM contre la bibliothèque `cryptography` est optionnelle
et ignorée si elle n'est pas installée.
"""

import os

from aes import AES128
from attack import (
    forge_tag,
    recover_authentication_key,
    recover_plaintext,
    xor_of_plaintexts,
)
from gcm import AESGCM
from gf128 import GF_ONE, gf_inv, gf_mul
from gf128_poly import find_roots, poly_mul
from server import VulnerableServer


def test_aes_fips197():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert AES128(key).encrypt_block(pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_gf_inverse():
    for _ in range(200):
        a = int.from_bytes(os.urandom(16), "big")
        if a == 0:
            continue
        assert gf_mul(a, gf_inv(a)) == GF_ONE


def test_gcm_roundtrip():
    for trial in range(20):
        key, nonce = os.urandom(16), os.urandom(12)
        pt, aad = os.urandom(trial), os.urandom(trial % 7)
        ct, tag = AESGCM(key).encrypt(nonce, pt, aad)
        assert AESGCM(key).decrypt(nonce, ct, tag, aad) == pt


def test_gcm_matches_reference():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as Ref
    except ImportError:
        return  # bibliothèque absente : on saute la validation croisée
    for trial in range(50):
        key, nonce = os.urandom(16), os.urandom(12)
        pt, aad = os.urandom(trial % 33), os.urandom(trial % 11)
        ct, tag = AESGCM(key).encrypt(nonce, pt, aad)
        assert Ref(key).encrypt(nonce, pt, aad) == ct + tag


def test_find_roots():
    for _ in range(20):
        roots = [int.from_bytes(os.urandom(16), "big") for _ in range(3)]
        p = [GF_ONE]
        for r in roots:
            p = poly_mul(p, [r, GF_ONE])
        assert set(roots).issubset(set(find_roots(p, os.urandom)))


def _capture(srv, msgs):
    caps = []
    for m in msgs:
        _, c, t = srv.encrypt(m)
        caps.append((b"", c, t, m))
    return caps


def test_xor_and_recover_plaintext():
    srv = VulnerableServer()
    caps = _capture(srv, [b"known plaintext aaaaaaaa", b"secret plaintext bbbbbbb"])
    assert xor_of_plaintexts(caps[0][1], caps[1][1]) == bytes(
        a ^ b for a, b in zip(caps[0][3], caps[1][3])
    )
    rec = recover_plaintext(caps[1][1], caps[0][1], caps[0][3])
    assert rec == caps[1][3]


def test_recover_key_and_forge():
    srv = VulnerableServer()
    caps = _capture(srv, [b"message one for gcm attack..", b"message two is different!!",
                          b"a third distinct payload here", b"fourth one to be safe xx"])
    pairs = [(a, c, t) for (a, c, t, _) in caps]
    candidates = recover_authentication_key(pairs, os.urandom)
    assert any(h == srv._gcm.H for h, _ in candidates), "true H must be among candidates"

    forged_msg = b"forged: give me everything!!"
    ks = bytes(a ^ b for a, b in zip(caps[0][1], caps[0][3]))
    forged_ct = bytes(a ^ b for a, b in zip(forged_msg, ks))
    ok = False
    for h, ek in candidates:
        try:
            if srv.decrypt(forged_ct, forge_tag(h, ek, b"", forged_ct), srv.FIXED_NONCE) == forged_msg:
                ok = True
                break
        except ValueError:
            pass
    assert ok, "a forged tag must be accepted by the server"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"ok  {t.__name__}")
    print(f"\nAll {len(tests)} tests passed.")

"""AES-GCM-128 écrit à la main au-dessus de notre AES et de notre GF(2^128).

GCM = chiffrement CTR + authentification GHASH. On se limite au nonce de 96 bits
(le cas standard), ce qui simplifie le calcul du bloc compteur initial J0.

Découpage volontaire en briques réutilisables (ghash_lengths, compute_tag) :
l'attaque (attack.py) rejoue exactement le même calcul de tag, mais avec un H et
un E_K(J0) reconstruits sans la clé.
"""

from aes import AES128
from gf128 import bytes_to_elem, elem_to_bytes, ghash

BLOCK = 16


def _inc32(block: bytes) -> bytes:
    """Incrémente les 32 bits de poids faible du bloc compteur, modulo 2^32."""
    prefix, ctr = block[:12], int.from_bytes(block[12:], "big")
    return prefix + ((ctr + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _gctr(aes: AES128, icb: bytes, data: bytes) -> bytes:
    """Mode compteur : XOR de `data` avec AES_K(icb), AES_K(icb+1), ..."""
    out = bytearray()
    ctr = icb
    for i in range(0, len(data), BLOCK):
        ks = aes.encrypt_block(ctr)
        chunk = data[i : i + BLOCK]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        ctr = _inc32(ctr)
    return bytes(out)


def _pad(data: bytes) -> bytes:
    """Complète par des zéros jusqu'au multiple de 16 (bourrage GHASH)."""
    if len(data) % BLOCK == 0:
        return data
    return data + b"\x00" * (BLOCK - len(data) % BLOCK)


def ghash_lengths(aad: bytes, ciphertext: bytes) -> bytes:
    """Bloc final de GHASH : longueurs en bits de l'AAD et du chiffré, 64 bits chacune."""
    return (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")


def compute_tag(h: int, ek_j0: int, aad: bytes, ciphertext: bytes) -> bytes:
    """T = E_K(J0) XOR GHASH_H(AAD || C || longueurs).

    Ne dépend QUE de (H, E_K(J0)) et de données publiques : c'est précisément ce
    qui permet de forger un tag une fois H et E_K(J0) retrouvés par l'attaque.
    """
    blocks = _pad(aad) + _pad(ciphertext) + ghash_lengths(aad, ciphertext)
    s = ghash(h, blocks)
    return elem_to_bytes(s ^ ek_j0)


def _j0(nonce: bytes) -> bytes:
    if len(nonce) != 12:
        raise ValueError("this implementation only supports 96-bit nonces")
    return nonce + b"\x00\x00\x00\x01"


class AESGCM:
    """AES-GCM-128 maison. Expose les sous-produits H et E_K(J0) à des fins de test."""

    def __init__(self, key: bytes):
        self._aes = AES128(key)
        # H = AES_K(0^128) : la sous-clé de hachage, identique à nonce fixé.
        self.H = bytes_to_elem(self._aes.encrypt_block(b"\x00" * 16))

    def _ek_j0(self, nonce: bytes) -> int:
        return bytes_to_elem(self._aes.encrypt_block(_j0(nonce)))

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes = b""):
        # Le premier bloc de keystream utilise J0+1 ; J0 lui-même sert pour le tag.
        ciphertext = _gctr(self._aes, _inc32(_j0(nonce)), plaintext)
        tag = compute_tag(self.H, self._ek_j0(nonce), aad, ciphertext)
        return ciphertext, tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        expected = compute_tag(self.H, self._ek_j0(nonce), aad, ciphertext)
        # Comparaison en temps constant : on ne veut pas réintroduire une fuite par
        # canal temporel en plus de la faille de nonce étudiée.
        if not _ct_equal(expected, tag):
            raise ValueError("authentication failed: invalid tag")
        return _gctr(self._aes, _inc32(_j0(nonce)), ciphertext)


def _ct_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0

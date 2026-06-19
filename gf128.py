"""Arithmétique de GF(2^128) dans la convention GCM, plus GHASH.

LE piège du sujet est ici. GCM ne voit pas un bloc de 16 octets comme un entier
ordinaire : il le lit comme un polynôme où le PREMIER bit (le bit 0x80 du premier
octet) est le coefficient de x^0, et le DERNIER bit (0x01 du dernier octet) celui
de x^127. La multiplication réduit modulo x^128 + x^7 + x^2 + x + 1.

On stocke un élément comme l'entier big-endian des 16 octets : ainsi le bit de
poids fort de l'entier (2^127) porte le terme x^0 de la convention GCM. Tout
l'algorithme de multiplication ci-dessous découle de ce choix de représentation
(décalages « vers la droite » = vers les puissances croissantes de x).
"""

# R = 11100001 || 0^120 : représente le repli x^128 -> x^7 + x^2 + x + 1 une fois
# placé dans la convention GCM (le polynôme de réduction « renversé »).
_R = 0xE1 << 120
_MASK = (1 << 128) - 1


def bytes_to_elem(block: bytes) -> int:
    if len(block) != 16:
        raise ValueError("GF(2^128) element must be 16 bytes")
    return int.from_bytes(block, "big")


def elem_to_bytes(x: int) -> bytes:
    return (x & _MASK).to_bytes(16, "big")


def gf_add(a: int, b: int) -> int:
    return a ^ b  # l'addition dans un corps de caractéristique 2 est le XOR


def gf_mul(x: int, y: int) -> int:
    """Produit dans GF(2^128), convention GCM (Algorithme 1 de NIST SP 800-38D).

    On parcourt les bits de x du terme x^0 (bit 2^127 de l'entier) vers x^127.
    `v` part de y et est multiplié par x à chaque pas : un décalage à droite, plus
    le repli par _R quand le terme x^127 « déborde » (bit de poids faible sortant).
    """
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:   # coefficient de x^i dans x ?
            z ^= v
        if v & 1:                  # le terme x^127 va déborder -> réduire
            v = (v >> 1) ^ _R
        else:
            v >>= 1
    return z


def gf_pow(a: int, e: int) -> int:
    """Exponentiation rapide dans GF(2^128)."""
    result = 1 << 127          # élément neutre = x^0, soit le bit 2^127 dans la convention
    base = a
    while e:
        if e & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        e >>= 1
    return result


def gf_inv(a: int) -> int:
    """Inverse multiplicatif : a^(2^128 - 2) (petit théorème de Fermat dans le corps)."""
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^128)")
    return gf_pow(a, (1 << 128) - 2)


# Élément neutre exposé pour le code polynomial (x^0 = bit de poids fort de l'entier).
GF_ONE = 1 << 127


def ghash(h: int, data: bytes) -> int:
    """GHASH_H sur une suite d'octets déjà bourrée à un multiple de 16.

    Y_0 = 0 ; Y_i = (Y_{i-1} XOR X_i) . H. Renvoie Y_m comme élément du corps.
    Autrement dit GHASH = X_1.H^m XOR X_2.H^(m-1) XOR ... XOR X_m.H : c'est ce
    polynôme en H, à coefficients connus, que l'attaque par réutilisation de nonce
    résout pour retrouver H.
    """
    if len(data) % 16 != 0:
        raise ValueError("ghash input must be a multiple of 16 bytes")
    y = 0
    for i in range(0, len(data), 16):
        y = gf_mul(y ^ bytes_to_elem(data[i : i + 16]), h)
    return y

"""Programme B : l'attaque par réutilisation de nonce (« forbidden attack »).

Trois livrables du sujet (§2.5.3.2), du plus simple au plus profond :

  1. XOR des deux plaintexts : avec le même nonce, le keystream CTR est identique,
     donc C1 XOR C2 = P1 XOR P2. Aucune clé requise.
  2. Récupération d'un plaintext quand l'autre est (partiellement) connu : le
     keystream s'annule, P_inconnu = C_inconnu XOR C_connu XOR P_connu.
  3. Forgerie de tag : c'est le cœur mathématique. Deux tags sous le même nonce
     donnent une équation polynomiale en H (la sous-clé de hachage) dont H est
     racine. On retrouve H par factorisation sur GF(2^128), puis E_K(J0), et on
     peut alors calculer un tag valide pour un chiffré arbitraire — sans la clé.
"""

from gcm import compute_tag, ghash_lengths
from gf128 import bytes_to_elem, ghash
from gf128_poly import find_roots, poly_add, poly_gcd

BLOCK = 16


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# Livrables 1 et 2 : confidentialité (le keystream commun se simplifie)
# ---------------------------------------------------------------------------
def xor_of_plaintexts(c1: bytes, c2: bytes) -> bytes:
    """P1 XOR P2, obtenu directement par C1 XOR C2 (keystream identique)."""
    return _xor(c1, c2)


def recover_plaintext(c_target: bytes, c_known: bytes, p_known: bytes) -> bytes:
    """Retrouve le plaintext de c_target connaissant (c_known, p_known) du même nonce.

    Ne récupère que sur la longueur réellement connue (crib partiel possible)."""
    n = min(len(c_target), len(c_known), len(p_known))
    return _xor(_xor(c_target[:n], c_known[:n]), p_known[:n])


# ---------------------------------------------------------------------------
# Livrable 3 : forgerie de tag (la « forbidden attack »)
# ---------------------------------------------------------------------------
def _pad(data: bytes) -> bytes:
    if len(data) % BLOCK == 0:
        return data
    return data + b"\x00" * (BLOCK - len(data) % BLOCK)


def _tag_polynomial(aad: bytes, ciphertext: bytes, tag: bytes) -> list:
    """Polynôme P_j(X) tel que P_j(H) = E_K(J0), pour une capture (aad, C, tag).

    GHASH = somme des blocs B_i . H^(m-i+1) : chaque bloc de l'entrée GHASH devient
    un coefficient sur la puissance de H correspondante (degrés m..1, pas de terme
    constant). On ajoute le tag comme terme constant ; ainsi P_j(H) = tag XOR GHASH
    = E_K(J0), la même inconnue pour toutes les captures de même nonce."""
    blocks = _pad(aad) + _pad(ciphertext) + ghash_lengths(aad, ciphertext)
    elems = [bytes_to_elem(blocks[i : i + BLOCK]) for i in range(0, len(blocks), BLOCK)]
    m = len(elems)
    poly = [0] * (m + 1)               # coefficients sur X^0..X^m
    for i, b in enumerate(elems):
        poly[m - i] ^= b               # bloc i+1 -> degré m-i
    poly[0] ^= bytes_to_elem(tag)      # terme constant = tag
    return poly


def recover_authentication_key(captures, rng):
    """Retrouve les candidats (H, E_K(J0)) à partir de captures de même nonce.

    `captures` : liste de (aad, ciphertext, tag). On élimine l'inconnue E_K(J0) en
    soustrayant les polynômes deux à deux : P_a(H) - P_b(H) = 0. Le PGCD de
    plusieurs de ces différences ne garde que les racines communes -> en pratique
    H seul. On déduit E_K(J0) = P_0(H) et on ne retient que les candidats cohérents
    avec TOUTES les captures.
    """
    if len(captures) < 2:
        raise ValueError("need at least two captures sharing the nonce")

    polys = [_tag_polynomial(a, c, t) for (a, c, t) in captures]

    # Différences successives par rapport à la première capture : E_K(J0) s'annule.
    diffs = [poly_add(polys[0], polys[j]) for j in range(1, len(polys))]
    combined = diffs[0]
    for d in diffs[1:]:
        combined = poly_gcd(combined, d)   # intersection des racines

    candidates = []
    for h in find_roots(combined, rng):
        if h == 0:
            continue
        aad0, ct0, tag0 = captures[0]
        blocks0 = _pad(aad0) + _pad(ct0) + ghash_lengths(aad0, ct0)
        ek = bytes_to_elem(tag0) ^ ghash(h, blocks0)
        # Garde H seulement s'il « reconstruit » correctement tous les tags observés.
        if all(compute_tag(h, ek, a, c) == t for (a, c, t) in captures):
            candidates.append((h, ek))
    return candidates


def forge_tag(h: int, ek_j0: int, aad: bytes, ciphertext: bytes) -> bytes:
    """Tag valide pour (aad, ciphertext) arbitraires, à partir de H et E_K(J0) retrouvés."""
    return compute_tag(h, ek_j0, aad, ciphertext)

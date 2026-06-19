"""Polynômes à coefficients dans GF(2^128) et recherche de racines.

C'est le cœur mathématique de l'attaque. La réutilisation de nonce donne une
équation polynomiale P(H) = 0 dont la sous-clé de hachage H est racine ; il faut
donc savoir factoriser sur GF(2^128).

Représentation : une liste `c` où c[i] est le coefficient (élément du corps) de
X^i ; on retire les zéros de tête pour que c[-1] soit le coefficient dominant. Le
polynôme nul est []. Attention : « 1 » au sens du corps est GF_ONE (= bit 2^127),
pas l'entier 1 — toute la convention GCM de gf128.py s'applique aux coefficients.
"""

from gf128 import GF_ONE, gf_add, gf_inv, gf_mul


def _trim(p: list) -> list:
    while p and p[-1] == 0:
        p.pop()
    return p


def degree(p: list) -> int:
    return len(p) - 1  # -1 pour le polynôme nul, par convention


def poly_add(a: list, b: list) -> list:
    out = [0] * max(len(a), len(b))
    for i, c in enumerate(a):
        out[i] ^= c
    for i, c in enumerate(b):
        out[i] ^= c
    return _trim(out)


def poly_scalar_mul(p: list, s: int) -> list:
    return _trim([gf_mul(c, s) for c in p])


def poly_mul(a: list, b: list) -> list:
    if not a or not b:
        return []
    out = [0] * (len(a) + len(b) - 1)
    for i, ca in enumerate(a):
        if ca == 0:
            continue
        for j, cb in enumerate(b):
            if cb:
                out[i + j] ^= gf_mul(ca, cb)
    return _trim(out)


def poly_divmod(a: list, b: list):
    """Division euclidienne : renvoie (quotient, reste) avec deg(reste) < deg(b)."""
    b = _trim(list(b))
    if not b:
        raise ZeroDivisionError("polynomial division by zero")
    a = list(a)
    inv_lead = gf_inv(b[-1])
    q = [0] * max(0, len(a) - len(b) + 1)
    while len(a) >= len(b) and _trim(a):
        shift = len(a) - len(b)
        # coefficient qui annule le terme dominant courant
        factor = gf_mul(a[-1], inv_lead)
        q[shift] = factor
        for i, cb in enumerate(b):
            a[i + shift] ^= gf_mul(cb, factor)
        a = _trim(a)
    return _trim(q), _trim(a)


def poly_mod(a: list, b: list) -> list:
    return poly_divmod(a, b)[1]


def poly_monic(p: list) -> list:
    p = _trim(list(p))
    if not p:
        return p
    return poly_scalar_mul(p, gf_inv(p[-1]))


def poly_gcd(a: list, b: list) -> list:
    a, b = _trim(list(a)), _trim(list(b))
    while b:
        a, b = b, poly_mod(a, b)
    return poly_monic(a)


# Monôme X (coefficient 1 du corps sur X^1).
_X = [0, GF_ONE]


def _x_pow_2_128_mod(p: list) -> list:
    """X^(2^128) mod p, par élévations au carré répétées (128 carrés depuis X)."""
    cur = poly_mod(_X, p)
    for _ in range(128):
        cur = poly_mod(poly_mul(cur, cur), p)
    return cur


def _trace_mod(a: list, g: list) -> list:
    """Polynôme de trace T = a + a^2 + a^4 + ... + a^(2^127) (mod g).

    Sur GF(2^128), la trace envoie chaque élément sur 0 ou 1. Évaluée en une racine
    de g, T vaut donc 0 ou 1 : c'est le séparateur qui partage les racines en deux
    paquets et permet de scinder g (factorisation à degré égal, cas degré 1)."""
    t = a
    cur = a
    for _ in range(127):
        cur = poly_mod(poly_mul(cur, cur), g)
        t = poly_add(t, cur)
    return poly_mod(t, g)


def _rand_poly(deg: int, rng) -> list:
    return _trim([int.from_bytes(rng(16), "big") for _ in range(deg + 1)])


def _split(g: list, rng, roots: list) -> None:
    """Scinde récursivement g (produit de facteurs linéaires distincts) en racines."""
    d = degree(g)
    if d <= 0:
        return
    if d == 1:
        # g = X + c (rendu unitaire) -> racine c, car X = -c = c en caractéristique 2.
        roots.append(g[0])
        return
    while True:
        t = _trace_mod(_rand_poly(d - 1, rng), g)
        h = poly_gcd(t, g)
        dh = degree(h)
        if 0 < dh < d:                     # séparation réussie
            _split(h, rng, roots)
            _split(poly_divmod(g, h)[0], rng, roots)
            return
        # sinon (trace constante sur toutes les racines) : on retire un autre aléa


def find_roots(p: list, rng) -> list:
    """Toutes les racines de p dans GF(2^128). `rng(n)` rend n octets aléatoires.

    Méthode : g = pgcd(p, X^(2^128) - X) isole le produit des facteurs linéaires
    distincts (toute racine du corps vérifie H^(2^128) = H), puis on factorise g
    en degré 1 par la trace.
    """
    p = poly_monic(p)
    if degree(p) <= 0:
        return []
    # X^(2^128) - X = X^(2^128) + X (caractéristique 2).
    g = poly_gcd(p, poly_add(_x_pow_2_128_mod(p), _X))
    roots = []
    _split(g, rng, roots)
    return roots

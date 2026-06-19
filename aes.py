"""AES-128 (chiffrement de bloc) écrit à la main, bibliothèque standard uniquement.

On n'a besoin QUE du chiffrement d'un bloc de 16 octets : GCM est un mode de
flux (CTR) où même le déchiffrement n'appelle que AES_K dans le sens chiffrement.
Pas de déchiffrement de bloc, donc, ni de S-box inverse.

L'implémentation suit FIPS-197 et est validée par le vecteur de test officiel
(cf. test_aes.py). Le point délicat n'est pas ici mais dans GHASH/GF(2^128) ;
ce fichier est volontairement direct.
"""

# S-box AES (table de substitution non linéaire de FIPS-197, figure 7).
_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

# Constantes de tour (Rcon) : x^(i-1) dans GF(2^8), seul l'octet de poids fort sert.
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(a: int) -> int:
    """Multiplication par x (= 2) dans GF(2^8) modulo x^8 + x^4 + x^3 + x + 1."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gf_mul(a: int, b: int) -> int:
    """Produit dans GF(2^8) du corps AES (utilisé seulement par MixColumns)."""
    res = 0
    while b:
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _key_expansion(key: bytes) -> list:
    """Déroule la clé de 16 octets en 11 sous-clés de 16 octets (44 mots de 4 octets)."""
    assert len(key) == 16
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            # RotWord puis SubWord puis XOR Rcon : c'est ce qui « casse » la linéarité
            # entre sous-clés successives.
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    # Regroupe les 44 mots en 11 sous-clés de 16 octets.
    return [sum(words[r : r + 4], []) for r in range(0, 44, 4)]


def _add_round_key(state: list, round_key: list) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state: list) -> None:
    for i in range(16):
        state[i] = _SBOX[state[i]]


def _shift_rows(state: list) -> None:
    # L'état est rangé en colonnes (col-major) : l'octet (ligne r, colonne c) est à
    # l'indice c*4 + r. La ligne r est décalée à gauche de r positions.
    new = list(state)
    for r in range(4):
        for c in range(4):
            new[c * 4 + r] = state[((c + r) % 4) * 4 + r]
    state[:] = new


def _mix_columns(state: list) -> None:
    for c in range(4):
        col = state[c * 4 : c * 4 + 4]
        state[c * 4 + 0] = _gf_mul(col[0], 2) ^ _gf_mul(col[1], 3) ^ col[2] ^ col[3]
        state[c * 4 + 1] = col[0] ^ _gf_mul(col[1], 2) ^ _gf_mul(col[2], 3) ^ col[3]
        state[c * 4 + 2] = col[0] ^ col[1] ^ _gf_mul(col[2], 2) ^ _gf_mul(col[3], 3)
        state[c * 4 + 3] = _gf_mul(col[0], 3) ^ col[1] ^ col[2] ^ _gf_mul(col[3], 2)


class AES128:
    """Chiffre des blocs de 16 octets. La clé est déroulée une fois à la construction."""

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("AES-128 requires a 16-byte key")
        self._round_keys = _key_expansion(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        state = list(block)
        _add_round_key(state, self._round_keys[0])
        for rnd in range(1, 10):
            _sub_bytes(state)
            _shift_rows(state)
            _mix_columns(state)
            _add_round_key(state, self._round_keys[rnd])
        # Dernier tour : pas de MixColumns (sinon le déchiffrement ne serait pas inversible).
        _sub_bytes(state)
        _shift_rows(state)
        _add_round_key(state, self._round_keys[10])
        return bytes(state)

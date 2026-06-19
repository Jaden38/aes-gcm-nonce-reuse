"""Programme A : le service de chiffrement vulnérable (nonce réutilisé).

La faille tient en une ligne : le nonce est FIXE. AES-GCM n'est sûr que si le
couple (clé, nonce) ne sert qu'une fois ; ici chaque appel à encrypt() réutilise
le même nonce, ce qui rejoue le même keystream CTR et la même valeur E_K(J0) — de
quoi monter l'attaque du champ polynomial (cf. attack.py).

Le client n'a accès qu'à deux opérations, encrypt() et decrypt() ; la clé, H et
E_K(J0) restent privés. C'est le modèle « oracle » du sujet (§2.5.3.1).
"""

import os

from gcm import AESGCM


class VulnerableServer:
    FIXED_NONCE = bytes.fromhex("cafebabefacedbaddecaf888")  # 96 bits, JAMAIS renouvelé

    def __init__(self):
        # Clé tirée au démarrage, jamais exposée au client.
        self._gcm = AESGCM(os.urandom(16))

    def encrypt(self, message: bytes, aad: bytes = b""):
        """Chiffre `message`. Renvoie (nonce, ciphertext, tag) — le nonce est toujours le même."""
        ct, tag = self._gcm.encrypt(self.FIXED_NONCE, message, aad)
        return self.FIXED_NONCE, ct, tag

    def decrypt(self, ciphertext: bytes, tag: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
        """Déchiffre et vérifie le tag. Lève ValueError si l'authentification échoue.

        C'est l'oracle que l'attaquant interroge pour valider sa forgerie : si un
        (ciphertext, tag) fabriqué sans la clé est accepté ici, la forgerie réussit.
        """
        return self._gcm.decrypt(nonce, ciphertext, tag, aad)


if __name__ == "__main__":
    srv = VulnerableServer()
    n1, c1, t1 = srv.encrypt(b"first message")
    n2, c2, t2 = srv.encrypt(b"second message")
    print("nonce reused across calls:", n1 == n2, n1.hex())
    print("decrypt round-trip:", srv.decrypt(c1, t1, n1))

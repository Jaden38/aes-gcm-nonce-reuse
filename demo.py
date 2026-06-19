"""Démonstration de bout en bout de l'attaque par réutilisation de nonce.

Scénario : un service chiffre tout avec un nonce fixe (server.py). Un attaquant
qui ne connaît pas la clé en tire successivement : le XOR de deux messages, un
message secret en clair, puis une signature (tag) forgée acceptée par le service.

Lancer : python3 demo.py
"""

import os

from attack import (
    forge_tag,
    recover_authentication_key,
    recover_plaintext,
    xor_of_plaintexts,
)
from server import VulnerableServer


def main():
    srv = VulnerableServer()
    print("=== Service vulnérable : nonce fixe", srv.FIXED_NONCE.hex(), "===\n")

    # L'attaquant fait chiffrer quelques messages choisis (même nonce à chaque fois).
    chosen = [
        b"Bonjour, ceci est le premier message de test.",
        b"GET /admin HTTP/1.1\r\nHost: banque.example",
        b"Deuxieme charge utile pour l'attaque GCM..",
        b"Encore un message pour collecter des tags.",
    ]
    captures = []
    for m in chosen:
        nonce, ct, tag = srv.encrypt(m)
        captures.append((b"", ct, tag, m))
    print(f"{len(chosen)} chiffrés collectés sous le même nonce.\n")

    # --- Livrable 1 : XOR de deux plaintexts ---
    x = xor_of_plaintexts(captures[0][1], captures[1][1])
    expected = bytes(a ^ b for a, b in zip(chosen[0], chosen[1]))
    print("1) XOR(P0, P1) via C0 XOR C1 :", "OK" if x == expected else "ECHEC")

    # --- Livrable 2 : récupérer un secret connaissant un autre plaintext ---
    secret = b"SECRET: le coffre s'ouvre avec 4815162342"
    _, c_secret, _ = srv.encrypt(secret)
    recovered = recover_plaintext(c_secret, captures[0][1], chosen[0])
    print("2) Secret reconstruit        :", recovered.decode("latin1"))

    # --- Livrable 3 : forger un tag valide pour un message arbitraire ---
    pairs = [(a, c, t) for (a, c, t, _) in captures]
    candidates = recover_authentication_key(pairs, os.urandom)
    print(f"3) Sous-clé H retrouvée      : {len(candidates)} candidat(s),",
          "H correct trouvé" if any(h == srv._gcm.H for h, _ in candidates) else "echec")

    forged_message = b"VIREMENT: 1000000 EUR -> attaquant"
    keystream = bytes(a ^ b for a, b in zip(captures[0][1], chosen[0]))
    forged_ct = bytes(a ^ b for a, b in zip(forged_message, keystream))

    for h, ek in candidates:
        forged = forge_tag(h, ek, b"", forged_ct)
        try:
            plain = srv.decrypt(forged_ct, forged, srv.FIXED_NONCE)
        except ValueError:
            continue
        print("   Tag forgé ACCEPTE par le service -> message livré :")
        print("   >>", plain.decode("latin1"))
        break
    else:
        print("   Aucun tag forgé accepté (inattendu).")


if __name__ == "__main__":
    main()

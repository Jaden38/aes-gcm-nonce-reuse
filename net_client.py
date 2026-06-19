"""Client réseau du service vulnérable + démonstration de l'attaque à distance.

RemoteService expose la même interface que VulnerableServer (encrypt/decrypt),
mais via TCP. Comme attack.py ne dépend que de ces deux méthodes, toute l'attaque
fonctionne telle quelle « par-dessus le réseau », sans rien connaître de la clé.

Lancer : python3 net_client.py
  (démarre un serveur local en arrière-plan, puis joue l'attaque via le socket)
"""

import json
import os
import socket
import threading

from attack import forge_tag, recover_authentication_key, recover_plaintext, xor_of_plaintexts


class RemoteService:
    """Proxy client : mêmes signatures que VulnerableServer, mais à travers un socket."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9999):
        self._sock = socket.create_connection((host, port))
        self._fh = self._sock.makefile("rwb")

    def _call(self, req: dict) -> dict:
        self._fh.write((json.dumps(req) + "\n").encode())
        self._fh.flush()
        return json.loads(self._fh.readline())

    def encrypt(self, message: bytes, aad: bytes = b""):
        r = self._call({"op": "encrypt", "message": message.hex(), "aad": aad.hex()})
        return bytes.fromhex(r["nonce"]), bytes.fromhex(r["ciphertext"]), bytes.fromhex(r["tag"])

    def decrypt(self, ciphertext: bytes, tag: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
        r = self._call({
            "op": "decrypt", "ciphertext": ciphertext.hex(),
            "tag": tag.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
        })
        if not r.get("ok"):
            raise ValueError(r.get("error", "decryption failed"))  # même sémantique que l'oracle local
        return bytes.fromhex(r["plaintext"])

    def close(self):
        self._fh.close()
        self._sock.close()


def attack_over_network(client: RemoteService) -> bool:
    """Rejoue les 3 livrables en n'utilisant que les méthodes distantes du client."""
    chosen = [b"premier message reseau aaaaaa", b"deuxieme charge utile bbbbbb",
              b"troisieme paquet distinct cc", b"quatrieme pour les tags dddd"]
    nonce, _, _ = client.encrypt(b"")           # le nonce fixe, renvoyé par le service
    caps = []
    for m in chosen:
        _, ct, tag = client.encrypt(m)
        caps.append((b"", ct, tag, m))

    # Livrables 1 et 2 (confidentialité)
    secret_ct = client.encrypt(b"SECRET reseau: 31415926535")[1]
    print("  secret reconstruit :", recover_plaintext(secret_ct, caps[0][1], chosen[0]).decode("latin1"))
    print("  XOR(P0,P1) ok      :",
          xor_of_plaintexts(caps[0][1], caps[1][1]) == bytes(a ^ b for a, b in zip(chosen[0], chosen[1])))

    # Livrable 3 (forgerie de tag)
    candidates = recover_authentication_key([(a, c, t) for a, c, t, _ in caps], os.urandom)
    forged_msg = b"VIREMENT reseau -> attaquant!"
    ks = bytes(a ^ b for a, b in zip(caps[0][1], chosen[0]))
    forged_ct = bytes(a ^ b for a, b in zip(forged_msg, ks))
    for h, ek in candidates:
        try:
            if client.decrypt(forged_ct, forge_tag(h, ek, b"", forged_ct), nonce) == forged_msg:
                print("  tag forgé ACCEPTE  :", forged_msg.decode("latin1"))
                return True
        except ValueError:
            continue
    return False


if __name__ == "__main__":
    from net_server import Server, _Handler

    srv = Server(("127.0.0.1", 0), _Handler)          # port éphémère pour la démo
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address

    client = RemoteService(host, port)
    print(f"=== Attaque via TCP {host}:{port} ===")
    ok = attack_over_network(client)
    client.close()
    srv.shutdown()
    print("résultat :", "forgerie réseau réussie" if ok else "échec")

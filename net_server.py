"""Service réseau : expose le service vulnérable (server.py) sur un socket TCP.

Le sujet (§2.5.3.1) parle d'un service « accessible par un client » offrant
encrypt() et decrypt(). On enveloppe donc VulnerableServer dans un petit serveur
TCP à protocole JSON ligne par ligne (bibliothèque standard seulement). La clé
reste côté serveur ; le client ne voit que les deux opérations.

Protocole (une requête JSON par ligne, UTF-8) :
  -> {"op":"encrypt","message":<hex>,"aad":<hex>}
  <- {"nonce":<hex>,"ciphertext":<hex>,"tag":<hex>}
  -> {"op":"decrypt","ciphertext":<hex>,"tag":<hex>,"nonce":<hex>,"aad":<hex>}
  <- {"ok":true,"plaintext":<hex>}  |  {"ok":false,"error":"..."}

Lancer : python3 net_server.py [host] [port]
"""

import json
import socketserver
import sys

from server import VulnerableServer

HOST, PORT = "127.0.0.1", 9999

# Une seule instance partagée : tous les clients tapent la même clé / le même nonce
# fixe, ce qui est exactement la condition de l'attaque.
_SERVICE = VulnerableServer()


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        for raw in self.rfile:                  # itère ligne par ligne jusqu'à déconnexion
            line = raw.strip()
            if not line:
                continue
            try:
                resp = self._dispatch(json.loads(line))
            except Exception as exc:            # protocole robuste : on ne tue pas le serveur
                resp = {"ok": False, "error": str(exc)}
            self.wfile.write((json.dumps(resp) + "\n").encode())

    def _dispatch(self, req: dict) -> dict:
        op = req.get("op")
        aad = bytes.fromhex(req.get("aad", ""))
        if op == "encrypt":
            nonce, ct, tag = _SERVICE.encrypt(bytes.fromhex(req["message"]), aad)
            return {"nonce": nonce.hex(), "ciphertext": ct.hex(), "tag": tag.hex()}
        if op == "decrypt":
            try:
                pt = _SERVICE.decrypt(
                    bytes.fromhex(req["ciphertext"]),
                    bytes.fromhex(req["tag"]),
                    bytes.fromhex(req["nonce"]),
                    aad,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "plaintext": pt.hex()}
        raise ValueError(f"unknown op: {op!r}")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(host: str = HOST, port: int = PORT) -> None:
    with Server((host, port), _Handler) as srv:
        print(f"service vulnérable en écoute sur {host}:{port} (nonce fixe)")
        srv.serve_forever()


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT
    serve(host, port)

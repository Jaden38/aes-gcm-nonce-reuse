# Attaque par réutilisation de nonce sur AES-GCM

**Auteur :** Damien Nithard - M2 AL

TP PoC Crypto — **Sujet 5 : Attaque par réutilisation de nonce sur AES-GCM**
(Classification : *Très difficile* — Cryptographie / Mathématique).

## Sujet

AES-GCM est un mode de chiffrement authentifié (AEAD) très répandu. Sa sécurité
repose entièrement sur l'**unicité du nonce (IV)** pour une clé donnée. Si un même
nonce est utilisé deux fois avec la même clé, un attaquant peut :

1. récupérer le **XOR de deux plaintexts** ;
2. **retrouver un plaintext** si l'autre est (partiellement) connu ;
3. **forger un tag d'authentification valide** pour un message arbitraire, par une
   attaque algébrique sur le champ polynomial de GCM (la « forbidden attack »).

Cette PoC implémente un service vulnérable (Programme A) et l'attaque complète
(Programme B), **sans jamais utiliser la clé** pour l'attaque.

## Contenu du dépôt

| Fichier | Rôle |
|---|---|
| `aes.py` | AES-128 (chiffrement de bloc) écrit à la main, validé FIPS-197 |
| `gf128.py` | Arithmétique de GF(2¹²⁸) (convention GCM) + GHASH |
| `gcm.py` | AES-GCM-128 maison (CTR + GHASH) au-dessus des deux précédents |
| `gf128_poly.py` | Polynômes sur GF(2¹²⁸) + recherche de racines (factorisation) |
| `server.py` | **Programme A** — service vulnérable (nonce fixe) |
| `attack.py` | **Programme B** — les 3 livrables de l'attaque |
| `demo.py` | Démonstration de bout en bout (en mémoire) |
| `net_server.py` | Service vulnérable exposé sur un socket TCP (JSON) |
| `net_client.py` | Client réseau + attaque rejouée par-dessus le socket |
| `test_attack.py` | Tests (dont validation croisée vs `cryptography`) |

## Installation

Aucune dépendance pour exécuter l'attaque : **Python 3 et sa bibliothèque
standard suffisent**. La bibliothèque `cryptography` est *optionnelle*, utilisée
uniquement par les tests pour valider notre AES-GCM contre une implémentation de
référence.

```bash
git clone git@github.com:Jaden38/aes-gcm-nonce-reuse.git
cd aes-gcm-nonce-reuse
python3 demo.py            # démonstration complète
python3 test_attack.py     # tests
# optionnel, pour la validation croisée :
pip install cryptography
```

## Utilisation

`demo.py` joue le scénario complet : le service chiffre tout avec un nonce fixe,
l'attaquant collecte quelques chiffrés, puis récupère le XOR des plaintexts, un
message secret, et enfin **fait accepter par le service un tag forgé** pour un
message qu'il a choisi (« VIREMENT: 1000000 EUR -> attaquant »).

En quoi la PoC prouve quelque chose : le tag forgé est calculé **sans la clé**, à
partir des seules sorties publiques du service, et il est accepté par `decrypt()`.
C'est une rupture totale de l'authenticité.

### Variante réseau (TCP)

Pour coller au « service accessible par un client » du sujet, `net_server.py`
expose le même service vulnérable sur un socket TCP (protocole JSON), et
`net_client.py` rejoue l'attaque complète à distance — l'attaquant ne dispose que
des réponses `encrypt`/`decrypt` du réseau :

```bash
python3 net_client.py          # démarre un serveur local et joue l'attaque via TCP
# ou, séparément :
python3 net_server.py          # terminal 1 : service en écoute sur 127.0.0.1:9999
```

---

# Rapport

## 1. Construction mathématique d'AES-GCM (CTR + GHASH)

GCM combine deux briques sur des blocs de 128 bits, avec une clé AES `K` et un
nonce `N` (96 bits ici).

**Chiffrement (mode compteur, CTR).** On dérive un bloc compteur initial
`J0 = N || 0³¹ || 1`. Le chiffré est

```
Cᵢ = Pᵢ ⊕ AES_K(J0 + i)      (i = 1, 2, …)
```

Le flux `AES_K(J0+1), AES_K(J0+2), …` est le **keystream** : il ne dépend que de
`(K, N)`, **pas du message**.

**Authentification (GHASH).** GHASH travaille dans le corps GF(2¹²⁸) muni du
polynôme de réduction `x¹²⁸ + x⁷ + x² + x + 1`. On pose `H = AES_K(0¹²⁸)` (la
*sous-clé de hachage*). Pour des blocs d'entrée `X₁ … X_m` (données associées,
puis chiffré, puis un bloc de longueurs) :

```
GHASH_H(X) = X₁·H^m ⊕ X₂·H^{m-1} ⊕ … ⊕ X_m·H¹     (· = produit dans GF(2¹²⁸))
```

Le **tag** final est

```
T = AES_K(J0) ⊕ GHASH_H(données associées, C, longueurs)
```

Point essentiel : `H` et `AES_K(J0)` ne dépendent que de `(K, N)`. **Le tag est
donc un polynôme en `H` dont les coefficients sont publics** (ce sont les blocs du
chiffré et des longueurs), décalé par la constante secrète `AES_K(J0)`.

## 2. Pourquoi la réutilisation de nonce casse confidentialité ET authenticité

Réutiliser `N` avec la même clé `K`, c'est réutiliser **le même keystream** et la
**même paire `(H, AES_K(J0))`**.

**Confidentialité (livrables 1 et 2).** Deux chiffrés sous le même nonce :
`C¹ᵢ = Pᵢ¹ ⊕ KSᵢ` et `C²ᵢ = Pᵢ² ⊕ KSᵢ`. Le keystream s'élimine :

```
C¹ ⊕ C² = P¹ ⊕ P²
```

On obtient le XOR des plaintexts (livrable 1). Si l'un des plaintexts est connu,
on en déduit immédiatement l'autre (livrable 2) — la confidentialité tombe sans
aucune notion de clé.

**Authenticité (livrable 3 — la « forbidden attack »).** Avec deux tags `T¹` et
`T²` sous le même nonce, la constante `AES_K(J0)` est identique dans les deux.
Chaque tag s'écrit `T^j = AES_K(J0) ⊕ GHASH_H(C^j)`. En soustrayant (XOR) :

```
T¹ ⊕ T² ⊕ GHASH_H(C¹) ⊕ GHASH_H(C²) = 0
```

C'est une **équation polynomiale en `H`** à coefficients connus : `H` en est une
racine. On la résout par **factorisation sur GF(2¹²⁸)** (recherche de racines via
`pgcd(P(X), X^{2¹²⁸} − X)` puis factorisation à degré égal par la trace). Une
deuxième différence de tags (un 3ᵉ chiffré) et un PGCD lèvent l'ambiguïté et
isolent le vrai `H`. On retrouve ensuite `AES_K(J0) = T¹ ⊕ GHASH_H(C¹)`.

Dès lors, l'attaquant **calcule lui-même** un tag valide pour n'importe quel
chiffré :

```
T* = AES_K(J0) ⊕ GHASH_H(C*)
```

→ rupture totale de l'authenticité, **sans la clé**.

### Schéma de l'attaque

```
   Service (clé K, nonce N FIXE)                Attaquant (sans clé)
   ─────────────────────────────               ─────────────────────
   encrypt(P¹) → (N, C¹, T¹)  ───────────────▶  C¹⊕C² = P¹⊕P²        (livrable 1)
   encrypt(P²) → (N, C², T²)  ───────────────▶  P² = C²⊕C¹⊕P¹        (livrable 2)
   encrypt(P³) → (N, C³, T³)  ───────────────▶
                                                T^a ⊕ T^b = poly(H)=0
                                                racines sur GF(2¹²⁸)
                                                + PGCD  ⟹  H          (livrable 3)
                                                EK_J0 = T¹ ⊕ GHASH_H(C¹)
                                                T* = EK_J0 ⊕ GHASH_H(C*)
   decrypt(C*, T*, N)  ◀───────────────────────  (C*, T*) forgé
        ✓ ACCEPTÉ
```

## 3. Cas réels

- **TLS 1.2 (« Nonce-Disrespecting Adversaries », 2016).** Böck, Zauner et al.
  ont scanné Internet et trouvé de nombreux serveurs HTTPS (équipements réseau,
  load-balancers) générant le nonce GCM de façon défectueuse (compteur réinitialisé,
  aléa biaisé), permettant exactement cette forbidden attack et l'injection de
  contenu dans des sessions TLS. C'est ce qui a motivé, dans **TLS 1.3**, un nonce
  entièrement déterministe dérivé d'un compteur de séquence (plus de nonce « au
  hasard » côté implémentation).
- **WPA2 — KRACK (2017).** La réinstallation de clé force la réutilisation d'un
  nonce/compteur de paquets ; pour les suites GCMP (et CCMP), cela rejoue le
  keystream et, pour GCM, ouvre la voie à la forgerie de paquets.
- **Plus généralement**, tout système qui dérive le nonce d'un compteur tronqué,
  d'un PRNG faible, ou qui le remet à zéro après un redémarrage / clonage de VM est
  exposé. La marge est nulle : **une seule** répétition de nonce suffit.

## 4. Gestion robuste des nonces (contre-mesures)

- **Nonce aléatoire 96 bits** tiré d'un CSPRNG : sûr tant que le nombre de messages
  par clé reste bien sous la borne des anniversaires (≈ 2³² messages pour garder une
  probabilité de collision négligeable). Simple, mais demande un bon aléa.
- **Compteur strictement croissant** (nonce déterministe), associé à un stockage
  persistant et à une **détection de collision/anti-rejeu** : c'est l'approche de
  TLS 1.3. Attention aux redémarrages et au clonage d'état (VM, sauvegardes).
- **Rotation de clé** avant d'approcher les limites d'usage d'une clé.
- **Mode résistant au mauvais usage du nonce** : préférer **AES-GCM-SIV**
  (RFC 8452), où une répétition de nonce ne révèle que l'égalité de messages
  identiques et ne casse pas l'authenticité — un filet de sécurité quand l'unicité
  du nonce ne peut être garantie.

# D2 : registre d'appareils et niveaux de pouvoir — plan, APPROUVÉ (user, 2026-12-10 : « ok pour d2 »)

2026-12-10. Tout dans `~/IA/BernDroid`. Décisions appliquées : B-5, B-6, B-7, B-9.
D2 n'ajoute **aucune** opération qui modifie un appareil : il pose les verrous que D3 à D6 utiliseront.

## 1. Registre d'appareils (B-5 : le « qui »)

- Fichier `~/.local/state/berndroid/registry.json` (droits 0600).
- `berndroid enroll SÉRIE --kind lab|owned|client --owner NOM [--note TEXTE] [--until AAAA-MM-JJ]`
  - l'appareil doit être branché : BernDroid enregistre son identité (fabricant, modèle/produit, SKU) ;
  - `client` exige `--until` (30 jours au plus) et `--note` (référence de l'autorisation écrite) ;
  - `lab` = sacrifiable (ton parc de test), `owned` = à toi mais à préserver (ex. ton moto g84).
- `berndroid registry` (liste), `berndroid unenroll SÉRIE`.
- **Règle dure, dans `ops.execute`** : un appareil non enrôlé, expiré, ou dont l'identité ne correspond plus
  (même série, autre modèle) n'a droit qu'à l'identification (`devices`, `getprop`, `getvar`), quel que soit le mode.
- **B-7** : une opération `destructive` n'est permise que sur `lab` ou `owned`, jamais sur `client`
  sans décision écrite future.

## 2. Niveaux (B-6 : le « comment »)

| Niveau | Activation | Durée | Portée |
|---|---|---|---|
| NORMAL | défaut | — | tous les appareils enrôlés |
| ADVANCED | option `--advanced` sur la commande | la commande | tous les appareils enrôlés |
| GOD | `berndroid god on SÉRIE` : mot de passe GOD (phrase « I AM RESPONSIBLE » retirée le 2026-12-10, décision user) | ≤ 7 jours | **un** appareil enrôlé `lab` ou `owned` |
| GOD + ULTRA | `berndroid god ultra` : GOD actif sur le même appareil + mot de passe Ultra **distinct** + motif écrit | ≤ 8 h, jamais au-delà de GOD | le même appareil |

- Mots de passe argon2id (`argon2-cffi`, licence MIT, paquet Debian `python3-argon2` ; inscrit au registre
  des dépendances). `berndroid god setup` / `berndroid god ultra-setup` ; GOD et Ultra ne peuvent pas être identiques.
- Blocage après 5 erreurs ; `berndroid god off` et verrouillage d'urgence `berndroid lock` (coupe tout de suite).
- Bandeau « GOD » / « GOD + ULTRA » sur chaque commande ; tout est écrit au journal d'audit chaîné
  (activation, refus, erreurs, motif Ultra).
- Limite honnête : sur ton poste, un utilisateur local peut modifier les fichiers d'état. Les verrous
  protègent contre l'erreur et laissent une trace, pas contre toi-même ; c'est documenté.

## 3. Protections non désactivables (B-7)

Liste fermée dans le code (`protections.py`) : contournement FRP / antivol / écran de verrouillage,
extraction de données d'un appareil non enrôlé, interception de communications. Aucune opération portant
une de ces étiquettes ne peut être ajoutée au registre (test qui échoue sinon), et aucun niveau ne la lève.

## 4. Fichiers

`registry.py`, `session.py` (niveaux, mots de passe, durées), `protections.py`, extension de `ops.py`
(enrôlement, niveau, destructif) et de `cli.py` ; `docs/SECURITY_MODEL.md` (modèle de sécurité et modes
privilégiés, exigé par le §8 du WORKING_CONTEXT de BernDroid) ; `docs/DEPENDENCIES.md` (registre des
dépendances et licences).

## 5. Tests (faux outils, comme D1)

Appareil non enrôlé = identification seulement, même en ULTRA ; identité changée = refus ; `client` expiré
= refus ; opération destructive refusée sur `client` ; GOD lié à un seul appareil ; ULTRA sans GOD refusé ;
durées dépassées ; mots de passe identiques refusés ; 5 erreurs = blocage ; `lock` coupe tout ; chaque
refus est audité ; registre sans étiquette interdite.

## 6. Critère d'acceptation

Tests verts ; en réel : enrôlement d'un appareil de test, refus visible sur un appareil non enrôlé,
GOD puis ULTRA activés et coupés, journal d'audit intact.

## État (2026-12-10)

Code écrit, 40 tests verts (dont 20 pour D2). Écart : `--advanced` est une option globale, sans effet tant qu'aucune opération ADVANCED n'existe (D3). Validation réelle (moto g84, owned) : enrôlement OK ; refus « non enrôlé » et « GOD inactif » vus ; `lock` / `unlock` OK.
Retour de user : procédure trop longue → `god ultra SÉRIE` fait GOD + ULTRA en une commande, et les refus certains arrivent avant les mots de passe (41 tests).

# D1 : détection et identification (lecture seule) — APPROUVÉ (user, 2026-12-10 : « continue BernDroid »)

2026-12-10. Tout dans `~/IA/BernDroid`, rien ailleurs. Aucune dépendance hors bibliothèque standard
(pytest pour les tests). Aucune commande qui modifie un appareil.

## Fichiers

| Fichier | Rôle |
|---|---|
| `pyproject.toml` | paquet `berndroid`, commande `berndroid`, Python ≥ 3.11 |
| `src/berndroid/tools.py` | trouve `adb`/`fastboot`, versions ; exécution sans shell, avec délai maximal |
| `src/berndroid/ops.py` | registre des opérations : chacune déclare niveau, lecture seule, destructive, root, bootloader (§4.5). En D1 : seulement des opérations en lecture |
| `src/berndroid/engines/adb.py` | `adb devices -l`, `get-state`, `getprop` → modèle d'appareil |
| `src/berndroid/engines/fastboot.py` | `fastboot devices`, `getvar all` (sortie sur stderr, valeurs multilignes `[0]`, `[1]`… recollées) |
| `src/berndroid/device.py` | identité (fabricant, modèle, nom de code, Android, build, bootloader, slots A/B, FRP) + matrice de capacités |
| `src/berndroid/watch.py` | branchement / débranchement par sondage (1 s) des deux transports ; écart au plan : pas de `adb track-devices`, un seul mécanisme plus simple à tester |
| `src/berndroid/discovery.py` | découverte et identification (ajouté) |
| `src/berndroid/levels.py` | NORMAL, ADVANCED, GOD, GOD + ULTRA (B-6), vérifiés par `ops.execute` |
| `src/berndroid/audit.py` | journal JSONL chaîné SHA-256 (B-9) |
| `src/berndroid/redact.py` | masquage IMEI, MEID, ICCID, numéro de série partiel dans les sorties exportées |
| `src/berndroid/cli.py` | `berndroid devices`, `berndroid info <série>`, `berndroid watch`, option `--json` |
| `tests/` | faux `adb` et `fastboot` qui rejouent des sorties réelles (tundra, IMEI masqués) |

## Tests

- Analyse des sorties réelles (fastboot tundra ; adb dès que la tablette Samsung est chargée).
- Branchement et débranchement simulés, puis réels.
- Le moteur refuse toute commande qui n'est pas dans le registre en lecture seule (test dédié).
- Aucune donnée sensible non masquée dans `--json`.

## Critère d'acceptation

Le Motorola tundra (fastboot) et la tablette Samsung (adb) détectés et identifiés ; débranchement vu ;
tests verts.

## Comment on travaille

J'écris le code et je lance les tests avec les faux outils ici ; tu lances les tests sur les vrais
appareils et le `git commit` (je te donne les commandes).

## État (2026-12-10)

- Code et 20 tests écrits ; tests verts avec les faux outils (sortie réelle du tundra, IMEI masqués).
- Fixture adb de la tablette Samsung **synthétique** : à remplacer par la vraie sortie.
- Reste : validation sur appareils réels (critère d'acceptation).

## Validation réelle (2026-12-10)

moto g84 5G : `unauthorized` puis identifié (Android 16), débranchement vu par `watch`. Correctifs : `ro.boot.verifiedbootstate` pour l'état du bootloader ; `usb:` sur une ligne à part dans `fastboot devices -l` (fastboot Debian 34).

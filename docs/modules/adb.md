# Module « adb » : moteur ADB et registre des opérations

## Rôle

Toute commande envoyée à un appareil passe par **un seul exécuteur**, `ops.execute`, qui ne lance qu'une
opération déclarée au registre (`ops.REGISTRY`). Chaque opération déclare son outil (`adb`, `fastboot`,
`scrcpy`, `apksigner`), ses arguments fixes, son niveau, et ses drapeaux : identification, modifie l'état,
destructive, root, confirmation, permise ou non sur `client`, paquet critique protégé.

## Ordre des vérifications (`ops.py:1-17`, `303-339`, `395-463`)

1. l'opération existe au registre ;
2. aucune étiquette interdite (B-7, `protections.py`) ;
3. hors identification : appareil enrôlé, non expiré, identité inchangée (B-5) ;
4. destructive ou non permise : jamais sur `client` (sauf retrait d'applications) ;
5. niveau suffisant : NORMAL / ADVANCED à la demande, GOD / ULTRA seulement par la session liée à l'appareil ;
6. paramètres typés valides (`params.py`), zones de fichiers, paquet critique, jeton de confirmation.

Chaque refus et chaque opération lancée sont écrits au journal d'audit (noms et chemins, jamais de contenu).

## Commandes CLI

Le moteur sert toutes les commandes : `diag`, `logcat`, `apps`, `app`, `apk-pull`, `install`, `uninstall`,
`app-disable`, `app-enable`, `app-remove-user`, `app-restore-user`, `app-clear-cache`, `trim-caches`, `files`,
`du`, `pull`, `push`, `rm`, `hash`, `root-status`, `screen`, `shell`, `scan`, `idle`, `debloat`,
`reboot-bootloader`, `reset`. Le niveau ADVANCED s'obtient par `--advanced` (avant ou après la sous-commande).

## Fichiers sources

- `src/berndroid/ops.py` : registre (`REGISTRY`), `authorize`, `execute`, paquets critiques.
- `src/berndroid/tools.py` : localisation des outils (`BERNDROID_ADB`… sinon le PATH), exécution sans shell,
  délai maximal par appel.
- `src/berndroid/engines/adb.py` : analyse de `adb devices -l` et `getprop`.
- `src/berndroid/params.py` : validateurs, zones de fichiers, noms de confirmation, rendu des arguments.
- `src/berndroid/target.py` : appareil cible (identification puis opérations par le moteur).
- `src/berndroid/engines/` : analyseurs (`diag.py`, `apps.py`, `files.py`, `scan.py`, `axml.py`, `idle.py`).
- Tests : `tests/test_d2.py` à `tests/test_d5.py`, `tests/test_protections.py`.

## Dépendances

`adb` (paquet Debian, Apache-2.0, B-3). `apksigner` pour `apk-sig`. scrcpy pour l'écran.

## Opérations destructives et garde-fous

| Garde-fou | Source |
|---|---|
| Jeton de confirmation égal au nom attendu (paquet, nom de fichier, chemin complet hors zone, « TOUTES », premier mot du shell) | `ops.py:415-418`, `params.py:240-252` |
| Paquets critiques jamais désactivés ni retirés, plus le lanceur et le clavier actifs lus sur l'appareil | `params.py:25-30`, `ops.py:473-483` |
| Zones : lecture et écriture limitées, levées en GOD (lecture) / GOD + ULTRA (écriture) sur `lab` / `owned` | `params.py:21-22`, `ops.py:384-392` |
| Arguments toujours en liste, chemins entre guillemets pour `adb shell`, après `--` | `tools.py`, `params.py:1-5` |
| `adb.shell_free` : ADVANCED, confirmation, interdit sur `client`, sortie résumée à l'audit | `ops.py:243-245`, `456-459` |
| Downgrade : GOD ; `rm -r` : GOD ; `su.*` en écriture : GOD + ULTRA | `ops.py:183-185`, `292-294`, `278-286` |

## État

**Implémenté** et validé sur appareil réel pour D1 à D4 ; D5 (écran) : validation réelle en attente.

## Limites

Voir `docs/limites-connues.md` : shell libre non vérifiable, `pm clear --cache-only` ignoré, données privées
des apps inaccessibles sans root, pas de Wi-Fi.

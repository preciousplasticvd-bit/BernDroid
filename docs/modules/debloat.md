# Module « debloat » : bloatware

## Rôle

Reconnaître le bloatware installé d'après deux listes communautaires, afficher un aperçu par liste et par
niveau, puis le retirer ou le désactiver en lot **pour l'utilisateur 0**, de façon réversible.

## Commandes CLI

| Commande | Effet |
|---|---|
| `berndroid debloat-update [--from DOSSIER] [--from-b DOSSIER]` | télécharge (git clone --depth 1) ou importe les listes A et B dans `~/.local/state/berndroid/debloat/` |
| `berndroid debloat SÉRIE [--level …] [--list …] [--keep P] [--only P] [--json\|--csv]` | bloatware reconnu, groupé ; aperçu de la sélection |
| `… --remove` ou `--disable` `--advanced` | retrait (`pm uninstall --user 0`) ou désactivation (`pm disable-user --user 0`) en lot |
| `… --restore P` / `--restore-all` | rétablissement (`cmd package install-existing --user 0`) |

Web : page « Bloatware » d'un appareil (cases à cocher, aperçu, application, restauration).

Web, mode GOD : la page « Applications » affiche une case par app (toutes, listées ou non comme bloatware) ;
« Aperçu des apps cochées » puis confirmation par le nombre d'apps retire la sélection par
`pm uninstall --user 0` (opération `adb.apps_remove_user_god`, niveau GOD, jamais sur `client`). Les apps
système retirées vont au même journal que le bloatware et se rétablissent depuis la page « Bloatware ».
Hors GOD, une app système de la liste propose « retirer (système) » au lieu de « désinstaller »
(`adb uninstall` échoue sur la partition system).

## Fichiers sources

- `src/berndroid/debloat.py` : téléchargement, validation, fusion A + B, correspondance avec l'appareil,
  sélection, application, restauration.
- `src/berndroid/ops.py:201-212` : `adb.packages_uninstalled` et les six opérations
  `adb.debloat_{remove,disable}_{safe,caution,unsafe}`.
- `debloat.god_selection` / `debloat.god_remove` : retrait groupé des apps cochées en GOD.
- Tests : `tests/test_debloat.py` ; fixtures `tests/fixtures/debloat/` et `tests/fixtures/debloat-b/`.

## Dépendances

`git` (téléchargement), listes A **android-debloat-list** (AGPL-3.0) et B **UIBloatwareRegistry** (MIT).

## Garde-fous

| Garde-fou | Source |
|---|---|
| Niveau exigé par le moteur selon le classement : sûr / remplacer → ADVANCED ; prudence → GOD ; dangereux → GOD + ULTRA | `ops.py:204-212`, `debloat.py:8-10` |
| Sur `client` : sûr / remplacer seulement | `ops.py:208` (`client_allowed=lvl == "safe"`) |
| Désaccord entre listes : le niveau le plus prudent l'emporte | `debloat.py:187-188` |
| Jamais retirés même cochés : paquets critiques, téléphonie, GMS, GSF, Bluetooth, NFC, WebView… et lanceur / clavier actifs | `debloat.py:38-45`, `ops.py:473-483` |
| Confirmation du lot par le nombre d'apps, puis de chaque paquet par le moteur | `cli.py:938` |
| Retrait réversible (`--user 0`, sans `-k` : refusé sur les apps système par certaines versions d'Android ; les données de l'app pour l'utilisateur 0 sont effacées) ; liste des retraits gardée dans `<état>/debloat/retraits-*.json` | `ops.py:205`, état local |

## État

**Implémenté** ; retrait « sûr » validé sur le Samsung SM-A536B (`owned`) d'après le journal d'audit.

## Limites

- La liste A (AGPL) est téléchargée à chaque installation, **pas livrée** : voir `docs/limites-connues.md` §3.
- Sans `debloat-update`, la commande s'arrête (« liste de bloatware absente »).
- Les classements viennent des listes : ils peuvent être faux pour un modèle donné ; l'aperçu doit être relu.

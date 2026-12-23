# Module « device » : identification et matrice de capacités

## Rôle

Transformer les sorties d'adb (`getprop`) et de fastboot (`getvar all`) en une fiche `Device` : fabricant,
modèle, nom de code, SKU, Android, ROM custom, build, correctif, bootloader, démarrage vérifié, FRP, slots A/B,
et une matrice de capacités. Rien n'est supposé : une capacité inconnue vaut `None`, pas `False`.

## Commandes CLI

| Commande | Effet |
|---|---|
| `berndroid devices [--json]` | appareils adb et fastboot, identifiés ; signale un téléphone vu en USB sans débogage |
| `berndroid info SÉRIE [--json [--raw]]` | fiche complète ; `--raw` ajoute les propriétés brutes (masquées) |
| `berndroid watch [--interval S] [--duration S] [--json]` | branchements, débranchements, changements d'état |

## Fichiers sources

- `src/berndroid/device.py` : `Device`, `from_adb`, `from_fastboot`, `detect_rom`, `capabilities`.
- `src/berndroid/discovery.py` : `list_raw` (adb puis fastboot), `identify`, `discover`.
- `src/berndroid/usbscan.py` : appareils Android vus dans `/sys/bus/usb/devices` sans adb ni fastboot.
- `src/berndroid/watch.py` : sondage (1 s par défaut).
- `src/berndroid/redact.py` : masquage de la série, des IMEI et autres identifiants dans les exports.
- Tests : `tests/test_parsers.py`, `tests/test_discovery.py`, `tests/test_watch.py`.

## Dépendances

Modules `adb` et `fastboot` (opérations d'identification du moteur). Aucune dépendance Python externe.

## Opérations destructives et garde-fous

Aucune. Seules les opérations marquées `identification=True` sont utilisées (`adb.devices`, `adb.get_state`,
`adb.getprop`, `fastboot.devices`, `fastboot.getvar_all`, `ops.py:65-74`) : ce sont les seules permises sur un
appareil non enrôlé (B-5). `usbscan` ne lit que `/sys`, sans rien envoyer au téléphone.

## Détection de ROM

`detect_rom` (`device.py:100-131`) : LineageOS (confirmé sur le g84) et GrapheneOS (confirmé sur le Pixel 7,
marqueurs : Pixel Google + `verifiedbootstate: yellow` + `ro.build.display.id` au format AAAAMMJJNN) ;
/e/OS, crDroid, CalyxOS reconnus mais « à confirmer » ; `yellow` seul ou build `userdebug` / `eng` =
« ROM custom probable ».

## État

**Implémenté**, validé sur appareil réel (D1, 2026-12-10 ; ROM 2026-12-15). Voir `docs/compatibilite.md`.

## Limites

- Sous adb, le SKU n'est pas lu (`from_adb`, `device.py:146-173`) ; seul fastboot le remplit.
- En fastboot, la version d'Android vient de l'empreinte, jamais présentée comme certaine.
- `capabilities["root"]` vaut toujours `None` (`device.py:227`) : le root se détecte par `root-status`.
- 20 fabricants seulement dans `usbscan.ANDROID_VENDORS`.
- Connexion Wi-Fi non gérée (voir `docs/limites-connues.md`).

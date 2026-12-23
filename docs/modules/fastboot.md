# Module « fastboot » : moteur Fastboot

## Rôle

Lire l'état du bootloader et exécuter, pour le flash D6 seulement, les étapes d'un firmware officiel.

## Commandes CLI

| Commande | Effet |
|---|---|
| `berndroid devices` / `info SÉRIE` | appareils en fastboot, variables du bootloader (`getvar all`) |
| `berndroid reboot-bootloader SÉRIE --advanced` | redémarrer un appareil adb en fastboot |
| `berndroid firmware check NOM --serial SÉRIE` | vérifications avant flash (lecture seule) |
| `berndroid flash SÉRIE NOM …` | flash (voir `firmware-recovery.md`) |

## Fichiers sources

- `src/berndroid/engines/fastboot.py` : `parse_devices` (ligne `usb:` à part de fastboot 34), `parse_getvar`
  (valeurs coupées `clé[0]`, `clé[1]` recollées, clés contenant « : »).
- `src/berndroid/ops.py:71-90` : opérations `fastboot.*`.
- `src/berndroid/device.py:176-201` : `from_fastboot` (verrouillage par `unlocked` ou `securestate`, FRP, slots).
- Fixtures : `tests/fixtures/fastboot-devices.txt`, `tests/fixtures/fastboot-getvar-tundra.txt` (sortie réelle,
  identifiants remplacés).

## Dépendances

`fastboot` (paquet Debian, Apache-2.0).

## Opérations et garde-fous

| Opération | Niveau | Remarque |
|---|---|---|
| `fastboot.devices`, `fastboot.getvar_all` | NORMAL, identification | permises sur un appareil non enrôlé |
| `fastboot.getvar` | NORMAL | une variable (nom validé) |
| `fastboot.reboot` | ADVANCED | |
| `fastboot.oem_fb_mode` | GOD + ULTRA, jamais `client` | seulement `fb_mode_set` / `fb_mode_clear` (`firmware.py:27`) |
| `fastboot.flash`, `fastboot.erase` | GOD + ULTRA, destructives, jamais `client` | partition retapée par le moteur ; partitions FRP / verrouillage / antivol interdites (`firmware.py:30-31`) |

Aucune opération de verrouillage ou de déverrouillage (`flashing lock`, `oem lock`, `oem unlock`) n'existe au
registre (B-7).

## État

Identification : **implémenté**, validé sur la sortie réelle du tundra. Écritures : **expérimental**
(code et tests faits le 2026-12-19, validation réelle en attente).

## Limites

- Le tundra est bloqué (bootloader `flashing_locked`) : voir `docs/limites-connues.md`.
- Samsung n'a en général pas de fastboot (mode Download) : **à vérifier** ; rien n'est prévu pour lui.

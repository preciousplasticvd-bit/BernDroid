# Module « firmware / recovery » (D6)

## Rôle

Restaurer un firmware **officiel** vérifié par fastboot, et lancer une réinitialisation d'usine par le
recovery **officiel**. Jamais de contournement de FRP, d'antivol ou de verrouillage ; jamais de reverrouillage
du bootloader (B-7).

## Commandes CLI

| Commande | Effet | Niveau |
|---|---|---|
| `berndroid firmware list` | firmwares rangés (`<état>/firmware/`, `var/firmware/`, ou `$BERNDROID_FIRMWARE`) | sur le PC |
| `berndroid firmware verify NOM` | MD5 / SHA-1 recalculés contre `flashfile.xml` | sur le PC |
| `berndroid firmware check NOM --serial SÉRIE [--keep-data]` | vérifications avant flash, rien n'est écrit | lecture fastboot |
| `berndroid flash SÉRIE NOM [--keep-data] [--other-version] [--confirm-serial XXXX --confirm PHRASE]` | flash étape par étape, puis redémarrage | GOD + ULTRA, `lab` / `owned` |
| `berndroid reset SÉRIE [--confirm-serial XXXX --confirm PHRASE]` | redémarrage en recovery ; l'effacement se fait sur le téléphone | GOD + ULTRA, `lab` / `owned` |
| `berndroid google-guide SÉRIE` | guide de reconnexion au compte Google (fichier `guide-compte-google.md`) | — |

Pas de route web pour `flash` ni `reset`.

## Fichiers sources

- `src/berndroid/firmware.py` : lecture de `flashfile.xml` / `servicefile.xml`, empreintes, `FbTarget`,
  `preflight`, `flash`, `reset_preflight`, `reset_via_recovery`, textes `RECOVERY_STEPS` et `GOOGLE_GUIDE`.
- `src/berndroid/ops.py:76-95` : `fastboot.getvar`, `oem_fb_mode`, `flash`, `erase`, `reboot`,
  `adb.reboot_bootloader`, `adb.reboot_recovery`, `adb.accounts`.
- Tests : `tests/test_d6.py` (10 tests : registre et empreintes, flash complet, servicefile, niveau ULTRA,
  refus client / modèle / batterie / autre appareil, empreinte fausse, validateurs B-7, reset).

## Dépendances

`fastboot`, `adb`. Firmwares Motorola rangés à la main (jamais versionnés ni redistribués).

## Garde-fous

| Vérification | Source |
|---|---|
| `flashfile.xml` refusé s'il contient un `oem … lock`, une opération `*lock*`, une commande OEM inconnue, une partition protégée (`frp`, `persist`, `config`, `devinfo`, `misc`, `efs`, `modemst*`…) ou une image sans empreinte | `firmware.py:27-33`, `89-118` |
| Appareil enrôlé, jamais `client`, un seul appareil en fastboot, modèle du firmware = nom de code de l'appareil | `firmware.py:234-245`, `221-226` |
| Batterie : tension ≥ 3800 mV en fastboot (≈ 50 %) ; > 50 % sous Android pour `reset` | `firmware.py:34-35`, `246-251`, `382-386` |
| Version différente de celle de l'appareil : refus sans `--other-version` (risque d'anti-retour) | `firmware.py:255-258`, `288-289` |
| Empreintes recalculées à chaque flash, fichier dans le dossier du firmware (pas de lien symbolique) | `firmware.py:180-196` |
| Confirmation : 4 derniers caractères de la série + « EFFACER ET FLASHER CODENAME » (« FLASHER CODENAME » avec `--keep-data`) ; reset : « EFFACER CODENAME » | `firmware.py:266-267`, `290-292`, `371-372`, `401-403` |
| Niveau GOD + ULTRA vérifié par le moteur avant la première étape | `firmware.py:293-294` |
| Comptes Google comptés (jamais nommés) : avertissement FRP avant `reset` | `firmware.py:354-360`, `387-391` |
| Audit : `flash_start` (SHA-256 des images), `flash_failed`, `flash_done`, `factory_reset_recovery` | `firmware.py:298-326`, `407-409` |

## État

**Expérimental** : code et tests faits le 2026-12-19, validation réelle en attente sur le g84 `lab`
(`ROADMAP.md`, D6). Le tundra reste bloqué (`docs/limites-connues.md`).

## Limites

- Format Motorola seulement (`flashfile.xml`) ; Samsung, Google, OnePlus : non supportés.
- Une étape `erase` / `oem` / `getvar` en échec ne stoppe pas le flash (comme `flash-tundra.sh`).
- Étapes du recovery génériques ; intitulés propres à chaque fabricant **à vérifier**.
- Flasher le firmware Motorola sur le g84 LineageOS remplacerait LineageOS : conséquences **à vérifier**.

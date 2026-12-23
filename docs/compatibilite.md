# BernDroid : matrice de compatibilité

Version du 2026-12-19. Répond au MASTER_BRIEF §13 (« Maintain a compatibility matrix covering manufacturers,
models, Android versions, connection modes, and supported operations »).

Ce document a été écrit **sans brancher ni interroger aucun téléphone**. Il s'appuie uniquement sur :

- le code (`src/berndroid/`) et les tests (`tests/`, 258 tests verts le 2026-12-19, outils réels neutralisés) ;
- les fixtures (`tests/fixtures/`), qui sont des sorties réelles quand leur en-tête le dit ;
- le registre et le journal d'audit locaux (`~/.local/state/berndroid/registry.json`, `audit.jsonl`), lus pour
  savoir quelles opérations ont **déjà réussi** sur quel modèle (aucun numéro de série n'est recopié ici) ;
- les documents existants (`DECISIONS.md` pour le parc de test et le journal du tundra, `D3-PLAN.md` à `D6`).

Un point qui ne se déduit pas de ces sources est marqué **à vérifier**.

## Légende

| État | Sens |
|---|---|
| **implémenté** | l'opération existe au registre du moteur (`ops.py`), elle est couverte par les tests ; « ✔ réel » = elle a réussi au moins une fois sur ce modèle d'après le journal d'audit |
| **partiel** | le code existe mais une partie ne marche pas sur ce modèle, ou seulement par un repli (le détail est donné) |
| **expérimental** | code écrit et testé avec de faux outils, validation sur appareil réel **en attente** (D5, D6) |
| **planifié** | prévu dans `ROADMAP.md` ou un plan, aucun code |
| **non supporté** | aucun code, ou refusé par une règle du moteur (la règle est citée) |

« Refusé (règle) » n'est pas une limite technique : c'est le moteur qui refuse, par exemple un appareil non
enrôlé (B-5, `registry.py` → `Registry.check`) ou un appareil `client` (B-7, `ops.py:327-330`).

## 1. Appareils connus

| Appareil | Nom de code | SKU / modèle | Système constaté | Bootloader | Enrôlement | Source |
|---|---|---|---|---|---|---|
| Motorola moto g84 5G (n° 1) | `bangkk` | XT2347-2 (`ro.boot.hardware.sku`) | LineageOS 23.2 NIGHTLY, Android 16, correctif 2026-03-01 | déverrouillé (`verifiedbootstate: orange`) | `owned` | `tests/fixtures/g84/getprop-lineage.txt`, `DECISIONS.md`, rapports locaux |
| Motorola moto g84 5G (n° 2) | `bangkk` | XT2347-2 **à vérifier** (SKU non relu : BernDroid ne lit pas le SKU sous adb, voir `limites-connues.md`) | Android 13 d'origine (T3TC33.18-48-6), correctif 2023-09-01 | verrouillé (`green`) | `lab` | `DECISIONS.md`, rapports locaux |
| Samsung Galaxy A53 5G | `a53x` | SM-A536B | Android 12, correctif 2022-04-01 | verrouillé (`green`) | `owned` (2026-12-17) | registre et rapport local du 2026-12-17 ; **aucune fixture** dans le dépôt |
| OnePlus IV2201 (nom commercial **à vérifier**) | `OP555BL1` | IV2201 | Android 12, correctif 2022-09-05 | verrouillé (`green`) | `owned` (2026-12-17) | `tests/fixtures/idle/*.txt` (sorties réelles), rapport local |
| Google Pixel 7 | `panther` | Pixel 7 | GrapheneOS 2026071501, Android 17, correctif 2026-07-05 | verrouillé avec la clé GrapheneOS (`yellow`) | **non enrôlé** (téléphone principal de user, lecture seule stricte) | `tests/fixtures/pixel7/getprop-grapheneos.txt`, `DECISIONS.md` |
| Motorola edge 30 fusion | `tundra` | XT2243-1 | ne démarre qu'en fastboot ; empreinte Android 12 (S3SJ32.1-15-7) | **verrouillé** (`securestate: flashing_locked`), « OEM unlocking » désactivé | non enrôlé d'après le registre | `tests/fixtures/fastboot-getvar-tundra.txt`, journal du tundra dans `DECISIONS.md` |

Autres appareils vus dans le registre ou les tests (hors liste demandée, donnés pour mémoire) :

| Appareil | Système | Enrôlement | Remarque |
|---|---|---|---|
| Motorola moto g55 5G (`taipei`) | Android 16, `orange` | `owned` | diagnostic, apps, scan, surveillance au repos réussis |
| Motorola moto g86 5G (`nice`) | Android 16, `orange` | `owned` | diagnostic rapide, apps, scan réussis ; `su -c id` en échec |
| Samsung SM-T560NU (`gtelwifiue`, tablette) | Android 7.1.1 | `lab` | diagnostic complet avec 3 mesures indisponibles ; `top` en échec |
| Samsung SM-T380 (`gta2swifi`) | Android 9 | — | **fixture synthétique** (`tests/fixtures/adb-getprop-samsung.txt` le dit), appareil par défaut des tests |

## 2. Modes de connexion

| Mode | État | Détail et source |
|---|---|---|
| USB, adb (`device`) | **implémenté** ✔ réel | `adb devices -l` puis `getprop` (`discovery.py`, `engines/adb.py`) ; validé sur tous les appareils adb ci-dessus |
| USB, adb non autorisé (`unauthorized`) | **implémenté** ✔ réel | état reconnu, capacité `adb_needs_authorization` (`device.py:222`) ; vu sur le g84 (`var/d2-reel.txt`) |
| USB sans débogage actif | **implémenté** | lecture de `/sys/bus/usb/devices` seulement, 20 fabricants reconnus par identifiant USB (`usbscan.py`) |
| USB, fastboot | **implémenté** ✔ réel (identification) | `fastboot devices -l`, `getvar all` (`engines/fastboot.py`) ; sortie réelle du tundra |
| Recovery / sideload | **partiel** | l'état adb est affiché tel quel (`device.py:18`) ; aucune opération propre au recovery, sauf le redémarrage vers lui (`adb.reboot_recovery`) |
| Wi-Fi (`adb pair`, `adb connect`, `adb tcpip`) | **non supporté** | aucune opération `pair` / `connect` / `tcpip` au registre (`ops.py`). Un appareil connecté en Wi-Fi par un `adb connect` lancé à la main apparaîtrait peut-être dans `adb devices` avec une série `IP:port` : comportement **à vérifier**, non testé |
| Émulateur Android | **à vérifier** | prévu par B-4 pour les tests répétables ; aucun test ni fixture d'émulateur (la série `EMUTEST0002` des fixtures est un appareil `unauthorized` fictif) |

## 3. Opérations par appareil

Colonnes : g84-L = moto g84 LineageOS (`owned`) ; g84-S = moto g84 Android 13 d'origine (`lab`) ; A53 = Samsung
SM-A536B ; OP = OnePlus IV2201 ; P7 = Pixel 7 (non enrôlé) ; T = edge 30 fusion `tundra` (fastboot seul).

### 3.1 Identification et registre (D1, D2)

| Opération (commande) | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Détection, fiche (`devices`, `info`) | `adb.devices`, `adb.getprop`, `fastboot.devices`, `fastboot.getvar_all` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel (fastboot) |
| Détection de ROM custom (`device.py:detect_rom`) | — | LineageOS confirmé | stock | stock | stock | GrapheneOS confirmé | « Android 12 ? (empreinte) » |
| Surveillance des branchements (`watch`) | sondage 1 s (`watch.py`) | implémenté | implémenté | implémenté | implémenté | implémenté | implémenté |
| Enrôlement (`enroll`, web) | `registry.py` | ✔ `owned` | ✔ `lab` | ✔ `owned` | ✔ `owned` | non enrôlé (choix) | non enrôlé ; enrôlable en fastboot (identité : fabricant, nom de code, SKU) **à vérifier** sur l'appareil |

### 3.2 Diagnostics (D3, lecture seule, appareil enrôlé)

| Opération | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Diagnostic rapide et complet (`diag`, `history`, `compare`) | `adb.battery`, `thermal`, `storage`, `memory`, `uptime`, `cpu`, `packages_*`, `top` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel (1 mesure indisponible) | implémenté ✔ réel | refusé (non enrôlé, B-5) | non supporté (adb requis) |
| Plantages (`diag --full --advanced`) | `adb.crashes` (ADVANCED) | implémenté ✔ réel | implémenté | implémenté | implémenté ✔ réel | refusé (B-5) | non supporté |
| Journal système (`logcat --advanced --lines N`) | `adb.logcat` (ADVANCED, 1 à 50 000, défaut 5000) | implémenté ✔ réel | implémenté | implémenté | implémenté | refusé (B-5) | non supporté |

### 3.3 Applications (D4)

| Opération | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Inventaire, tri, source (`apps`) | `adb.apps_list*`, `apps_dump`, `device_time` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | refusé (B-5) | non supporté |
| Tailles (`apps --sizes`) | `adb.diskstats` | implémenté ✔ réel | implémenté | implémenté ✔ réel | implémenté ✔ réel | refusé | non supporté |
| Fiche, permissions (`app`) | `adb.app_info` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | refusé | non supporté |
| Extraction d'APK (`apk-pull`) | `adb.app_path`, `apk_pull`, `apk_sha256` | implémenté ✔ réel | implémenté ✔ réel | implémenté | implémenté | refusé | non supporté |
| Installation (`install`) | `adb.install`, `install_replace`, `install_downgrade` (GOD) | implémenté | implémenté ✔ réel | implémenté | implémenté | refusé | non supporté |
| Désinstallation (`uninstall`) | `adb.uninstall`, `uninstall_keep` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel (au moins un échec aussi noté) | refusé | non supporté |
| Désactiver / retirer pour l'utilisateur (`app-disable`, `app-remove-user`, `app-restore-user`) | `adb.app_disable`, `app_remove_for_user`, `app_restore_for_user` | implémenté | implémenté | implémenté | implémenté | refusé | non supporté |
| Vider le cache d'une app (`app-clear-cache`) | `su.app_clear_cache` (GOD, root) → `adb.app_clear_cache` → `adb.app_clear_ext_cache` | **partiel** : `pm clear --cache-only` ignoré par Android pour adb (`apps.py:411-413`), root refusé | implémenté | **partiel** ✔ réel : cache externe vidé (au moins un échec aussi noté) | implémenté | refusé | non supporté |
| Réduire tous les caches (`trim-caches`) | `adb.trim_caches` | implémenté | implémenté | implémenté | implémenté | refusé | non supporté |
| Bloatware (`debloat`, retrait en lot) | `adb.debloat_{remove,disable}_{safe,caution,unsafe}` | implémenté | implémenté | implémenté ✔ réel (niveau « sûr ») | implémenté | refusé | non supporté |

### 3.4 Fichiers et root (D4, B-8)

| Opération | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Lister, occupation (`files`, `du`) | `adb.ls`, `adb.du`, `adb.stat` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté | refusé | non supporté |
| Copies vérifiées SHA-256 (`pull`, `push`, `hash`) | `adb.pull`, `push`, `push_overwrite`, `sha256` | implémenté | implémenté ✔ réel | implémenté | implémenté | refusé | non supporté |
| Suppression (`rm`, `rm --recursive` en GOD) | `adb.rm`, `adb.rm_recursive` | implémenté | implémenté ✔ réel (`rm`) | implémenté | implémenté | refusé | non supporté |
| Détection du root (`root-status`) | `su.id` | implémenté ✔ réel : demande Magisk **refusée** sur le téléphone, root non utilisable | implémenté (bootloader verrouillé : root improbable, **à vérifier**) | implémenté | implémenté | refusé | non supporté |
| Lecture / écriture par su (GOD / GOD + ULTRA) | `su.ls`, `su.cat`, `su.cp`, `su.rm`… | **expérimental** (root refusé, jamais réussi) | non supporté sans root | non supporté sans root | non supporté sans root | refusé | non supporté |
| Enracinement par Magisk | — | **planifié** (`docs/D6-ROOT-PLAN.md`, en attente d'accord) | planifié | — | — | — | — |

### 3.5 Écran, shell, web (D5)

| Opération | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Capture d'écran (`screen shot`) | `adb.screenshot` | implémenté | implémenté ✔ réel | implémenté | implémenté | refusé | non supporté |
| Miroir, contrôle, enregistrement (`screen mirror|control|record`) | `scrcpy.*` | **expérimental** (lancé d'après l'audit, résultat non noté) | **expérimental** (idem) | expérimental | expérimental | refusé | non supporté |
| Shell libre (`shell`, console web) | `adb.shell_free` | implémenté (une tentative en échec notée) | implémenté | implémenté | implémenté | refusé | non supporté |
| Interface web (`web`) | `web/app.py` | **expérimental** : validation réelle en attente (`ROADMAP.md`, D5) | idem | idem | idem | identification seulement | identification seulement |

### 3.6 Anti-virus manuel et surveillance au repos (D6.5)

| Opération | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Collecte de sécurité (`scan`) | `adb.sec_*`, `apk_sha256` | implémenté ✔ réel | implémenté ✔ réel | implémenté ✔ réel | implémenté (pas de collecte notée) | refusé | non supporté |
| Politiques Magisk (`scan`, GOD) | `su.magisk_policies` | partiel (root refusé) | non supporté sans root | non supporté sans root | non supporté sans root | refusé | non supporté |
| Analyse BernScan (`scan --bernscan`, web) | programme externe `bernscan` | implémenté (dépend de BernScan installé) | idem | idem | idem | refusé | non supporté |
| Surveillance au repos (`idle start` / `idle stop`) | `adb.idle_batterystats`, `idle_netstats`, `idle_deviceidle` | implémenté | implémenté | implémenté | implémenté ✔ réel (fixtures réelles) | refusé | non supporté |

### 3.7 Fastboot, firmware, recovery (D6)

| Opération | Opérations moteur | g84-L | g84-S | A53 | OP | P7 | T |
|---|---|---|---|---|---|---|---|
| Redémarrer en fastboot (`reboot-bootloader`) | `adb.reboot_bootloader` (ADVANCED) | implémenté | implémenté | implémenté (Samsung : pas de mode fastboot sur la plupart des modèles, mode « Download » à la place, **à vérifier**) | implémenté | refusé | — |
| Firmwares rangés et empreintes (`firmware list` / `verify`) | sur le PC | firmware XT2347-2 V1TCS35H.88-16-1 rangé dans `var/firmware/` | idem | non supporté (format Samsung) | non supporté | non supporté | firmware XT2243-1 S3SJ32.1-15-7 rangé dans `var/firmware/` |
| Vérification avant flash (`firmware check`) | `fastboot.getvar_all` + `firmware.preflight` | **expérimental** | **expérimental** | non supporté | non supporté | non supporté | **expérimental** ; verdict attendu : bootloader verrouillé, voir ci-dessous |
| Flash du firmware officiel (`flash`) | `fastboot.flash`, `erase`, `oem_fb_mode` (GOD + ULTRA), `reboot` | **expérimental** (remplacerait LineageOS par le système Motorola : conséquences **à vérifier**) | **expérimental**, appareil de validation prévu (`ROADMAP.md`) | **non supporté** : seul le format Motorola `flashfile.xml` est lu (`firmware.py:1`) ; ni Odin ni Heimdall | non supporté (pas de lecteur de firmware OnePlus) | non supporté (pas d'image d'usine Google) ; non enrôlé | **bloqué** : bootloader `flashing_locked`, `flash permission denied` dès `gpt.bin` (essai manuel du 2026-12-09/10, avant le code D6, `var/firmware/flash-tundra-*.log`) |
| Réinitialisation d'usine par le recovery (`reset`) | `adb.reboot_recovery` (GOD + ULTRA) | **expérimental** | **expérimental** | expérimental (les intitulés du recovery Samsung peuvent différer des étapes affichées, **à vérifier**) | expérimental | refusé | non supporté (adb requis) |
| Guide du compte Google (`google-guide`) | texte seul (`firmware.GOOGLE_GUIDE`) | implémenté | implémenté | implémenté | implémenté | implémenté | implémenté |
| Reverrouillage du bootloader, contournement FRP | — | **non supporté** (B-7 : aucune opération au registre, firmware contenant un `oem lock` refusé, `firmware.py:99-100`) | idem | idem | idem | idem | idem |

### 3.8 Étapes suivantes

| Domaine | État | Source |
|---|---|---|
| Security Lab (JADX, APKTool, MobSF, Frida) | **planifié** (D7) | `ROADMAP.md` |
| Automatisation, multi-appareils en parallèle | **planifié** (D8) | `ROADMAP.md` |
| Assistant IA local (Ollama) | **planifié** (D9) | `ROADMAP.md` |
| Raspberry Pi 4 (arm64) | **planifié** (D10) | `ROADMAP.md` |

## 4. Mise à jour de cette matrice

- Après chaque validation sur un appareil réel, passer la case à « ✔ réel » et citer la date.
- Pour retrouver ce qui a réussi, sans afficher les numéros de série : lire `audit.jsonl`, garder les événements
  `op` avec `rc == 0`, et relier la série au modèle par `registry.json`. Le journal note aussi `rc != 0` :
  un échec n'est pas forcément un défaut (chemin absent, refus Android), il faut lire le contexte.
- Un nouvel appareil : l'ajouter au tableau 1 (modèle, nom de code, SKU, système, bootloader, type
  d'enrôlement) et à `DECISIONS.md` (parc de test).

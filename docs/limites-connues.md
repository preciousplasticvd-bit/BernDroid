# BernDroid : limites et bugs connus

Version du 2026-12-19. Établi par lecture du code, des tests et des documents, **sans appareil branché**.
Chaque point cite sa source. Les hypothèses sont marquées **à vérifier**.

Recherche faite dans `src/` : aucun `TODO`, `FIXME`, `XXX`, `HACK` ni `NotImplementedError` (le seul « XXXX »
est le motif d'une carte SD dans un message, `params.py:79`). Les limites ci-dessous viennent donc des
commentaires, des docstrings, de la logique du code et des documents.

## 1. Logcat : `--lines` lisait toujours 5000 lignes (corrigé)

- **Constat d'origine** (2026-12-10) : « Écart : `adb.logcat` lit 5000 lignes fixes » (`docs/D3-PLAN.md:93`).
- **État actuel du code : corrigé.** `--lines` est passé au moteur (`src/berndroid/cli.py:318-320`,
  `count=args.lines`) ; l'opération `adb.logcat` lance `logcat -d -t {n}` avec un entier borné
  `count=(1, 5000, 50000)` (`src/berndroid/ops.py:113-115`), validé par `ops._count` (`ops.py:342-353`), refus
  audité hors bornes. Correction notée dans `docs/D3-PLAN.md:68-70`.
- **Test** : `tests/test_d3.py:268-279` (`test_logcat_lines`) vérifie `logcat -d -t 200`, le défaut 5000 et le
  refus de 0, 50001 et -3. Il passe (258 tests verts le 2026-12-19).
- **Reste** :
  - adb ajoute une ligne « beginning of … » par tampon : 200 lignes demandées donnent 203 lignes (`D3-PLAN.md:69-70`).
  - Le fichier écrit (`<état>/logs/<série>/<date>.txt`, droits 0600) **n'est pas masqué** : un journal système
    peut contenir des données personnelles (avertissement affiché, `cli.py:330-331`).
  - Pas de logcat dans l'interface web (aucune route, `web/app.py`).
- Si le bug est encore observé sur un téléphone : **à vérifier** (la version du code lancée et la commande
  réelle notée dans `audit.jsonl`, champ `count`).

## 2. Motorola edge 30 fusion (`tundra`) : bloqué, bootloader verrouillé

Source : journal du tundra dans `docs/DECISIONS.md`, fixture `tests/fixtures/fastboot-getvar-tundra.txt`,
journaux `var/firmware/flash-tundra-*.log` (non versionnés).

- Le téléphone ne démarre qu'en fastboot (`reason: UTAG bootmode configured as fastboot`) ; après
  `fb_mode_clear` : « No valid operating system could be found ».
- `securestate: flashing_locked` : le flash du firmware officiel S3SJ32.1-15-7 (MD5 vérifiés) est refusé dès
  `gpt.bin` (`flash permission denied`). Rien n'a été écrit.
- `fastboot oem unlock` est refusé : « OEM unlocking » est désactivé dans Android, inaccessible sans système.
- Cause probable (hypothèse de `DECISIONS.md`) : bootloader reverrouillé alors que le système installé ne
  démarre pas avec ce verrouillage.
- Ces essais ont été faits à la main (`var/firmware/flash-tundra.sh`) le 2026-12-09/10, **avant** le code D6.
  Le flash BernDroid n'a pas encore été lancé sur le tundra ; avec un bootloader verrouillé, `preflight`
  avertit que seules des images officielles signées passent (`firmware.py:259-261`) : le résultat attendu est le
  même refus (**à vérifier**).
- Pistes restantes, hors BernDroid : Motorola Software Fix (Rescue and Smart Assistant), puis centre de service.
  BernDroid ne contourne pas le verrouillage (B-7).
- Leçon appliquée au code : aucune opération de reverrouillage au registre, et un `flashfile.xml` qui contient
  un `oem … lock` ou une opération `*lock*` est refusé (`firmware.py:99-100`, `113-114`).

## 3. Listes de bloatware : la liste AGPL est téléchargée, pas intégrée au paquet

Sources : `src/berndroid/debloat.py:1-11`, `28-31`, `116-158`, `161-190` ; `docs/DEPENDENCIES.md`.

- **Ce qui existe** : `berndroid debloat-update` télécharge par `git clone --depth 1` la liste A
  **android-debloat-list** (MuntashirAkon, **AGPL-3.0**) et la liste B **UIBloatwareRegistry** (PixelCode01, MIT).
  Les JSON validés, le `COPYING` (AGPL), le `LICENSE-B` et un `meta.json` (source, commit, date) sont écrits dans
  `~/.local/state/berndroid/debloat/` (`debloat.data_dir()`, `debloat.py:56`). `debloat` et la page web
  « Bloatware » lisent ce dossier à l'exécution (`debloat.load()`).
- **Ce qui n'existe pas** : la liste n'est **pas livrée** dans le dépôt ni dans le paquet Python
  (`pyproject.toml` n'embarque que `data/*.json`, soit `data/av-known.json`). Sans `debloat-update`, la commande
  s'arrête avec « liste de bloatware absente » (`debloat.py:162-164`).
- **Pourquoi** (d'après `DEPENDENCIES.md` : « non livrée avec BernDroid : chaque installation la télécharge ; à
  revoir avant toute distribution commerciale (AGPL) ») : livrer des données AGPL avec BernDroid ferait de la
  distribution une redistribution soumise à l'AGPL.
- **Implications de licence** (lecture générale de l'AGPL-3.0, **à vérifier par un juriste avant toute vente**) :
  - Usage personnel et atelier : téléchargement par chaque installation, mention de la source et licence
    gardée à côté des données : conforme en l'état.
  - Redistribuer BernDroid **avec** la liste A (paquet, image Raspberry Pi D10, édition commerciale) : il faudrait
    redistribuer la liste sous AGPL, avec sa licence et ses sources ; reste **à vérifier** si cela s'étend au code
    de BernDroid qui la lit (œuvre combinée ou simple lecture de données).
  - L'AGPL vise aussi l'usage par le réseau (§13) : l'interface web n'écoute que sur 127.0.0.1 aujourd'hui ; si
    elle devenait un service offert à des tiers, cette clause serait **à vérifier**.
  - La liste B (MIT) peut être livrée avec sa mention MIT ; elle ne l'est pas encore non plus.
  - Les fixtures `tests/fixtures/debloat/` semblent synthétiques (descriptions en français, `COPYING` de 59
    octets « extrait pour les tests ») ; **à vérifier** qu'elles ne contiennent aucun extrait réel de la liste A.

## 4. Autres limites relevées dans le code

### Connexion et identification

| Limite | Source |
|---|---|
| Aucune connexion Wi-Fi : pas d'opération `adb pair`, `adb connect` ni `adb tcpip` au registre | `ops.py` (registre complet) |
| Sous adb, le SKU n'est pas lu (`from_adb` ne remplit pas `sku`, alors que `ro.boot.hardware.sku` existe sur le g84) ; seul fastboot le donne. L'identité comparée à l'enrôlement ignore un champ inconnu d'un côté | `device.py:146-160`, `registry.py:51-60` |
| L'identité (fabricant, modèle, nom de code, SKU) détecte un changement d'appareil, elle ne l'authentifie pas | `docs/SECURITY_MODEL.md` (Limites connues), `registry.py` |
| En fastboot, le modèle commercial n'est pas comparé (seul le nom de code) ; la version Android vient de l'empreinte et n'est jamais présentée comme certaine | `device.py:57-60`, `185-186` |
| La capacité `root` de la fiche vaut toujours `None` ; le root se détecte à part (`root-status`) | `device.py:227`, `root.py` |
| ROM /e/OS, crDroid, CalyxOS : marqueurs non confirmés sur un appareil réel (« à confirmer » affiché) | `device.py:92-94` |
| Détection USB sans débogage : 20 identifiants de fabricants seulement | `usbscan.py:11-16` |
| Branchements vus par sondage (1 s par défaut), pas par `adb track-devices` | `watch.py` |

### Applications, fichiers, cache

| Limite | Source |
|---|---|
| `pm clear --cache-only` est ignoré par Android pour adb (permission réservée au système) : repli sur le cache externe, ou su en GOD | `apps.py:411-413`, commit `45e92c1` |
| Données privées des apps (`/data/data`, contenu d'`Android/data`) et données chiffrées inaccessibles sans root ; le refus est rapporté tel quel | `files.py:1-5`, `docs/D4-PLAN.md:99-111` |
| Zones de fichiers : lecture `/sdcard`, `/storage/emulated/0`, `/storage/self/primary`, `/data/local/tmp`, carte SD ; écriture strictement sous `/sdcard`, `/storage/emulated/0`, `/data/local/tmp` (levées seulement en GOD / ULTRA sur `lab` / `owned`) | `params.py:21-22`, `ops.py:384-392` |
| Shell libre : le moteur ne peut pas vérifier les étiquettes B-7, les zones ni les paquets critiques ; interdit sur `client`, l'audit garde la commande et un résumé de la sortie seulement | `ops.py:242-245`, `456-459`, `docs/D5-PLAN.md:37-38` |
| Root : la demande Magisk a été refusée sur le g84 LineageOS (`root.json` local) ; `adb root` n'est jamais lancé ; les opérations `su.*` n'ont donc jamais réussi sur un vrai appareil | `root.py:1-9` |

### Firmware et recovery (D6, validation réelle en attente)

| Limite | Source |
|---|---|
| Seul le format Motorola `flashfile.xml` (et `servicefile.xml` pour garder les données) est lu : rien pour Samsung (Odin / Heimdall), Google (images d'usine), OnePlus | `firmware.py:1`, `121-146` |
| En fastboot, la batterie est estimée par la tension (≥ 3800 mV ≈ 50 %, approximation) ; tension illisible = refus | `firmware.py:34-35`, `246-251` |
| Pendant le flash, une étape `erase`, `oem` ou `getvar` en échec est notée et la suite continue (comme `flash-tundra.sh`) ; seule une étape `flash` en échec arrête | `firmware.py:313-320` |
| La réinitialisation se fait sur le téléphone, par son propriétaire : BernDroid redémarre en recovery et affiche des étapes génériques (« Wipe data/factory reset ») ; les intitulés propres à chaque fabricant sont **à vérifier** | `firmware.py:330-336`, `396-410` |
| `flash` et `reset` n'existent qu'en ligne de commande (aucune route web) | `web/app.py` (routes) |
| Plan root par Magisk : document seulement, en attente d'accord | `docs/D6-ROOT-PLAN.md` |

### Surveillance au repos, anti-virus

| Limite | Source |
|---|---|
| Branché en USB, le téléphone se charge et n'entre pas en Doze : seule la période débranchée compte | `idle.py:9` |
| Sans root, on voit combien chaque app envoie sur le réseau, pas vers où | `idle.py:10` |
| MalwareBazaar : usage gratuit « fair use » ; un usage commercial peut demander l'abonnement payant | `malwarebazaar.py` (docstring) |
| BernScan est un programme séparé : sans lui, l'analyse n'est pas disponible (« BernScan non installé ») | `bernscan.py` (docstring) |

### Sécurité locale, audit, web

| Limite | Source |
|---|---|
| Les fichiers d'état (`registry.json`, `secrets.json`, `session.json`, 0600) peuvent être modifiés par l'utilisateur local : les verrous protègent contre l'erreur, pas contre le propriétaire du poste | `session.py:10-11`, `SECURITY_MODEL.md` |
| Le journal d'audit est chaîné par SHA-256 sans ancrage externe : `audit-verify` détecte une ligne modifiée, mais un journal entièrement réécrit avec une chaîne recalculée ne serait pas détecté (déduit du code, **à vérifier** si le besoin existe) | `audit.py:26-67` |
| Chaque écriture au journal relit tout le fichier pour trouver le dernier hachage : le coût croît avec la taille du journal (pas mesuré, **à vérifier**) | `audit.py:35-43` |
| Sessions web en mémoire : un redémarrage du serveur déconnecte | `web/auth.py` (docstring) |
| **Écart non commité** : la copie de travail de `session.py` baisse `MIN_PASSWORD` de 12 à 6 et `MIN_REASON` de 10 à 8 par rapport au dernier commit ; **à vérifier** que c'est voulu avant de le commiter | `git diff src/berndroid/session.py` |

### Licences et dépendances

| Limite | Source |
|---|---|
| scrcpy : redistribution **à vérifier** (FFmpeg LGPL et SDL3 embarqués) | `docs/DEPENDENCIES.md` |
| Firmwares tiers de `var/firmware/` : jamais versionnés ni redistribués | `.gitignore`, `DEPENDENCIES.md` |

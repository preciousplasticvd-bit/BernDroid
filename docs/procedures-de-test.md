# BernDroid : procédures de test

Version du 2026-12-19. Deux niveaux : la suite automatique (aucun téléphone), puis la validation sur un vrai
appareil, module par module. Une fonction n'est validée qu'après le second (MASTER_BRIEF §13).

## 1. Suite automatique (pytest)

Les tests remplacent `adb`, `fastboot`, `apksigner` et `scrcpy` par un faux outil
(`tests/fixtures/fake_tool.py`) qui rejoue les sorties enregistrées de `tests/fixtures/` et note chaque appel
dans `calls.log`. Le fixture `fake` (`tests/conftest.py`) pointe aussi `BERNDROID_STATE` vers un dossier
temporaire.

Installation (une fois) :

```bash
cd ~/IA/BernDroid
python3 -m venv .venv
.venv/bin/pip install -e '.[web,dev]'
```

Lancer toute la suite :

```bash
cd ~/IA/BernDroid && .venv/bin/pytest -q
```

Variante sûre, recommandée quand un téléphone est branché : les tests qui n'utilisent pas le faux outil ne
peuvent alors ni joindre le vrai adb ni écrire dans le vrai dossier d'état (`tools.find_tool` lit d'abord
`BERNDROID_ADB`, `BERNDROID_FASTBOOT`, `BERNDROID_SCRCPY`).

```bash
cd ~/IA/BernDroid && T=$(mktemp -d) && printf '#!/bin/sh\nexit 99\n' > "$T/blocked" && chmod +x "$T/blocked" && BERNDROID_ADB="$T/blocked" BERNDROID_FASTBOOT="$T/blocked" BERNDROID_SCRCPY="$T/blocked" BERNDROID_STATE="$T/state" .venv/bin/pytest -q -p no:cacheprovider
```

Résultat le 2026-12-19 avec cette variante : **258 passed**, 1 avertissement (dépréciation httpx de Starlette).

Un seul fichier ou un seul test :

```bash
cd ~/IA/BernDroid && .venv/bin/pytest -q tests/test_d6.py
```

```bash
cd ~/IA/BernDroid && .venv/bin/pytest -q tests/test_d3.py -k logcat_lines
```

| Fichier | Domaine |
|---|---|
| `test_parsers.py`, `test_discovery.py`, `test_watch.py` | analyse adb / fastboot, identification, ROM, branchements (D1) |
| `test_d2.py`, `test_protections.py` | registre, niveaux, GOD / ULTRA, protections B-7 |
| `test_d3.py` | diagnostics, rapports, comparaison, logcat |
| `test_d4.py`, `test_sizes.py`, `test_cache.py` | applications, fichiers, tailles, cache |
| `test_d5.py`, `test_web_enroll.py`, `test_web_source.py` | écran, shell libre, interface web |
| `test_d6.py` | firmware, flash, recovery |
| `test_d65.py`, `test_bernscan.py` | anti-virus manuel, BernScan, Droidwatch |
| `test_debloat.py` | bloatware |
| `test_idle.py` | surveillance au repos |

## 2. Préparer un vrai appareil

### 2.1 Poste Linux

```bash
sudo apt install adb fastboot android-sdk-platform-tools-common
```

```bash
groups | grep -w plugdev
```

Si `plugdev` n'apparaît pas (décision B-10 : c'est toi qui lances les commandes `sudo`) :

```bash
sudo usermod -aG plugdev "$USER"
```

puis fermer la session et la rouvrir. `android-sdk-platform-tools-common` installe les règles udev.

```bash
~/IA/BernDroid/.venv/bin/berndroid tools
```

### 2.2 Téléphone : débogage USB et autorisation RSA

1. Réglages > À propos du téléphone > toucher 7 fois « Numéro de build » (options pour les développeurs).
2. Réglages > Système > Options pour les développeurs > activer « Débogage USB ».
3. Brancher en USB. Sur le téléphone, la fenêtre « Autoriser le débogage USB ? » affiche l'empreinte de la clé
   RSA du PC : cocher « Toujours autoriser sur cet ordinateur », puis « Autoriser ».
4. Vérifier :

```bash
~/IA/BernDroid/.venv/bin/berndroid devices
```

| Ce qu'on voit | Sens | Action |
|---|---|---|
| état `device`, modèle et Android affichés | prêt | — |
| état `unauthorized`, « appareil inconnu » | clé RSA pas encore acceptée | accepter la fenêtre sur le téléphone ; sinon Options pour les développeurs > « Révoquer les autorisations de débogage USB », débrancher, rebrancher |
| état `no permissions` | règles udev ou groupe `plugdev` | voir 2.1 |
| « vu en USB sans débogage actif » | téléphone branché, débogage coupé (lecture de `/sys`) | voir étape 2 |
| état `fastboot` | téléphone en mode bootloader | normal pour D6 ; identification seulement |

### 2.3 Wi-Fi (adb pair / adb connect)

**BernDroid ne gère pas la connexion Wi-Fi** : aucune opération `pair`, `connect` ni `tcpip` n'existe au registre
(`src/berndroid/ops.py`). Le comportement de BernDroid avec un appareil connecté à la main en Wi-Fi
(`adb pair`, puis `adb connect IP:PORT`) est **à vérifier** : la série serait `IP:port`, et l'identité de
l'enrôlement USB ne serait peut-être pas retrouvée. Ne pas utiliser le Wi-Fi pour valider BernDroid tant que ce
n'est pas développé et testé.

### 2.4 Enrôler l'appareil

Toute opération autre que l'identification exige un appareil enrôlé (B-5). Choisir le type :

- `lab` : appareil sacrifiable de l'atelier (écritures, flash) ;
- `owned` : appareil à toi ;
- `client` : autorisation écrite obligatoire (`--note`), 30 jours au plus (`--until`) ; destructif interdit,
  sauf le retrait d'applications.

```bash
~/IA/BernDroid/.venv/bin/berndroid enroll SÉRIE --kind lab --owner user --note "validation D6"
```

Pour GOD et GOD + ULTRA, configurer d'abord les mots de passe (différents l'un de l'autre) :

```bash
~/IA/BernDroid/.venv/bin/berndroid god setup
```

```bash
~/IA/BernDroid/.venv/bin/berndroid god ultra-setup
```

## 3. Confirmations exigées par les opérations destructives

Les confirmations sont **vérifiées par le moteur**, pas par l'interface : `ops.execute` compare le jeton reçu au
nom attendu (`src/berndroid/ops.py:415-418`), calculé par `params.confirm_name` (`src/berndroid/params.py:240-252`).
En CLI, le jeton vient de `--confirm` ; sinon la question est posée au terminal (`cli.py:338-347`,
`717-723`) ; sans terminal et sans `--confirm`, l'opération est refusée. Chaque refus est écrit au journal.

| Opération | Ce qu'il faut taper | Source |
|---|---|---|
| `uninstall`, `app-disable`, `app-remove-user`, retrait de bloatware à l'unité, fermeture forcée, cache d'une app | le **nom exact du paquet** | `params.py:242-243`, `246-247` |
| `rm`, `rm --recursive`, `push --overwrite` (dans les zones) | le **dernier élément du chemin** (nom du fichier ou du dossier) | `params.py:252` |
| écriture **hors zone** (GOD + ULTRA) | le **chemin complet** | `params.py:250-251` |
| `trim-caches` | le mot **TOUTES** | `params.py:244-245` |
| `shell` (shell libre) | le **premier mot** de la commande (nom du programme) | `params.py:248-249` |
| `debloat --remove` / `--disable` (lot) | le **nombre d'apps** retenues, puis chaque paquet est confirmé par le moteur | `cli.py:938` |
| `flash` | les **4 derniers caractères de la série** et la phrase **« EFFACER ET FLASHER CODENAME »** (ou **« FLASHER CODENAME »** avec `--keep-data`) | `firmware.py:266-267`, `290-292`, `cli.py:800-801` |
| `reset` (recovery) | les **4 derniers caractères de la série** et la phrase **« EFFACER CODENAME »** | `firmware.py:371-372`, `401-403`, `cli.py:834-835` |
| enrôler / retirer depuis le web | les **4 derniers caractères de la série** | `web/app.py:346`, `371` |
| toute action du web | passer par la page d'avertissement (champ `acknowledged`), puis le jeton ci-dessus | `web/app.py:682` |
| GOD | mot de passe GOD (argon2id) ; 1 à 7 jours | `session.py:164-184` |
| GOD + ULTRA | mot de passe ULTRA + **motif écrit** (longueur minimale `MIN_REASON`) ; 8 h au plus | `session.py:186-204` |

S'ajoutent, avant la confirmation : niveau suffisant (NORMAL, ADVANCED par `--advanced`, GOD / ULTRA par la
session liée à l'appareil), interdits sur `client` (`ops.py:327-330`), paquets critiques jamais visés
(`params.py:25-30`, plus le lanceur et le clavier actifs lus sur l'appareil, `ops.py:473-483`), et 5 erreurs de
mot de passe = blocage 1 h (`session.py:30-31`).

## 4. Checklist de validation manuelle par module

Règles : un appareil `lab` pour toute écriture ; noter la date, le modèle, la version d'Android et le résultat
dans `docs/compatibilite.md` ; lancer `berndroid audit-verify` à la fin de chaque séance.

### Appareils, adb, fastboot (D1)

- [ ] `berndroid tools` affiche les versions d'adb et de fastboot.
- [ ] `berndroid devices` : modèle, Android, ROM (« LineageOS … », « GrapheneOS … » ou rien) corrects.
- [ ] Débrancher / rebrancher pendant `berndroid watch --duration 30` : les deux événements sont vus.
- [ ] Téléphone non autorisé : état `unauthorized` affiché ; autoriser, l'état passe à `device`.
- [ ] `berndroid info SÉRIE --json` : série, IMEI et identifiants masqués.
- [ ] En fastboot : `berndroid devices` puis `info SÉRIE` montrent bootloader, slots, FRP.

### Registre et modes privilégiés (D2)

- [ ] Appareil non enrôlé : `berndroid diag SÉRIE` refusé, même avec GOD actif sur un autre appareil.
- [ ] `enroll` puis `registry` : type et propriétaire corrects ; `client` sans `--note` ou au-delà de 30 jours refusé.
- [ ] `god on SÉRIE` puis `god status` ; une opération GOD sur un autre appareil est refusée.
- [ ] `god ultra SÉRIE --reason "…"` : motif trop court refusé ; durée > 8 h refusée.
- [ ] `lock` : GOD et ULTRA coupés ; `god unlock` demande le mot de passe GOD.
- [ ] 5 mots de passe faux : blocage d'une heure.

### Diagnostics (D3)

- [ ] `diag SÉRIE` puis `diag SÉRIE --full --advanced` : batterie, températures, stockage, mémoire, processeur.
- [ ] `history SÉRIE` et `compare SÉRIE` après deux passages.
- [ ] `logcat SÉRIE --advanced --lines 200` : environ 200 lignes (+1 par tampon) ; `--lines 0` refusé.

### Applications et fichiers (D4)

- [ ] `apps SÉRIE --sort installed`, `--sizes`, `--sort source`.
- [ ] Cycle sur `lab` : `install` d'un APK de test (`var/test-apks/`), `app SÉRIE PKG --permissions`,
      `apk-pull`, `uninstall` avec confirmation par le nom.
- [ ] `push` puis `hash` puis `pull` : SHA-256 identiques ; `rm` avec confirmation.
- [ ] Paquet critique (`com.android.systemui`) : `app-disable` refusé.
- [ ] `root-status SÉRIE` : résultat cohérent (demande Magisk sur l'écran si root).

### Écran, shell, web (D5)

- [ ] `screen shot SÉRIE` : PNG dans `screenshots/`.
- [ ] `screen mirror SÉRIE --advanced`, puis `screen status` et `screen stop SÉRIE` : durée notée à l'audit.
- [ ] `shell SÉRIE --advanced -- pm list users` : confirmation par `pm` ; refusé sur `client`.
- [ ] `web setup`, `web` : connexion, page Appareils, enrôlement par le web, action avec page d'avertissement.

### Firmware et recovery (D6), appareil `lab` sacrifiable seulement

- [ ] `firmware list` et `firmware verify NOM` : empreintes correctes.
- [ ] `reboot-bootloader SÉRIE --advanced`, puis `firmware check NOM --serial SÉRIE` : aucun problème bloquant,
      avertissements lus.
- [ ] `flash SÉRIE NOM --keep-data` en GOD + ULTRA, batterie > 50 % : phrase et 4 caractères demandés ;
      le téléphone redémarre ; `flash_start` / `flash_done` dans l'audit.
- [ ] `reset SÉRIE` en GOD + ULTRA : le téléphone redémarre en recovery ; l'effacement se fait sur le téléphone.
- [ ] `google-guide SÉRIE` : guide enregistré.

### Bloatware

- [ ] `debloat-update` : `meta.json`, `COPYING` et `LICENSE-B` présents dans `~/.local/state/berndroid/debloat/`.
- [ ] `debloat SÉRIE --level safe` : aperçu ; `--remove --advanced` : confirmation par le nombre d'apps.
- [ ] `debloat SÉRIE --restore-all` : apps rétablies.
- [ ] Niveau « prudence » refusé sans GOD ; « dangereux » refusé sans GOD + ULTRA.

### Surveillance au repos

- [ ] `idle start SÉRIE` branché ; débrancher une nuit, écran éteint ; `idle stop SÉRIE` rebranché.
- [ ] Le rapport signale une période trop courte ou restée branchée.

### Anti-virus manuel (D6.5)

- [ ] `scan SÉRIE` : couverture de chaque source affichée.
- [ ] `scan SÉRIE --bernscan` (BernScan installé) : rapport produit ; sans BernScan, message clair.

### Audit

- [ ] `audit-verify` : « chaîne intacte ».
- [ ] Copie du journal modifiée à la main (une ligne) dans un dossier d'essai (`BERNDROID_STATE`) : la rupture
      est détectée à la bonne ligne. Ne jamais modifier le vrai journal.

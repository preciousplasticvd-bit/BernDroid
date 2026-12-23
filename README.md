# BernDroid

Plateforme Linux de gestion, diagnostic, récupération, automatisation et recherche en sécurité
pour appareils Android. Projet de l'écosystème Bern.

> **English:** BernDroid is a Linux toolkit to identify, diagnose, clean up and repair Android devices over
> USB (adb / fastboot), with a local web interface. Every action that changes a device goes through an engine
> that checks the device is enrolled, the privilege level and a typed confirmation, and writes it to a chained
> audit log. It never bypasses FRP, anti-theft or lock screens. Licence: Apache-2.0. Documentation is in French.

Version **0.5.0**, édition community. Licence Apache-2.0 (voir `LICENSE`).

État : **D1** à **D5** validés sur appareil réel (D3 : moto g84 LineageOS 23.2 ; D4 : second moto g84,
Android 13, `lab` ; D5 : écran et interface web, validés par user le 2026-12-19). **D6** (fastboot,
firmware) : premier flash officiel réel réussi le 2026-12-19. **D6.5** (anti-virus manuel, avec BernScan) : en
cours. Détail : `docs/ROADMAP.md` ; nouveautés : `CHANGELOG.md` ; éditions : `docs/EDITIONS.md`.

## Ce que BernDroid ne fera jamais

Contourner le FRP, l'antivol ou l'écran de verrouillage ; extraire les données d'un appareil non enrôlé ;
intercepter des communications. Ces protections sont dans le moteur et restent actives même en ULTRA
(`docs/SECURITY_MODEL.md`).

## Installation (paquet .deb, Debian 13 / MX Linux 25)

Télécharger le fichier `.deb` depuis la page
[Releases](https://github.com/preciousplasticvd-bit/BernDroid/releases), puis, dans le dossier du téléchargement :

```bash
sudo apt install ./berndroid_*_all.deb
```

Ouvrir ensuite **BernDroid** dans le menu des applications. Premiers pas : `/usr/share/doc/berndroid/README.Debian`.

## Installation (développement)

```bash
sudo apt install adb fastboot android-sdk-platform-tools-common   # B-3, une seule fois
cd BernDroid        # le dossier du dépôt (~/IA/BernDroid)
python3 -m venv .venv
.venv/bin/pip install -e '.[web,dev]'
.venv/bin/pytest -q
```

## Commandes (D1)

| Commande | Rôle |
|---|---|
| `berndroid tools` | versions d'adb et fastboot |
| `berndroid devices [--json]` | appareils détectés (adb et fastboot) et identifiés |
| `berndroid info SÉRIE [--json [--raw]]` | fiche : identité, bootloader, slots A/B, FRP, capacités |
| `berndroid watch [--json]` | branchements, débranchements, changements d'état (Ctrl+C) |
| `berndroid audit-verify` | vérifie la chaîne du journal d'audit |

### D2 : registre et niveaux (voir `docs/SECURITY_MODEL.md`)

| Commande | Rôle |
|---|---|
| `berndroid enroll SÉRIE --kind lab\|owned\|client --owner NOM [--note] [--until]` | enrôler un appareil branché |
| `berndroid registry` / `berndroid unenroll SÉRIE` | lister / retirer |
| `berndroid god setup` / `god ultra-setup` | mots de passe GOD et ULTRA (argon2id, différents) |
| `berndroid god on SÉRIE [--days N]` | activer GOD (7 j au plus) |
| `berndroid god ultra SÉRIE --reason … [--hours N]` | activer GOD au besoin puis ULTRA, en une commande (8 h au plus) |
| `berndroid god status` / `god off` / `lock` / `god unlock` | état, fin, verrouillage d'urgence |

Exemples :

```bash
.venv/bin/berndroid god on SERIE --days 1
.venv/bin/berndroid god ultra SERIE --hours 8 --reason "raison de l'activation"
```

### D3 : diagnostics et rapports (lecture seule, appareil enrôlé)

| Commande | Rôle |
|---|---|
| `berndroid diag SÉRIE` | diagnostic rapide : batterie (dont capacité réelle), températures, stockage, mémoire, uptime |
| `berndroid diag SÉRIE --full [--advanced]` | complet : + processeur, applications, processus ; + plantages avec `--advanced` |
| `--format text\|json\|csv`, `--out FICHIER` | export (série masquée) ; chaque diagnostic est enregistré |
| `berndroid history SÉRIE` / `compare SÉRIE` | historique / écart entre les deux derniers (dates en UTC) |
| `berndroid logcat SÉRIE --advanced [--lines N]` | copie locale du journal système, N dernières lignes (défaut 5000, 1 à 50000 ; données personnelles possibles) |

### D4 : applications et fichiers (appareil enrôlé ; voir `docs/D4-PLAN.md`)

| Commande | Rôle |
|---|---|
| `berndroid apps SÉRIE [--system\|--user] [--json\|--csv]` | inventaire : version, installateur, dates |
| `berndroid apps SÉRIE --sort installed\|updated\|name [--since AAAA-MM-JJ]` | tri par date d'installation ou de mise à jour (plus récentes d'abord) ; `--since` : installées ou mises à jour depuis ce jour ; « ! » = installée hors magasin connu ; dates d'usine affichées « d'usine » ; avertit si l'horloge du téléphone est fausse |
| `berndroid apps SÉRIE --sort source [--source apk --source adb …]` | classement par source, hors magasin d'abord (apk, adb, unknown, store, fdroid, play, preinstall, factory), puis installées récemment ; `--source` (répétable) ne garde que ces sources ; web : en-tête « Source » cliquable et liste déroulante avec le nombre d'apps par source |
| `berndroid apps SÉRIE --sizes` / `--sort size` | taille en Mo : APK, données, cache, total (plus grosses d'abord avec `--sort size`) ; source : `dumpsys diskstats`, recalculé par Android environ une fois par jour ; total en bas |
| `berndroid firmware list` · `firmware verify NOM` · `firmware check NOM --serial SÉRIE [--keep-data]` | D6 : firmwares officiels rangés dans `~/.local/state/berndroid/firmware/` ou `var/firmware/` ; empreintes contre `flashfile.xml` ; vérifications avant flash, sans rien écrire |
| `berndroid reboot-bootloader SÉRIE --advanced` | redémarrer en fastboot |
| `berndroid flash SÉRIE NOM [--keep-data] [--other-version]` | D6 : flash du firmware officiel (GOD + ULTRA, `lab` / `owned`, fastboot). Confirmation : 4 derniers caractères de la série + phrase affichée. Jamais de reverrouillage |
| `berndroid reset SÉRIE` | D6 : réinitialisation d'usine par le recovery officiel (GOD + ULTRA, batterie > 50 %) |
| `berndroid google-guide SÉRIE` | étapes officielles de reconnexion au compte Google après réinitialisation |
| `berndroid debloat-update [--from DOSSIER] [--from-b DOSSIER]` | télécharge les listes android-debloat-list (A, AGPL-3.0) et UIBloatwareRegistry (B, MIT), non livrées, dans `~/.local/state/berndroid/debloat/` ; fusion par paquet, niveau le plus prudent, source A / B / A+B affichée |
| `berndroid debloat SÉRIE [--level safe\|replace\|caution\|unsafe] [--list google\|oem\|carrier\|aosp\|misc] [--keep P] [--only P] [--from FICHIER]` | bloatware reconnu, groupé par liste et niveau ; avec un filtre : aperçu de ce qui sera retiré / gardé. `--remove` (ou `--disable`) `--advanced` : retrait en lot pour l'utilisateur 0, confirmation par le NOMBRE d'apps ; `--restore P` / `--restore-all` rétablit. Web : page « Bloatware » à cases à cocher |
| `berndroid app-clear-cache SÉRIE PKG --advanced` | vide le cache d'UNE app (l'app est fermée, données gardées ; taper le nom exact du paquet). Par su en GOD (lab / owned, root) ; sinon `pm clear --cache-only` si Android l'accepte (souvent ignoré pour adb), sinon cache externe seulement. Bouton « Vider le cache » sur la fiche web et « vider » dans la colonne Cache |
| `berndroid trim-caches SÉRIE --advanced [--free-gb N]` | réduit les caches de TOUTES les apps (taper TOUTES) |
| `berndroid app SÉRIE PKG [--permissions]` | fiche d'une app (taille en Mo et sa source comprises), permissions demandées et accordées |
| `berndroid apk-pull SÉRIE PKG [--out DOSSIER] --advanced` | extraction de l'APK, vérifiée par SHA-256 |
| `berndroid apk-sig FICHIER.apk` | paquet, version, signature et certificat (sur le PC, `apksigner`) |
| `berndroid install SÉRIE FICHIER.apk… [--replace] --advanced` | installation ou mise à jour |
| `berndroid uninstall SÉRIE PKG [--keep-data] [--confirm PKG] --advanced` | désinstallation |
| `berndroid app-disable` / `app-enable SÉRIE PKG --advanced` | désactiver (confirmation) / réactiver |
| `berndroid files SÉRIE [CHEMIN]` / `du SÉRIE [CHEMIN]` | lister / occupation (défaut `/sdcard`) |
| `berndroid pull SÉRIE CHEMIN [LOCAL] --advanced` | copie vers le PC, vérifiée par SHA-256 |
| `berndroid push SÉRIE LOCAL CHEMIN [--overwrite] --advanced` | copie vers l'appareil, vérifiée |
| `berndroid rm SÉRIE CHEMIN [--confirm NOM] --advanced` | suppression d'un fichier (dossier : `--recursive`, GOD) |
| `berndroid root-status SÉRIE [--refresh]` | root détecté par `su -c id` (accepter la demande Magisk sur le téléphone) ; en GOD, les fichiers refusés à adb sont lus par su, en GOD + ULTRA écrits par su (voir `docs/SECURITY_MODEL.md`) |
| `berndroid hash SÉRIE CHEMIN [LOCAL]` | SHA-256 côté appareil, comparé à un fichier local |

Destructif = nom exact à taper (ou `--confirm NOM`), exigé par le moteur. Zones : `/sdcard`, carte SD,
`/data/local/tmp` ; les données privées des apps ne sont pas accessibles sans root. Appareil `client` :
installation, copie sans écrasement et retrait d'applications (`uninstall`, `app-disable`,
`app-remove-user`, avec confirmation ; décision du 2026-12-16). Toujours interdits sur `client` : shell
libre, `rm`, downgrade, flash, effacement, bootloader.

### D5 : écran et interface web (voir `docs/D5-PLAN.md`)

| Commande | Effet |
|---|---|
| `berndroid screen shot SÉRIE` | capture d'écran PNG (`~/.local/state/berndroid/screenshots/`) |
| `berndroid screen mirror\|control\|record SÉRIE --advanced [--max-size N] [--bit-rate MBPS] [--max-fps N] [--turn-screen-off] [--stay-awake]` | scrcpy : miroir, contrôle, enregistrement (`recordings/`) ; avertissement d'impact |
| `berndroid screen status` / `screen stop SÉRIE` | sessions ouvertes / arrêt (durée notée à l'audit) |
| `berndroid shell SÉRIE --advanced [--confirm PROG] -- COMMANDE` | shell libre : avertissement, confirmation par le premier mot ; jamais sur `client` ; l'audit garde la commande et un résumé de la sortie |
| `berndroid web setup [--user NOM]` | mot de passe de l'interface web (argon2id, distinct de GOD et ULTRA) |
| `berndroid web [--port 8420]` | interface sur `http://127.0.0.1:8420/?t=JETON` (adresse affichée au lancement ; Ctrl+C pour arrêter) |
| (web) Appareils → « Enrôler » / « Retirer » | mêmes règles que `enroll` / `unenroll` : connexion web, type lab / owned / client (client : note d'autorisation et 30 jours au plus), identité comparée à l'appareil affiché, confirmation par les 4 derniers caractères de la série ; journal « via web » |

scrcpy (binaire officiel, `~/scrcpy-linux-x86_64-v*/` ou `/usr/local/bin/scrcpy`, ou `$BERNDROID_SCRCPY`)
reçoit l'adb de Debian par la variable `ADB`. L'interface web n'écoute que sur 127.0.0.1, exige le jeton de
lancement, la connexion, un jeton CSRF et une origine locale ; chaque action passe par le moteur et est notée
à l'audit avec `via: web` et l'utilisateur. Les rapports s'impriment en PDF depuis le navigateur.

`berndroid devices` signale aussi un téléphone vu en USB sans débogage actif (lecture de `/sys`).

`devices`, `info` et `diag` indiquent le système réel, ROM custom comprise (« LineageOS 23.2 NIGHTLY
(Android 16) », « GrapheneOS 2026071501 (Android 17) ») ; une ROM dont le marqueur n'a pas encore été vérifié sur un appareil réel est notée
« à confirmer ».

`--json` masque le numéro de série, les IMEI et autres identifiants. Journal d'audit :
`~/.local/state/berndroid/audit.jsonl` (ou `$BERNDROID_STATE`).

D1 n'envoie que des commandes de lecture (`devices`, `getprop`, `getvar all`) ; toute autre
opération est refusée par le moteur (`src/berndroid/ops.py`) et auditée.

## BernScan (anti-virus manuel, programme séparé)

BernDroid collecte (`berndroid scan SÉRIE`) ; BernScan (`~/IA/BernScan`) juge et produit le rapport.
Aucun code partagé : BernDroid lance la commande `bernscan` avec un délai limite. Sans BernScan,
BernDroid marche normalement et la page BernScan affiche « BernScan non installé ».

- Terminal : `berndroid scan SÉRIE --bernscan [--lang fr|en]` (avec `--certs`, les APK copiés sont
  aussi analysés par ClamAV et YARA).
- Interface web : entrée **BernScan** de la barre de navigation. On y dépose la collecte `.json`
  (20 Mo max), des APK facultatifs et le résultat apk-pull, on choisit la langue. Le rapport s'affiche
  dans la page, avec téléchargement JSON / HTML et impression en PDF. Une case sur la fiche d'un appareil
  lance la collecte et l'analyse. Chaque recommandation renvoie à la page de confirmation habituelle de
  BernDroid (jamais de suppression en un clic). Mêmes protections que le reste de l'interface ; chaque
  analyse est notée au journal d'audit (`bernscan` : via, utilisateur, SHA-256 de l'entrée, rapport).
- Droidwatch (édition lab de BernScan) : sur la page d'un rapport, « Envoyer à Droidwatch… » à côté de
  chaque APK déposé, puis une page de confirmation (nom, SHA-256, taille, service, envois restants du jour ;
  consentement écrit obligatoire pour l'appareil d'un client). Si Droidwatch n'est pas prêt, la page dit ce qui
  manque. Réglages et clé : voir `~/IA/BernScan/docs/development/STEP4.md`.
- Mode manuel (toutes éditions, sans clé) : « Télécharger cet APK », lien vers droidwatch.app, puis dépôt du
  rapport Droidwatch téléchargé (.html ou .json, 5 Mo max) qui relance BernScan avec `--droidwatch-import`.
  Éditions community et client : bouton d'envoi automatique grisé (« réservée aux abonnés »).
- Rapports : `~/.local/state/berndroid/bernscan/` (ou `$BERNDROID_STATE/bernscan`).
- Où trouver `bernscan` : `$BERNDROID_BERNSCAN`, sinon le PATH, sinon `~/IA/BernScan/.venv/bin/bernscan`.

## Documents

- `docs/MASTER_BRIEF.md`, `docs/WORKING_CONTEXT.md` : cadre du projet.
- `docs/ROADMAP.md` : étapes D0 à D11. `docs/DECISIONS.md` : décisions B-1 à B-10, parc de test.
- `docs/D1-PLAN.md` à `docs/D5-PLAN.md` : plans des étapes.
- `CHANGELOG.md` : nouveautés par version. `docs/EDITIONS.md` : éditions community et abonnés (proposition).
- `docs/SECURITY_MODEL.md` : modèle de sécurité et modes privilégiés. `docs/DEPENDENCIES.md` : dépendances et licences.
- `docs/README.md` : index de la documentation ; `docs/compatibilite.md`, `docs/limites-connues.md`,
  `docs/procedures-de-test.md` et la documentation par module (`docs/modules/`).

Dépôt git local uniquement, jamais de push.

# D4 : applications et fichiers — plan, APPROUVÉ (user, 2026-12-15 : « oui, telle quelle »)

## Décisions (2026-12-15)

1. **Appareil de test : un second moto g84, neuf, jamais branché** (Android d'origine), à enrôler en
   `lab` lors de la validation, après identification. Le **g84 sous LineageOS** (`owned`) et le
   **Pixel 7 GrapheneOS** (non enrôlé) sont exclus de toute écriture.
2. APK de test : téléchargé par user depuis F-Droid, rangé dans `var/test-apks/`.
3. Signatures : `apksigner` (paquet Debian) ; user lance la commande `sudo` lui-même (B-10).
4. Confirmation : interactive ou `--confirm NOM` (nom exact) ; aucune option `--yes`.
5. Appareil `client` : installation (nouvelle app) et copie sans écrasement seulement.
   **Modifié le 2026-12-16 (user, D5)** : le retrait d'applications est aussi permis sur `client`
   (`uninstall` avec ou sans `-k`, `app-disable` / `app-enable`, `app-remove-user` / `app-restore-user`),
   avec avertissement et confirmation ; `app-remove-user` passe de GOD à ADVANCED. Voir `SECURITY_MODEL.md`.

2026-12-15. Tout dans `~/IA/BernDroid`. Références : MASTER_BRIEF §3.5 et §3.6, `ROADMAP.md` (ligne D4),
`SECURITY_MODEL.md`, décisions B-5 à B-8. **Première étape qui modifie un appareil** : chaque opération passe
par `ops.authorize` / `ops.execute` (registre, étiquettes interdites, enrôlement, refus « client », niveau),
chaque refus et chaque écriture est audité. L'interface n'appelle jamais `adb` elle-même.

## 1. Nouvelles opérations

`PKG` = nom de paquet, `CHEMIN` = chemin sur l'appareil, `FICHIER` = fichier sur le PC. « Types » = types
d'appareil enrôlé autorisés (un appareil non enrôlé reste en identification seule, B-5).

### Applications

| Opération | Commande adb | Niveau | Modifie | Destructive | Types |
|---|---|---|---|---|---|
| `adb.apps_list` | `shell pm list packages -i -U --show-versioncode` (+ `-s` / `-3`) : nom, versionCode, installateur, UID | NORMAL | non | non | lab, owned, client |
| `adb.app_info` | `shell dumpsys package PKG` : versionName/Code, installateur, `firstInstallTime`, `lastUpdateTime`, cible SDK, chemin, empreinte de signature | NORMAL | non | non | lab, owned, client |
| `adb.app_permissions` | `shell dumpsys package PKG` (sections « requested permissions », « runtime permissions ») | NORMAL | non | non | lab, owned, client |
| `adb.app_path` | `shell pm path PKG` (APK de base et APK scindés) | NORMAL | non | non | lab, owned, client |
| `adb.apk_pull` | `pull <chemin de pm path> <dossier local>` : extraction de l'APK, lisible sans root | ADVANCED | non | non | lab, owned, client |
| `local.apk_signature` | `apksigner verify --print-certs --verbose FICHIER` **sur le PC** (aucune commande vers l'appareil) | NORMAL | non | non | — |
| `adb.install` | `install FICHIER` ; plusieurs APK scindés : `install-multiple FICHIER…` | ADVANCED | oui | non | lab, owned, client |
| `adb.install_replace` | `install -r FICHIER` (mise à jour, données gardées ; même signature exigée par Android) | ADVANCED | oui | non | lab, owned |
| `adb.install_downgrade` | `install -r -d FICHIER` (retour à une version plus ancienne) | GOD | oui | oui | lab, owned |
| `adb.uninstall_keep` | `shell pm uninstall -k PKG` (APK retiré, données et cache gardés) | ADVANCED | oui | non | lab, owned, client (2026-12-16) |
| `adb.uninstall` | `uninstall PKG` (**données de l'app perdues**) | ADVANCED + confirmation | oui | oui | lab, owned, client (2026-12-16) |
| `adb.app_disable` | `shell pm disable-user --user 0 PKG` | ADVANCED + confirmation | oui | non | lab, owned, client (2026-12-16) |
| `adb.app_enable` | `shell pm enable --user 0 PKG` | ADVANCED | oui | non | lab, owned, client (2026-12-16) |
| `adb.app_remove_for_user` | `shell pm uninstall --user 0 PKG` (app système retirée pour l'utilisateur ; récupérable par `cmd package install-existing PKG`) | ADVANCED + confirmation (GOD avant le 2026-12-16) | oui | oui | lab, owned, client (2026-12-16) |
| `adb.app_restore_for_user` | `shell cmd package install-existing --user 0 PKG` | ADVANCED | oui | non | lab, owned, client (2026-12-16) |

Paquets critiques jamais désactivés ni retirés, même en GOD (liste dans le code, testée) :
`com.android.systemui`, `com.android.settings`, `com.android.phone`, `android`, `com.android.shell`,
le lanceur par défaut et le clavier actif (lus par `cmd package resolve-activity` et `settings get secure
default_input_method` avant l'opération). Raison concrète : un appareil sans interface ni adb est perdu.

### Fichiers

| Opération | Commande adb | Niveau | Modifie | Destructive | Types |
|---|---|---|---|---|---|
| `adb.ls` | `shell ls -la -- CHEMIN` | NORMAL | non | non | lab, owned, client |
| `adb.stat` | `shell stat -c '%n\|%s\|%Y\|%F' -- CHEMIN` | NORMAL | non | non | lab, owned, client |
| `adb.du` | `shell du -k -d 1 -- CHEMIN` (analyse du stockage, défaut `/sdcard`) | NORMAL | non | non | lab, owned, client |
| `adb.sha256` | `shell sha256sum -- CHEMIN` (hachage côté appareil ; côté PC : `hashlib`) | NORMAL | non | non | lab, owned, client |
| `adb.pull` | `pull -a CHEMIN FICHIER` | ADVANCED | non | non | lab, owned, client |
| `adb.push` | `push FICHIER CHEMIN` (refus si la destination existe) | ADVANCED | oui | non | lab, owned, client |
| `adb.push_overwrite` | `push FICHIER CHEMIN` sur un fichier existant | ADVANCED + confirmation | oui | oui | lab, owned |
| `adb.rm` | `shell rm -- CHEMIN` (un fichier) | ADVANCED + confirmation | oui | oui | lab, owned |
| `adb.rm_recursive` | `shell rm -r -- CHEMIN` (dossier) | GOD + confirmation | oui | oui | lab, owned |

Après chaque `pull` ou `push`, le SHA-256 est calculé des deux côtés et comparé. Un écart = échec signalé et
audité, le fichier local est gardé pour examen.

### Mécanisme : paramètres typés

Aujourd'hui une opération n'accepte qu'un entier borné (`count`, ajouté pour `logcat --lines`). D4 le
généralise en paramètres typés, validés **dans le moteur** avant toute commande :

- `pkg` : `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$` ;
- `remote_path` : absolu, sans `..`, sans caractère de contrôle, dans une **zone autorisée** (lecture :
  `/sdcard`, `/storage/emulated/0`, `/storage/XXXX-XXXX`, `/data/local/tmp` ; écriture et suppression :
  `/sdcard/…` et `/data/local/tmp/…`, jamais la racine de ces zones) ; passé à `adb shell` entre
  guillemets (`shlex.quote`), après `--` ;
  **écart du 2026-12-16 (demande de user, D5)** : hors zone, lecture permise en GOD et écriture en
  GOD + ULTRA, sur `lab` / `owned` seulement (voir `SECURITY_MODEL.md`, « Zones de fichiers ») ;
- `local_path` : fichier existant pour `push`/`install`, dossier de sortie sous `var/` ou choisi par
  l'utilisateur pour `pull`.

L'audit enregistre l'opération, le paquet ou le chemin, la taille et les SHA-256, jamais le contenu.

## 2. Confirmations et appareils `client`

- **Confirmation tapée** (pas de « o/n ») : taper le nom exact du paquet (`uninstall`, `app_disable`,
  `app_remove_for_user`) ou du fichier (`rm`, `push_overwrite`, `rm_recursive`). Avant la question :
  ce qui sera perdu (taille des données de l'app d'après `dumpsys package`, taille du fichier ou du dossier),
  et si c'est récupérable.
- Opérations par lot (§3.5 « batch ») : liste affichée, puis confirmation par le **nombre** d'éléments.
- La confirmation est demandée par la CLI, mais **exigée par le moteur** : l'opération destructive refuse
  de s'exécuter sans un jeton de confirmation égal au nom visé (testé).
- Appareil `client` : aucune opération destructive (déjà appliqué par `ops.authorize`), ni désactivation,
  ni écrasement. B-7 reste valable à tous les niveaux : pas de contournement FRP, antivol ou écran de
  verrouillage, pas d'extraction sur appareil non enrôlé, pas d'interception. Aucune opération D4 ne porte
  d'étiquette interdite.

## 3. Données accessibles et données protégées

BernDroid travaille avec les droits de l'utilisateur `shell` d'adb. Il affiche cette limite au lieu de la
masquer :

- **Accessible** : stockage partagé (`/sdcard` : photos, téléchargements, documents, `Android/media`),
  `/data/local/tmp`, APK installés (lisibles), informations de paquets et permissions.
- **Protégé, non accessible** : `/data/data/<paquet>` et `/data/user/*` (données privées des apps),
  `Android/data` et `Android/obb` des autres apps depuis Android 11, données chiffrées (stockage
  chiffré par fichier, clés liées à l'écran de verrouillage). Accès éventuel seulement avec root (B-8, D6),
  sur appareil `lab`/`owned`.
- Sauvegarde d'apps : `adb backup` est obsolète et ignoré par la plupart des apps depuis Android 12 ; D4 ne
  le propose pas. La sauvegarde se limite à l'APK (`apk_pull`) et aux fichiers accessibles.
- Un refus d'accès (`Permission denied`) est rapporté tel quel, avec la raison probable, jamais transformé
  en « vide ».

## 4. Commandes CLI proposées

| Commande | Rôle |
|---|---|
| `berndroid apps SÉRIE [--system\|--user] [--json\|--csv]` | inventaire : nom, version, installateur, dates |
| `berndroid app SÉRIE PKG [--permissions]` | fiche d'une app ; permissions demandées et accordées |
| `berndroid apk-pull SÉRIE PKG [--out DOSSIER] --advanced` | extraction de l'APK (+ SHA-256) |
| `berndroid apk-sig FICHIER.apk` | signature et certificat (sur le PC) |
| `berndroid install SÉRIE FICHIER.apk… [--replace] --advanced` | installation ou mise à jour |
| `berndroid uninstall SÉRIE PKG [--keep-data] --advanced` | désinstallation (confirmation sans `--keep-data`) |
| `berndroid app-disable` / `app-enable SÉRIE PKG --advanced` | désactiver / réactiver pour l'utilisateur |
| `berndroid files SÉRIE [CHEMIN]` | lister (défaut `/sdcard`) |
| `berndroid du SÉRIE [CHEMIN]` | analyse du stockage par dossier |
| `berndroid pull SÉRIE CHEMIN [LOCAL] --advanced` | copie vers le PC, vérifiée par SHA-256 |
| `berndroid push SÉRIE LOCAL CHEMIN [--overwrite] --advanced` | copie vers l'appareil, vérifiée |
| `berndroid rm SÉRIE CHEMIN [--recursive] --advanced` | suppression (confirmation ; `--recursive` en GOD) |
| `berndroid hash SÉRIE CHEMIN [LOCAL]` | SHA-256 côté appareil, et comparaison avec un fichier local |

## 5. Tests et critère d'acceptation

Tests (faux adb, comme D1–D3) :

- analyseurs sur des **sorties réelles** du g84 (`pm list packages -i -U --show-versioncode`,
  `dumpsys package` d'une app, `ls -la`, `du`, `sha256sum`), noms d'apps personnelles remplacés ;
- refus : appareil non enrôlé, `client` + opération destructive, niveau insuffisant, paquet critique,
  nom de paquet ou chemin invalide (`..`, `;`, `$(…)`, hors zone), destructive sans jeton de confirmation ;
- le faux adb vérifie que les chemins arrivent quotés et après `--` ;
- SHA-256 : transfert juste, transfert altéré (écart détecté) ;
- aucune opération D4 n'a d'étiquette interdite ; l'audit contient chemins, tailles et hachages, pas de
  contenu.

Critère d'acceptation, sur un appareil de test réel :

1. cycle `install` → `apps` / `app --permissions` / `apk-pull` + `apk-sig` → `uninstall` d'un APK de test ;
2. `push` puis `pull` d'un fichier, SHA-256 identique aux deux bouts, puis `rm` avec confirmation ;
3. `du /sdcard` cohérent avec le stockage de `diag`.

Appareil de test retenu : **un second moto g84 neuf** (Android d'origine), enrôlé `lab` après
identification. Le g84 LineageOS et le Pixel 7 GrapheneOS sont exclus de toute écriture.

## 6. Questions ouvertes (à trancher par user)

1. **Appareil de test** : g55 en `lab`, ou g84 `owned` ? Recommandation : g55 en `lab` s'il ne contient
   rien d'important ; le g84 neuf reste pour la validation en lecture.
2. **APK de test** : lequel ? Recommandation : un petit APK libre que tu télécharges toi-même depuis
   F-Droid, rangé dans `~/IA/BernDroid/var/test-apks/` (je ne télécharge rien).
3. **Signature** : installer `apksigner` (paquet Debian, Apache-2.0 ; tu lances `sudo apt install
   apksigner`, B-10) ou n'afficher que l'empreinte de `dumpsys package` ? Recommandation : `apksigner`,
   seul à vérifier les signatures v2/v3 et à afficher le certificat.
4. **Confirmation pour les scripts** : seulement interactive, ou aussi `--confirm NOM` ? Recommandation :
   les deux, `--confirm` devant être égal au nom exact visé ; jamais d'option générique `--yes`.
5. **Appareils `client`** : `install` et `push` sans écrasement permis, ou lecture seule ? Recommandation :
   permis (cas d'atelier : installer une app demandée par le client), tout le reste destructif interdit.

## État : FAIT (2026-12-15)

Validé sur le **second moto g84** (Android 13 d'origine, bootloader verrouillé, `verifiedbootstate: green`),
enrôlé `lab` (« D4 test, nouveau g84 »). **98 tests verts**. Le journal d'audit (chaîne intacte) montre
4 écritures, toutes sur ce téléphone : `push`, `rm`, `install`, `uninstall`. Aucune écriture sur le g84
LineageOS ni sur le Pixel 7.

Cycle réel :

- fichiers : `push` de 200 000 octets vers `/sdcard/Download/berndroid-test/essai-d4.bin` → second `push`
  refusé (existe déjà) → `pull` → `hash` : SHA-256 identique des deux côtés → `du /sdcard` → `rm` refusé sans
  confirmation, puis accepté avec `--confirm essai-d4.bin`. Le dossier vide `berndroid-test` reste ;
- applications : APK F-Droid `com.vsmartcard.acardemulator` 3.5 vérifié **avant** installation (`apk-sig` :
  signature v1/v2/v3 valide, signataire F-Droid, paquet lu dans le manifeste) → `install` → `apps --user`,
  `app --permissions` (13 permissions) → `apk-pull` (SHA-256 identique) + `apk-sig` sur l'APK extrait →
  `uninstall` refusé sans confirmation, puis accepté avec `--confirm`. `F-Droid.apk` vérifié, non installé.

Corrections après la première validation réelle :

1. **Arguments fixes non quotés** : `stat -c %n|%s|%Y|%F` était découpé par le shell de l'appareil (tube).
   Tous les arguments des opérations `shell` sont maintenant quotés ; le faux adb refuse un métacaractère
   non quoté (`|`, `;`, `&`, `>`, `(`…), et un test le vérifie.
2. `/sdcard` est un lien : `ls -laH`, `du -H`, `stat -L` suivent le chemin demandé.
3. `apk-sig` lit le paquet et la version dans le manifeste binaire (`engines/axml.py`, sans aapt).
4. `files` affiche « (dossier vide) ».
5. Fixtures `tests/fixtures/d4/` remplacées par les sorties réelles : `pm list packages` (372 apps),
   `dumpsys package com.android.chrome`, `ls`, `du`, `apksigner`.

Constats : l'horloge du téléphone neuf est au 2025-01-17 (jamais réglé) : les dates d'installation
viennent de l'appareil. Les apps d'usine portent la date 2008-12-31 19:00 (heure locale de 2009-01-01 UTC).
En `adb shell`, `Android/data` se liste (noms de dossiers) ; le contenu privé des apps (`/data/data`) reste
inaccessible et refusé par le moteur (hors zone).

Écarts restants : opérations par lot non faites ; `pull` d'un dossier non fait ; taille des données d'une
app non affichée avant désinstallation (non mesurable sans root).

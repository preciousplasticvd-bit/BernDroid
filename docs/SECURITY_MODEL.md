# BernDroid : modèle de sécurité et modes privilégiés

Version D2, 2026-12-10. Décisions B-5 à B-9 (`DECISIONS.md`). Code : `ops.py`, `registry.py`,
`session.py`, `protections.py`.

## Principe

> **Les modes changent le « comment », jamais le « qui ».** Le « qui », c'est l'appareil.

## Où les contrôles sont faits

Toutes les commandes vers un appareil passent par `ops.authorize` puis `ops.execute`. L'interface (CLI,
et web locale depuis D5) n'appelle jamais `adb`, `fastboot` ni `scrcpy` elle-même ; un test vérifie que le
code web n'importe ni `subprocess` ni `tools`, et qu'à l'exécution chaque commande passe par `ops.execute`. Ordre des contrôles :

1. l'opération existe au registre des opérations ;
2. aucune étiquette interdite (protections non désactivables) ;
3. si ce n'est pas une identification : appareil **enrôlé**, non expiré, identité inchangée ;
4. opération destructive : jamais sur un appareil `client`, **sauf le retrait d'applications** (voir plus bas) ;
5. niveau suffisant.

Chaque refus est écrit au journal d'audit chaîné (`audit.jsonl`, SHA-256).

## Registre d'appareils (le « qui »)

| Type | Pour | Durée | Destructif | GOD / ULTRA |
|---|---|---|---|---|
| `lab` | appareils de test sacrifiables | libre | oui | oui |
| `owned` | tes appareils à préserver | libre | oui (avec confirmations, D4+) | oui |
| `client` | autorisation écrite (référence dans `--note`) | 30 jours au plus | **non**, sauf retrait d'apps | **non** |

### Appareil `client` (modifié le 2026-12-16 par user)

> « oui, ça me convient si c'est pour éviter que des gens brise leur téléphone, mais ils doivent pouvoir
> enlever des programmes »

| Sur `client` | Opérations |
|---|---|
| Permis, avec avertissement d'impact | lectures (diagnostic, apps, fichiers, hachages, extraction d'APK, copie vers le PC), installation d'une nouvelle app, copie sans écrasement, écran (capture, miroir, contrôle, enregistrement : « données du client visibles / enregistrées ») |
| **Permis, avec avertissement, confirmation par le nom exact et connexion (web)** | `uninstall` (avec ou sans `-k`), `app-disable` / `app-enable`, `app-remove-user` / `app-restore-user`. Les paquets critiques (système, lanceur et clavier par défaut) restent protégés |
| **Toujours interdit** | shell libre, `rm`, `rm -r`, écrasement d'un fichier, retour à une version plus ancienne (downgrade), mise à jour par-dessus (`install -r`), flash, effacement, tout ce qui touche au bootloader |

Dans le moteur : une opération destructive porte le drapeau `client_app_removal` pour être admise sur
`client` (seules `adb.uninstall` et `adb.app_remove_for_user` l'ont).

Un appareil non enrôlé, expiré, ou dont le fabricant, le modèle, le nom de code ou le SKU a changé depuis
l'enrôlement n'a droit qu'à l'identification (`devices`, `getprop`, `getvar`), **quel que soit le niveau**.

## Niveaux (le « comment »)

| Niveau | Activation | Durée max | Portée |
|---|---|---|---|
| NORMAL | défaut | — | appareils enrôlés |
| ADVANCED | `--advanced` | la commande | appareils enrôlés |
| GOD | `berndroid god on SÉRIE` : mot de passe GOD | 7 jours (et fin d'enrôlement) | un appareil `lab`/`owned` |
| GOD + ULTRA | `berndroid god ultra SÉRIE --reason …` : active GOD si besoin, puis mot de passe Ultra distinct + motif | 8 h, jamais après GOD | le même appareil |

- Un niveau demandé par option ne dépasse jamais ADVANCED : GOD et ULTRA viennent uniquement de la
  session, et uniquement pour l'appareil lié.
- Mots de passe : argon2id (`argon2-cffi`), 12 caractères au moins, GOD ≠ ULTRA, changement avec l'ancien.
- Les refus certains (verrouillage d'urgence, blocage, mot de passe non configuré, appareil non enrôlé ou
  `client`) sont annoncés avant toute demande de mot de passe.
- 5 erreurs de mot de passe : session coupée, blocage 1 h.
- `berndroid lock` : verrouillage d'urgence, coupe tout ; `berndroid god unlock` (mot de passe GOD) le lève.
- Bandeau « *** GOD … *** » / « *** GOD + ULTRA … *** » sur chaque commande.

## Zones de fichiers (modifié le 2026-12-16, demande de user)

Zones ordinaires : lecture dans `/sdcard`, `/storage/emulated/0`, `/storage/self/primary`,
`/storage/XXXX-XXXX`, `/data/local/tmp` ; écriture strictement sous `/sdcard/…`, `/storage/emulated/0/…`,
`/data/local/tmp/…`.

| Niveau (appareil `lab` / `owned`) | Lecture (`files`, `stat`, `du`, `hash`, `pull`) | Écriture (`push`, `rm`, `rm -r`) |
|---|---|---|
| NORMAL / ADVANCED | zones seulement | zones seulement (ADVANCED, `rm -r` en GOD) |
| GOD | **partout**, avec l'avertissement « hors zone : fichiers système… » | zones seulement |
| GOD + ULTRA | partout | **partout sauf la racine et les dossiers de premier niveau** (`/system`, `/data`…), avertissement fort, confirmation par le **chemin complet** |
| Appareil `client`, quel que soit le niveau | zones seulement | zones seulement |

- Dans tous les modes restent refusés : `.`, `..`, chemins non normalisés, caractères de contrôle, et les
  chemins sont toujours mis entre guillemets pour `adb shell` (protection contre l'injection, pas une limite
  de droits).
- Sans root, Android refuse souvent ces accès : « accès refusé » ou « lecture seule » est rapporté tel quel.
- L'audit note `hors_zone: true` sur chaque opération hors zone.

## Root par su (B-8, 2026-12-16)

Sans root, BernDroid lit et écrit avec les droits de l'utilisateur `shell` d'adb : `/data`, `/data/data`
et une partie de `/vendor` sont refusés par Android, **même en GOD + ULTRA**. Sur un appareil rooté
(Magisk, KernelSU), les opérations `su.*` reprennent la même commande par `su -c '…'` :

| | Lecture (`files`, `stat`, `du`, `hash`, `pull`) | Écriture (`push`, `rm`, `rm -r`) |
|---|---|---|
| Quand | seulement si Android refuse à l'utilisateur shell | idem |
| Niveau | GOD | GOD + ULTRA, confirmation par le chemin complet ; racine et premier niveau refusés |
| Appareils | `lab` / `owned` avec root détecté | idem |
| `client` | **jamais** (moteur : `su.*` non permis sur client, détection comprise) | **jamais** |

- Détection : `berndroid root-status SÉRIE` (`su -c id` → `uid=0`), gardée dans `<état>/root.json`. La
  première fois, Magisk affiche une demande d'accord sur l'écran du téléphone ; sans réponse, la commande
  échoue après 40 s avec ce conseil. `adb root` n'est jamais lancé : il est seulement signalé quand le build
  est débogable (`ro.debuggable=1`).
- Guillemets à deux niveaux (la commande pour su, puis pour le shell de l'appareil) ; testés contre `;`,
  `$( )`, `` ` ``, `|`, `&&`, espaces et apostrophes.
- `pull` en root : `adb exec-out su -c 'cat -- …'` vers un fichier local 0600, SHA-256 vérifié par su.
  `push` en root : dépôt dans `/data/local/tmp/berndroid-stage-…`, `su -c cp`, puis suppression du dépôt.
- Audit : `via_su: true` (et `hors_zone`) sur chaque opération concernée.

## Bloatware en lot (2026-12-17)

Listes android-debloat-list (A, AGPL-3.0) et UIBloatwareRegistry (B, MIT), fusionnées par nom de paquet ; en cas de désaccord, le niveau le PLUS PRUDENT l'emporte (B : safe→sûr, caution→prudence, dangerous→dangereux). Téléchargées, jamais exécutées : données JSON validées, noms de paquet
filtrés). Retrait : `pm uninstall -k --user 0` (données gardées, `install-existing` rétablit) ou
`pm disable-user --user 0`. Une opération par niveau de la liste, niveau exigé par le moteur :

| Niveau de la liste | Opération | Niveau | client |
|---|---|---|---|
| sûr (delete), remplacer (replace) | `adb.debloat_remove_safe` / `_disable_safe` | ADVANCED | permis |
| prudence (caution) | `adb.debloat_remove_caution` / `_disable_caution` | GOD | jamais |
| dangereux (unsafe) | `adb.debloat_remove_unsafe` / `_disable_unsafe` | GOD + ULTRA | jamais |

- Tout le lot est autorisé par le moteur AVANT le premier retrait ; confirmation par le nombre d'apps
  (la sélection est revérifiée côté serveur, le formulaire ne fait pas foi).
- Jamais retirés en lot, même cochés : paquets critiques du moteur, lanceur et clavier actifs, services
  Google (gms, gsf), téléphonie, WebView, stockage, Bluetooth, NFC (`debloat.NEVER`) ; chaque retrait
  repasse aussi par la protection des paquets critiques du moteur.
- Dépendances (`required_by` de la liste) signalées avant retrait. Arrêt au premier échec, avec rapport
  (fait, échec, restant). Journal par appareil `<état>/debloat/retraits-SÉRIE.json` (0600) et audit.

## Cache d'une app (2026-12-17)

`app-clear-cache` ne vide que le cache (fichiers que l'app recrée) ; données et réglages restent.
`pm clear` sans `--cache-only` effacerait les DONNÉES : BernDroid ne l'utilise jamais, et n'emploie
`--cache-only` que si `pm help` de l'appareil l'annonce (Android 16).

| Méthode | Quand | Niveau | client |
|---|---|---|---|
| `su -c 'find … -mindepth 1 -delete'` (prioritaire) | root détecté | voir ci-dessous | jamais |
| `pm clear --cache-only` | Android 16 sans root ; souvent **ignoré** pour adb (constaté sur le g84 LineageOS : `INTERNAL_DELETE_CACHE_FILES` manquante, pm attend sans fin) : délai de 30 s, appareil mémorisé, repli sur le cache externe | ADVANCED + nom du paquet | permis |
| ↳ su : 4 dossiers de cache fixes | root | GOD + nom du paquet (exception aux écritures su en ULTRA : chemins fixes, cache seulement) | jamais |
| cache externe `/sdcard/Android/data/PAQUET/cache` | sinon | ADVANCED + nom du paquet | permis |
| `pm trim-caches` (toutes les apps) | à part | ADVANCED + « TOUTES » | permis |

L'app est fermée (`am force-stop`) avant. Le paquet `android` est refusé, les autres paquets critiques
sont permis (le cache n'est pas critique). Paquet validé (pas d'espace ni de métacaractère) et existant.

## Firmware officiel et recovery (D6, 2026-12-19)

- Firmwares rangés à la main : `~/.local/state/berndroid/firmware/<nom>/` ou `var/firmware/<nom>/`
  (`flashfile.xml`, Motorola). BernDroid ne télécharge aucun firmware.
- `flashfile.xml` est lu par un analyseur à liste blanche : seules les étapes `getvar`, `oem fb_mode_set` /
  `fb_mode_clear`, `flash` (avec MD5 ou SHA1) et `erase` sont acceptées. Un firmware qui contient un
  verrouillage (`oem lock`, `flashing lock`…), une commande inconnue ou une partition protégée
  (`frp`, `persist`, `devinfo`, `config`, `misc`, `efs`, `modemst*`…) est **refusé en entier**.
- Avant tout flash, recalculés à chaque fois : empreintes de chaque image ; appareil enrôlé `lab` ou
  `owned` (jamais `client`) et identité vérifiée ; un seul appareil en fastboot ; modèle du firmware =
  nom de code de l'appareil ; tension de batterie ≥ 3,80 V (~50 %, seule mesure en fastboot). Version
  différente de celle de l'appareil : refusé sauf `--other-version` (risque d'anti-retour).
- Opérations `fastboot.flash`, `fastboot.erase`, `fastboot.oem_fb_mode`, `adb.reboot_recovery` : ULTRA,
  jamais client, au moteur (`ops.execute`). Les images ne peuvent venir que des dossiers de firmware ;
  les partitions et commandes oem sont validées par `params`.
- Confirmation : 4 derniers caractères de la série + phrase exacte (« EFFACER ET FLASHER TUNDRA »,
  « FLASHER TUNDRA » avec `--keep-data` / servicefile.xml). Audit : début (SHA-256 de chaque image),
  échec avec l'étape, fin.
- Un échec de `flash` arrête tout (téléphone laissé en fastboot) ; un échec d'`erase` / `oem` est noté et
  le flash continue, comme le script officiel.
- **Aucun reverrouillage du bootloader** : aucune opération n'existe au registre (test).
- Réinitialisation d'usine : BernDroid redémarre en recovery officiel (`adb reboot recovery`) ; l'effacement
  est choisi par le propriétaire sur le téléphone (Wipe data/factory reset). Batterie > 50 %, comptes
  Google comptés (jamais nommés) et FRP annoncé. BernDroid ne reconnecte pas le compte Google : il
  écrit un guide des étapes officielles (`google-guide`).

## Protections non désactivables (B-7)

Étiquettes interdites (`protections.FORBIDDEN_TAGS`) : contournement FRP, antivol, écran de verrouillage ;
extraction sur appareil non enrôlé ; interception de communications ; vol d'identifiants. Une opération
qui en porte une est refusée à tous les niveaux, et le registre des opérations est vérifié au chargement
et par un test. Aucune option, variable d'environnement ou mot de passe ne les lève.

## Limites connues

- Les fichiers d'état (`registry.json`, `secrets.json`, `session.json`, droits 0600) sont dans
  `~/.local/state/berndroid/` (ou `$BERNDROID_STATE`). Un utilisateur local peut les modifier : les verrous
  protègent contre l'erreur et laissent une trace, pas contre le propriétaire du poste.
- L'identité comparée (fabricant, modèle, nom de code, SKU) n'authentifie pas un appareil ; elle détecte
  un changement d'appareil sous le même numéro de série.
- D2 n'ajoute aucune opération qui modifie un appareil : les verrous serviront à D3–D6.

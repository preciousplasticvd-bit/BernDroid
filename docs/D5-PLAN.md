# D5 : écran et interface web locale — plan, APPROUVÉ (user, 2026-12-16)

> Accord de user (2026-12-16) : « oui, ça me convient si c'est pour éviter que des gens brise leur
> téléphone, mais ils doivent pouvoir enlever des programmes, il va y avoir un anti-virus "manuel" aussi
> qu'on a pas commencé »

**Modification apportée avec l'accord** : sur un appareil `client`, le retrait d'applications devient permis
(`uninstall` avec ou sans `-k`, `app-disable` / `app-enable`, `app-remove-user` / `app-restore-user`), avec
avertissement, confirmation par le nom exact et connexion (web). `app-remove-user` passe de GOD à ADVANCED.
Restent interdits sur `client` : shell libre, `rm`, `rm -r`, flash, effacement, downgrade, bootloader. Le
paragraphe « Ce qui ne change pas » ci-dessous est donc remplacé sur ce point (voir `SECURITY_MODEL.md`).

**État (2026-12-16)** : code et tests faits (faux adb, faux scrcpy) ; validation réelle en attente sur le
second g84 `lab`.

## Réponses de user (2026-12-16)

> « je voudrais que tout soit permis mais ce qui fait des changements il y a des avertissements et on doit
> être logué pour pouvoir les faire »

Lecture retenue (elle remplace les recommandations 1 à 3 du §5) :

- **Connexion web** : page de connexion avec un **mot de passe dédié à l'interface web**, distinct de GOD et
  ULTRA, en argon2id, créé par `berndroid web setup`. Session de 8 h au plus, fermée après 30 min
  d'inactivité. 5 erreurs entraînent un blocage d'une heure, comme pour GOD. **Sans connexion : consultation
  en lecture seule uniquement** (tableau de bord, appareils, fiche, rapports déjà enregistrés).
- **Toute opération qui modifie l'état** (web ou scrcpy) exige trois choses :
  - un bandeau d'avertissement qui décrit l'impact (ce qui change, si c'est récupérable) ;
  - une confirmation (le nom exact pour les opérations destructives, comme en D4) ;
  - la connexion.
  L'audit note l'utilisateur de la session web et l'origine (`web` ou `cli`).
- **Q1, shell libre : permis**, dans le web (console ADB) et en CLI (`berndroid shell SÉRIE -- CMD`). Il exige :
  - le niveau ADVANCED, un appareil enrôlé et la connexion (pour le web) ;
  - l'avertissement « commande non vérifiée, peut modifier l'appareil », puis une confirmation.
  L'audit garde la commande complète et un résumé de la sortie : code de retour, nombre de lignes, SHA-256,
  et non le contenu. Les opérations déclarées restent proposées en premier dans la console.
  **Limite** : dans un shell libre, le moteur ne peut pas vérifier les étiquettes interdites de B-7, les
  zones de chemins ni les paquets critiques. Le shell libre est donc **interdit sur un appareil `client`**.
- **Q2, GOD / ULTRA : activables aussi depuis le web**, après connexion, avec leurs mots de passe distincts
  (le mot de passe web ne suffit pas). Mêmes durées (GOD 7 j, ULTRA 8 h), motif écrit pour ULTRA, même
  verrouillage d'urgence.
- **Q3, scrcpy : tout permis** (miroir, capture, contrôle, enregistrement), avec avertissement. Le contrôle et
  l'enregistrement exigent la connexion. Sur `client` : permis, avec l'avertissement « données du client
  visibles / enregistrées ». Ce n'est pas destructif, donc compatible avec le modèle de sécurité.
- **Ce qui ne change pas** : la règle D2 / B-7 « aucune opération destructive sur un appareil `client` » reste
  en place, et le shell libre y est interdit (voir Q1). Les protections B-7 restent non désactivables.
- **Q4** réglée : binaire officiel scrcpy 5.0.1, avec l'adb de Debian. **Q5** : port 127.0.0.1:8420.



2026-12-15. Tout dans `~/IA/BernDroid`. Références : MASTER_BRIEF §3.7 (écran) et §9 (interface),
`ROADMAP.md` (ligne D5), décision B-2 (CLI d'abord, puis web local FastAPI sur 127.0.0.1, pas d'Electron),
`SECURITY_MODEL.md`, D3-PLAN §4 (PDF par impression depuis le navigateur). Même règle qu'avant : **l'interface
n'appelle que le moteur** (`ops.authorize` / `ops.execute`, ou les modules `diagnostics`, `apps`, `files`
qui passent par lui). Aucune commande `adb` ou `scrcpy` n'est construite dans l'interface.

Constats sur l'existant (lecture seule, 2026-12-15) :

- **Bern AI Lab** : FastAPI + gabarits Jinja2 + fichiers statiques, lancé sur 127.0.0.1:8000. C'est le
  modèle le plus simple ; D5 le suit (pas de Node, pas de build).
- **BernShield** : FastAPI + interface React (Vite), middleware qui refuse un POST sans en-tête
  `x-bernshield-csrf`, cookie de session. D5 reprend l'idée de l'en-tête et y ajoute un jeton local.
- Ports déjà pris sur le poste : 3001, 5180, 8000, 8200, 8300, 8787. Proposé pour BernDroid :
  **127.0.0.1:8420**.

## 1. Écran : scrcpy (programme externe)

scrcpy (Genymobile, **Apache-2.0**) est lancé par le moteur comme adb : liste d'arguments, pas de shell,
opération déclarée au registre, appareil enrôlé obligatoire, audit au lancement et à l'arrêt.

À savoir : scrcpy **copie un petit serveur** (`scrcpy-server`) dans `/data/local/tmp` de l'appareil et le
lance avec `app_process` ; il le supprime à la fin. C'est une écriture temporaire, et le contrôle injecte des
touches et des clics : ce n'est donc pas une simple lecture.

| Opération | Commande | Niveau | Modifie | Types |
|---|---|---|---|---|
| `adb.screenshot` | `adb exec-out screencap -p` (PNG vers le PC, sans scrcpy) | NORMAL | non | lab, owned, client |
| `scrcpy.mirror` | `scrcpy -s SÉRIE --no-control` (miroir seul) | ADVANCED | oui (serveur temporaire) | lab, owned, client (avertissement) |
| `scrcpy.control` | `scrcpy -s SÉRIE` (clavier, souris, presse-papiers) | ADVANCED | oui | lab, owned, client (avertissement) |
| `scrcpy.record` | `scrcpy -s SÉRIE --no-control --record=FICHIER.mp4` (+ `--no-playback` pour enregistrer sans fenêtre) | ADVANCED | oui | lab, owned, client (avertissement) |

Contrôle et enregistrement : connexion obligatoire dans le web.

Options exposées, avec des valeurs bornées validées par le moteur (comme `--lines` en D3) : taille maximale
(`--max-size`, 480 à 2560), débit (`--video-bit-rate`, 1 à 32 Mb/s), images par seconde (`--max-fps`, 10 à 60),
écran éteint pendant le contrôle (`--turn-screen-off`), rester éveillé (`--stay-awake`). Le presse-papiers
n'est synchronisé qu'en mode contrôle. Les enregistrements vont dans `<état>/recordings/<série>/`
(droits 0600), jamais dans le dépôt.

Sessions (§3.7 « session management », « multiple device windows ») : une session scrcpy par appareil au plus.
Le moteur garde le PID, la commande `berndroid screen stop SÉRIE` (et un bouton web) l'arrête, et l'arrêt
est audité avec la durée.

Version (vérifié le 2026-12-16, sans téléphone) : scrcpy **n'existe pas dans les dépôts Debian 13 / MX Linux
trixie**, même avec `contrib`. user a installé le **binaire officiel GitHub (Genymobile) scrcpy 5.0.1**
dans `~/scrcpy-linux-x86_64-v5.0.1/`, avec un lien `/usr/local/bin/scrcpy` vers ce binaire (SDL 3.4.18,
FFmpeg libavcodec 63.1). Le dossier contient aussi `scrcpy-server` et **son propre `adb` (37.0.1)**, plus récent
que celui de Debian (34.0.5, B-3).

**adb utilisé** : toujours celui des paquets Debian (`/usr/bin/adb`, ou `$BERNDROID_ADB`). Le moteur lance
scrcpy avec la variable d'environnement `ADB` pointée sur ce même adb, que scrcpy reconnaît. Raison concrète :
deux versions d'adb sur le même poste se relancent mutuellement le serveur adb et coupent les connexions en
cours. L'adb embarqué n'est pas utilisé.

**Détection de scrcpy**, dans cet ordre : `$BERNDROID_SCRCPY`, puis `scrcpy` dans le PATH (aujourd'hui
`/usr/local/bin/scrcpy`), puis le plus récent des `~/scrcpy-linux-x86_64-v*/scrcpy`. `berndroid tools` affiche
la version et le chemin retenus. Un lien `~/.local/bin/scrcpy` (sans `sudo`) est une alternative facultative
au lien de `/usr/local/bin`. Le moteur lit `scrcpy --version` et n'active que les options que la version
connaît.

## 2. Interface web locale

FastAPI + Jinja2, HTML simple, un peu de JavaScript sans framework, CSS d'impression. Lancement :
`berndroid web` (uvicorn, **127.0.0.1:8420 seulement** ; refus de démarrer sur une autre adresse).

Pages (ordre de MASTER_BRIEF §9, limité à ce qui existe à D5) :

| Page | Contenu | Écritures |
|---|---|---|
| Tableau de bord | appareils branchés, état adb/fastboot, enrôlement, niveau actif, derniers rapports | non |
| Appareils | liste (comme `devices`), alerte « débogage USB inactif », enrôlement d'un appareil branché | enrôlement seulement |
| Fiche | identité, système et ROM, bootloader, capacités (comme `info`) | non |
| Diagnostics | lancer un diagnostic rapide ou complet, historique, comparaison | non (lecture) |
| Rapports | rapport masqué en page imprimable : **PDF par « Imprimer » du navigateur** (D3 §4), JSON et CSV | non |
| Applications | inventaire, fiche, permissions ; install, désinstallation, désactivation avec la même confirmation tapée qu'en CLI | oui (D4) |
| Fichiers | navigation dans les zones autorisées, téléversement (push), téléchargement (pull), SHA-256, suppression confirmée | oui (D4) |
| Écran | capture, lancer ou arrêter le miroir, le contrôle ou l'enregistrement | oui (scrcpy) |
| Console ADB | d'abord les **opérations déclarées** (paramètres typés) ; puis un **shell libre** (ADVANCED, connexion, avertissement et confirmation, interdit sur `client`) ; sortie et entrée d'audit | selon l'opération |
| Connexion | mot de passe web (argon2id), session 8 h / 30 min d'inactivité | — |
| Modes privilégiés | état GOD / ULTRA, activation (mots de passe GOD et ULTRA distincts, motif ULTRA), bandeau, verrouillage d'urgence | oui, après connexion |

La console ADB propose d'abord les opérations du registre ; le shell libre vient ensuite, avec ses limites
(voir les réponses de user en tête). L'écran du téléphone, lui, ne s'affiche pas dans le navigateur : scrcpy ouvre sa propre
fenêtre sur le poste.

Sécurité de l'interface :

- écoute sur 127.0.0.1 seulement ; en-tête `Host` vérifié (127.0.0.1:8420 ou localhost:8420), ce qui bloque
  le DNS rebinding ;
- **jeton local** généré au lancement et affiché dans l'URL à ouvrir
  (`http://127.0.0.1:8420/?t=…`). Il est ensuite gardé dans un cookie `HttpOnly`, `SameSite=Strict`. Sans ce
  jeton, toute page est refusée, ce qui protège d'un autre utilisateur local ou d'un autre site ouvert dans le
  navigateur ;
- toute requête qui modifie quelque chose : POST seulement, avec un en-tête `x-berndroid-csrf` (comme
  BernShield) et une vérification de l'en-tête `Origin` ;
- en-têtes `Content-Security-Policy` stricts (aucune ressource externe), `X-Frame-Options: DENY` ;
- sans connexion, aucune requête qui modifie l'état n'est acceptée (le contrôle est fait côté serveur, pas
  seulement dans les pages) ; les mots de passe (web, GOD, ULTRA) ne sont jamais écrits dans l'audit ni dans
  les journaux ;
- bandeau « *** GOD … *** » ou « *** GOD + ULTRA … *** » sur toutes les pages, et niveau de risque affiché
  sur chaque bouton (lecture, écriture, destructif) ;
- les sorties affichées sont masquées comme les exports (série, IMEI) ; la série complète reste visible
  seulement sur la fiche locale ;
- un seul processus : pas de file de tâches. Les opérations longues (diagnostic complet, transferts) sont
  lancées en arrière-plan et suivies par interrogation légère.

## 3. Nouvelles dépendances

| Composant | Rôle | Source | Licence |
|---|---|---|---|
| FastAPI | serveur web | PyPI | MIT |
| Starlette (dépendance de FastAPI) | routes, middleware | PyPI | BSD-3-Clause |
| uvicorn | serveur ASGI | PyPI | BSD-3-Clause |
| Jinja2 | gabarits HTML | PyPI | BSD-3-Clause |
| python-multipart | formulaires et téléversement (push) | PyPI | Apache-2.0 |
| httpx | client de test (`TestClient`), développement seulement | PyPI | BSD-3-Clause |
| scrcpy 5.0.1 | écran (programme externe) | binaire officiel GitHub Genymobile, installé par user (`~/scrcpy-linux-x86_64-v5.0.1/`) | Apache-2.0 ; FFmpeg (LGPL) et SDL3 (zlib) embarqués : redistribution à vérifier |

Installation dans `.venv` (extra `[web]` dans `pyproject.toml`) ; aucune dépendance JavaScript.

## 4. Tests et critère d'acceptation

Tests :

- `TestClient` FastAPI avec le faux adb et un **faux scrcpy** (comme le faux adb : il enregistre ses
  arguments et simule une session) ;
- **l'interface ne contourne jamais le moteur** :
  - un test remplace `tools.run` et vérifie que chaque appel vient de `ops.execute` ;
  - un test statique vérifie qu'aucun module `web/` n'importe `subprocess` ni n'appelle `tools.run` ;
- refus web identiques à la CLI : appareil non enrôlé, `client`, niveau, confirmation absente ou fausse,
  chemin hors zone, paquet critique ;
- sécurité : sans jeton → 403 ; POST sans en-tête CSRF → 403 ; `Origin` étranger → 403 ; `Host`
  étranger → 400 ; démarrage refusé sur 0.0.0.0 ;
- connexion : sans session, toute écriture refusée côté serveur (403) ; mot de passe faux 5 fois → blocage ;
  session expirée après inactivité ; l'audit note l'utilisateur web ;
- shell libre : refusé sans ADVANCED, sans connexion, sans confirmation, et toujours sur `client` ; commande
  complète dans l'audit, sortie résumée seulement ;
- GOD / ULTRA depuis le web : mots de passe distincts du mot de passe web, motif ULTRA obligatoire ;
- scrcpy : options bornées, une seule session par appareil, arrêt audité, options absentes selon la version ;
- page rapport : HTML imprimable, série masquée.

Critère d'acceptation, sur le **second g84 `lab`** :

1. `berndroid web` sur 127.0.0.1:8420 : tableau de bord, fiche et diagnostic du g84 dans le navigateur ;
2. miroir puis contrôle scrcpy du g84, lancés et arrêtés depuis l'interface et depuis la CLI, entrées
   d'audit présentes ;
3. capture d'écran, et un enregistrement court qui se lit ;
4. rapport de diagnostic **imprimé en PDF** depuis le navigateur ;
5. un cycle D4 (push, pull, SHA-256, rm confirmé) fait depuis la page Fichiers ;
6. `ss -ltnp` ne montre BernDroid que sur 127.0.0.1.

Le g84 LineageOS et le Pixel 7 GrapheneOS restent hors des écritures. Le Pixel 7, non enrôlé, n'a droit
qu'à l'identification, donc ni miroir ni capture.

## 5. Questions ouvertes — réponses en tête du document (2026-12-16)

1. **Console ADB : shell libre ou opérations déclarées seulement ?** Recommandation : **opérations déclarées
   seulement**. Un shell libre contournerait le registre, les zones et l'audit fin. Si un besoin revient
   souvent, on l'ajoute comme opération.
2. **GOD / ULTRA depuis le web ?** Recommandation : **activation par la CLI seulement** (mots de passe
   jamais tapés dans un navigateur) ; le web affiche l'état et le bandeau, et propose le **verrouillage
   d'urgence**, qui ne demande pas de mot de passe.
3. **scrcpy sur un appareil `client`** : miroir seul permis, contrôle interdit ? Recommandation : **miroir
   et capture permis, contrôle et enregistrement interdits** sur `client` (pas d'action à la place du client,
   pas de vidéo de ses données).
4. **scrcpy** : réglé. Binaire officiel scrcpy 5.0.1 déjà installé par user (absent de Debian 13).
   Recommandation : le garder, **avec l'adb de Debian** (variable `ADB`), jamais l'adb embarqué.
5. **Port** : 127.0.0.1:8420 ? Recommandation : **oui** (libre, différent de Bern AI Lab 8000 et de
   BernSpire 8787).

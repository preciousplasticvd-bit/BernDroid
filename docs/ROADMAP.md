# Feuille de route : BernDroid

Version 0.2, 2026-12-10. Décisions B-1 à B-10 **approuvées** par user le 2026-12-10 (« oui, selon recommandation ») : voir `DECISIONS.md`. Dérivée de `~/IA/BernDroid/docs/MASTER_BRIEF.md`,
`~/IA/BernDroid/docs/WORKING_CONTEXT.md` et `~/IA/WORKING_CONTEXT.md`, sur le modèle de
`~/IA/BernSpireWEB3/docs/ROADMAP.md`. Aucun code écrit, rien d'installé.

## Constat (vérifié le 2026-12-10)

- `~/IA/BernDroid/` ne contient que `docs/MASTER_BRIEF.md` et `docs/WORKING_CONTEXT.md` :
  pas de code, pas de dépôt git. Le dépôt racine `~/IA` l'ignore (liste blanche).
- Les deux documents sont ouverts dans LibreOffice (fichiers `.~lock` présents).
- Contrairement à BernSpire Web3, BernDroid est une **application à part** (gestion d'appareils),
  pas seulement une spécialité de test d'intrusion. Seul son « Security Lab » (§3.9) recoupe BernSpire.
- Non vérifié (à faire en D0) : `adb`, `fastboot`, `scrcpy` installés ? règles udev ? téléphones disponibles ?

## Principe directeur (repris de BernSpire)

> **Les modes changent le « comment », jamais le « qui ».**
> Ici, le « qui » est **l'appareil** : GOD et ULTRA élargissent les opérations possibles, jamais
> la liste des appareils sur lesquels BernDroid a le droit d'agir.

## Étapes

| Étape | Contenu | Critère d'acceptation |
|---|---|---|
| **D0** Fondation | Ce document ; décisions B-1 à B-10 ; inventaire de l'environnement (adb, fastboot, udev, téléphones) ; dépôt git local `~/IA/BernDroid` | Décisions tranchées par user ; inventaire réel consigné |
| **D1** Détection et identification (lecture seule) — **FAIT 2026-12-10** (moto g84 réel ; fastboot validé sur sortie réelle du tundra) | Paquet `berndroid`, CLI ; moteur ADB et Fastboot par `subprocess` ; détection USB/ADB/Fastboot, branchement/débranchement ; identification (fabricant, modèle, Android, build, état du bootloader) ; matrice de capacités par appareil ; journal d'audit chaîné | Un vrai téléphone détecté, identifié, débranchement vu ; tests avec un faux `adb` ; aucune commande qui modifie l'appareil dans le code |
| **D2** Registre d'appareils et niveaux — **FAIT 2026-12-10** (moto g84) | Enrôlement d'un appareil (numéro de série, propriétaire, type `lab`/`owned`/`client`) ; chaque opération déclare niveau, « modifie l'état », « destructive », root, bootloader (§4.5) ; NORMAL / ADVANCED / GOD / GOD+ULTRA appliqués dans le moteur, pas dans l'interface | Tests : appareil non enrôlé = identification seulement, même en ULTRA ; opération au-dessus du niveau refusée et auditée |
| **D3** Diagnostics et rapports — **FAIT 2026-12-15** (validé sur le moto g84 réel) | Diagnostic rapide et complet (batterie, stockage, mémoire, températures, paquets, plantages) ; logcat ; export JSON / texte / CSV avec masquage des données sensibles ; historique | Rapport réel d'un téléphone ; comparaison entre deux passages |
| **D4** Applications et fichiers — **FAIT 2026-12-15** (validé sur le second g84, `lab`) | Inventaire, install/désinstallation d'APK, permissions, signatures, extraction d'APK accessible ; navigation, transferts, hachages ; confirmations sur les pertes de données | Cycle install → inspection → désinstallation sur un téléphone de test ; transfert vérifié par SHA-256 |
| **D5** Écran (scrcpy) + interface web locale — **FAIT 2026-12-19** (code 2026-12-16 ; validé sur téléphone réel par user le 2026-12-19) | scrcpy en programme externe ; interface FastAPI sur 127.0.0.1 (tableau de bord, appareils, diagnostics, console ADB) | Miroir d'un téléphone ; l'interface n'appelle que le moteur |
| **D6** Fastboot, firmware, récupération — **FAIT 2026-12-19 : flash officiel réel réussi** (user, g84 `owned` ex-LineageOS, firmware XT2347-2 RETEU V1TCS35H.88-16-1, 30 étapes sans erreur ni avertissement, audit flash_start / flash_done ; refus GOD sans ULTRA constaté en réel ; démarrage d'Android stock, bootloader et root à confirmer en adb ; `reset` par recovery pas encore essayé en réel) : `firmware list/verify/check`, `flash` (flashfile.xml, empreintes, modèle, batterie, GOD + ULTRA, jamais client, aucun reverrouillage), `reset` (recovery officiel), `google-guide` | Lecture d'abord (variables, slots A/B) ; puis registre de firmwares avec empreintes ; flash seulement sur appareil `lab` sacrifiable, image vérifiée, modèle vérifié, phrase de confirmation | Lecture fastboot sur un vrai appareil ; un flash réel sur un appareil sacrifiable, ou reporté si aucun |
| **D6.5 Anti-virus manuel** (idée de user, 2026-12-16 ; **en cours**, placement dans BernDroid confirmé par user le 2026-12-16, résultats au format BernScan à venir) | Inventaire des apps ; permissions dangereuses ; administrateurs de l'appareil ; services d'accessibilité ; installateurs inconnus (hors magasin) ; signatures ; comparaison avec une liste d'empreintes connues (SHA-256 d'APK, certificats) ; retrait guidé avec les opérations D4 (désactiver, désinstaller, retirer pour l'utilisateur), permis sur `client` (décision du 2026-12-16). **Placement proposé** : étape dédiée **D6.5**, entre D6 et D7, en lecture d'abord — elle réutilise D3 (rapports) et D4 (apps), sans les outils lourds du Security Lab. D7 pourra l'enrichir (analyse statique d'un APK suspect). **Première brique faite (2026-12-16)** : tri des apps par date d'installation / mise à jour, filtre « depuis le … » (demander au client depuis quand le téléphone fonctionne mal), source (Play Store, F-Droid, APK, adb, préinstallée), apps hors magasin signalées, horloge du téléphone vérifiée. **Étape 1 faite (2026-12-16)** : `berndroid scan` collecte en lecture seule les permissions dangereuses accordées, l'accessibilité, les administrateurs et propriétaires, les écouteurs de notifications, le VPN permanent, 5 accès spéciaux (appops) et les rôles par défaut, avec la couverture de chaque source ; validé sur le g84 lab. Suite : signatures et SHA-256, liste d'empreintes, classement, rapport, retrait guidé. **Partage avec BernScan (user, 2026-12-16)** : BernDroid garde la collecte (`berndroid scan`, `apk-pull`, `apk-sig`) et le retrait guidé ; BernScan fait les empreintes, ClamAV/YARA, le classement et le rapport (`bernscan.android-report/1`). Widget BernScan dans l'interface web : déposer le `.json` (et les APK au besoin), le rapport sort. Contrat : `~/IA/BernScan/docs/BERNDROID_INTEGRATION.md`. **Étapes 2 à 5 faites (2026-12-17 au 21)** : empreintes et certificats, listes connues (clés de test AOSP, atelier, MalwareBazaar synchronisée chaque jour), root Magisk, classement BernScan, surveillance au repos (`idle`, jointe par `scan --idle`), destinations par app (`net-dest`, root, GOD), labo réseau (`net-lab` : pcap + HAR mitmproxy), retrait guidé (`av-remove` : preuve APK, administrateur désactivé par l'utilisateur puis vérifié, confirmation, vérification). À valider sur appareil : `net-dest` (root), `av-remove` (app de test) | Rapport des apps à risque d'un téléphone réel ; retrait guidé d'une app de test |
| **D7** Security Lab | Analyse statique d'APK (JADX, APKTool, MobSF en conteneur) ; puis Frida sur appareil de test ou émulateur ; constats exportables vers BernShield | Une vulnérabilité connue trouvée dans une app volontairement vulnérable (ex. InsecureBankv2, DIVA) |
| **D8** Automatisation et multi-appareils | Modèles de procédures, exécution parallèle, rapports de flotte ; pas de lot destructif sans vérification par appareil | Même diagnostic sur deux appareils en parallèle |
| **D9** IA (optionnelle) | Ollama local via Bern AI Lab : explications d'erreurs, lecture de logs, résumés ; jamais d'exécution sans accord | BernDroid fonctionne IA coupée ; résumé d'un vrai rapport |
| **D10** Raspberry Pi 4 | Version légère (arm64, sans IA ni MobSF), délégation à l'Alienware | Diagnostic complet depuis le Pi |
| **D11** Préparation commerciale | Paquets d'installation, évaluation des licences, éditions | Hors R&D, plus tard |

Chaque étape : inspecter, proposer, attendre l'accord, implémenter, tester sur un vrai appareil,
documenter, lister les limites. Tests et commits locaux, jamais de push.

## Décisions (D0) : approuvées le 2026-12-10, recommandation retenue partout

| # | Question | Recommandation |
|---|---|---|
| B-1 | Forme : application indépendante, ou plugin de BernSpire comme Web3 ? | **Application indépendante** (`~/IA/BernDroid`, paquet `berndroid`) : la gestion d'appareils n'est pas du test d'intrusion. Le Security Lab (D7) pourra devenir une spécialité BernSpire `android` qui appelle les moteurs BernDroid ; décision repoussée à D7 |
| B-2 | Interface : CLI d'abord, puis web local (FastAPI 127.0.0.1) ? Electron ? | CLI d'abord (D1 à D4), web local à D5, comme BernShield et Bern AI Lab. Pas d'Electron |
| B-3 | Source d'`adb`/`fastboot` : paquets Debian (`adb`, `fastboot`) ou zip officiel Google platform-tools ? | **Paquets Debian** au départ : Apache-2.0, redistribuables, disponibles sur arm64 pour le Pi. Le zip Google (licence SDK, non redistribuable) seulement si une version récente manque |
| B-4 | Appareils de test : lesquels as-tu ? (modèle, version d'Android, bootloader déverrouillable ?) Un appareil sacrifiable pour le flash ? Émulateur Android (KVM) ? | Un vrai téléphone dès D1 ; émulateur pour les tests répétables ; flash (D6) seulement avec un appareil sacrifiable. **Réponse de user (2026-12-10)** : atelier de réparation, plusieurs vieux téléphones fonctionnels, des appareils abandonnés verrouillés, des appareils briqués. Les vieux fonctionnels servent en D1 à D5, les briqués en D6. Les appareils verrouillés sont enrôlables pour identification, diagnostic et flash de firmware officiel, mais B-7 s'applique : pas de contournement de FRP ni de l'écran de verrouillage. Modèles exacts à inventorier |
| B-5 | Registre d'appareils = équivalent du scope : aucune opération au-delà de l'identification sur un appareil non enrôlé, quel que soit le mode ? | **Oui**, règle dure, testée |
| B-6 | Niveaux : NORMAL et ADVANCED sans mot de passe (ADVANCED = bascule) ; GOD et ULTRA avec mots de passe argon2id distincts, liés à **un appareil enrôlé** (au lieu d'un scope) ; ULTRA ≤ 8 h, motif écrit, journal renforcé, comme BernSpire ? | Oui |
| B-7 | Protections non désactivables, même en ULTRA : pas de contournement de FRP / antivol / écran de verrouillage, pas d'extraction de données d'un appareil non enrôlé, pas d'interception de communications ; flash et effacement seulement sur appareil `lab` ou `owned`, image et modèle vérifiés | Oui (conforme au §5 du brief) |
| B-8 | Root : détection seulement au départ ; opérations root en GOD sur appareil `lab`/`owned` ; pas d'enracinement automatique avant D6 ? | Oui |
| B-9 | Réutiliser le code de BernSpire (audit chaîné, argon2id) : copie adaptée, ou dépendance au paquet `bernspire` ? | Copie courte et adaptée dans `berndroid` (BernDroid doit marcher sans BernSpire, et D-3 exclut d'extraire un « core » commun pour l'instant). Le format d'export reste `bernshield.findings-exchange` |
| B-10 | Règles udev et ajout de ton compte au groupe `plugdev` : c'est toi qui lances les commandes `sudo` ? | Oui : je donne les commandes exactes, tu les lances |

## Hors périmètre (sauf décision écrite)

- Contourner les protections du propriétaire (FRP, antivol, verrouillage), même en ULTRA.
- Agir sur un appareil qui n'est pas à toi, à un client qui t'a autorisé par écrit, ou au labo.
- Surveillance, interception de communications privées, vol d'identifiants.
- Prétendre lever une limite matérielle, de chiffrement ou du fabricant.

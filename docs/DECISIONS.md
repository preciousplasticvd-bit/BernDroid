# Décisions : BernDroid

## Approuvé (user, 2026-12-10 : « oui, selon recommandation »)

| # | Décision |
|---|---|
| B-1 | Application indépendante (`~/IA/BernDroid`, paquet `berndroid`). Le Security Lab pourra devenir une spécialité BernSpire `android` ; à revoir en D7 |
| B-2 | CLI d'abord (D1 à D4), interface web locale FastAPI sur 127.0.0.1 en D5. Pas d'Electron |
| B-3 | `adb` et `fastboot` depuis les paquets Debian (Apache-2.0, arm64 disponible). Zip Google seulement si nécessaire |
| B-4 | Parc de user (atelier de réparation) : vieux téléphones fonctionnels (D1 à D5), appareils briqués (D6), appareils abandonnés verrouillés (identification, diagnostic, firmware officiel ; B-7 s'applique). Émulateur pour les tests répétables. Modèles à inventorier |
| B-5 | Règle dure : appareil non enrôlé = identification seulement, quel que soit le mode |
| B-6 | NORMAL et ADVANCED sans mot de passe ; GOD et ULTRA avec mots de passe argon2id distincts, liés à un appareil enrôlé ; ULTRA ≤ 8 h, motif écrit, journal renforcé ; **modifié 2026-12-10 (user, « laisse faire le I AM RESPONSIBLE »)** : plus de phrase de confirmation pour GOD, et `god ultra SÉRIE` active GOD puis ULTRA en une commande |
| B-7 | Non désactivable, même en ULTRA : pas de contournement FRP / antivol / verrouillage, pas d'extraction sur appareil non enrôlé, pas d'interception ; flash et effacement seulement sur appareil `lab`/`owned`, image et modèle vérifiés |
| B-7 / D2 (modifié 2026-12-16) | **Modifié par user le 2026-12-16** : « oui, ça me convient si c'est pour éviter que des gens brise leur téléphone, mais ils doivent pouvoir enlever des programmes, il va y avoir un anti-virus "manuel" aussi qu'on a pas commencé ». Sur un appareil `client`, le retrait d'applications est permis (désinstallation avec ou sans `-k`, désactivation, retrait pour l'utilisateur), avec avertissement, confirmation par le nom exact et connexion pour le web ; paquets critiques protégés. Restent interdits sur `client` : shell libre, `rm`, `rm -r`, flash, effacement, downgrade, tout ce qui touche au bootloader. `app-remove-user` passe de GOD à ADVANCED (récupérable par `app-restore-user`) |
| B-8 | Root : détection d'abord ; opérations root en GOD sur appareil `lab`/`owned` ; pas d'enracinement automatique avant D6 |
| B-9 | Code d'audit chaîné et argon2id : copie courte adaptée dans `berndroid` (pas de dépendance à `bernspire`) ; export au format `bernshield.findings-exchange` |
| B-10 | Règles udev et groupe `plugdev` : Claude donne les commandes `sudo`, user les lance |

## Parc de test (inventaire en cours)

| Appareil | État | Usage prévu |
|---|---|---|
| Motorola edge 30 fusion, `tundra`, XT2243-1 (vérifié par `fastboot getvar all`, 2026-12-10) | Démarre en fastboot. `securestate: flashing_locked`, `frp-state: no protection`, Android 12 (S3SJ32.1-15-7), slot `a` réussi, slot `b` jamais réussi, `reason: UTAG bootmode configured as fastboot` (hypothèse : mise à jour ou flash interrompu ; essai `fastboot oem fb_mode_clear` proposé) | D1 : fixture fastboot (IMEI masqués) ; D6 : restauration firmware officiel si besoin |
| Motorola moto g84 5G, `bangkk`, XT2347-2 (vérifié par `getprop`, 2026-12-15), enrôlé `owned` | Neuf. **LineageOS 23.2 NIGHTLY** (20260320), Android 16, correctif 2026-03-01 ; bootloader déverrouillé par user (`verifiedbootstate: orange`) ; l'empreinte garde celle de Motorola (Android 15) | D1 à D3 : appareil de validation réel, fixtures `tests/fixtures/g84/` |
| Second Motorola moto g84 5G `bangkk`, neuf (2026-12-15), enrôlé **`lab`** (« D4 test, nouveau g84 ») | **Android 13 d'origine** (T3TC33.18-48-6, correctif 2023-09-01), bootloader verrouillé, `verifiedbootstate: green` ; horloge non réglée (2025-01-17) | Appareil d'écriture de D4 (install, désinstallation, copies) et des étapes suivantes |
| Google **Pixel 7** `panther` (annoncé « Pixel 8 », vérifié par `getprop` le 2026-12-15), téléphone principal de user, **non enrôlé** | **GrapheneOS 2026071501**, Android 17, correctif 2026-07-05 ; bootloader **verrouillé** avec la clé de GrapheneOS (`verifiedbootstate: yellow`, `vbmeta.device_state: locked`) | Lecture seule stricte (identification). Fixture `tests/fixtures/pixel7/` ; marqueurs GrapheneOS confirmés |
| Autres appareils annoncés par user (2026-12-15) : Motorola g55, OnePlus (modèle à préciser), iPhone 7 | À brancher | iPhone 7 : hors périmètre (pas Android) |
| Vieux téléphones et tablettes fonctionnels (modèles à préciser) | Fonctionnels, sacrifiables | D1 à D5 ; D6 (flash) |
| Appareils récents hors service (bogues, mot de passe oublié…) (modèles à préciser) | Logiciel en panne ou verrouillés | Diagnostic ; réinitialisation officielle par le recovery ; firmware officiel. B-7 : pas de contournement du verrouillage ni du FRP ; après réinitialisation, compte Google du propriétaire ou fabricant |

### Journal du Motorola tundra (2026-12-10)

- `fb_mode_clear` : le message devient « No valid operating system could be found ».
- Flash du firmware officiel S3SJ32.1-15-7 (MD5 vérifiés) en fastboot : refusé dès `gpt.bin` (`flash permission denied`), bootloader `flashing_locked`. Rien d'écrit.
- `fastboot oem unlock` : refusé, « OEM unlocking » désactivé dans Android (inaccessible sans système).
- Cause probable : bootloader reverrouillé alors que le système installé ne démarre pas avec ce verrouillage. Reste : Motorola Software Fix, puis centre de service.
- Leçon pour D6 : ne jamais proposer de reverrouiller avant d'avoir vérifié que le système d'origine démarre, et vérifier que « OEM unlocking » reste activé.

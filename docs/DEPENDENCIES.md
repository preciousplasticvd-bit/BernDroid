# BernDroid : registre des dépendances et licences

Mis à jour 2026-12-16 (D5). Distinguer : usage personnel / labo, développement, déploiement commercial,
redistribution (MASTER_BRIEF §11).

| Composant | Rôle | Source | Licence | Redistribution | Étape |
|---|---|---|---|---|---|
| Python ≥ 3.11 | langage | Debian | PSF | oui | D1 |
| adb, fastboot 34.0.5 | moteurs ADB / Fastboot (programmes externes) | paquets Debian `adb`, `fastboot` | Apache-2.0 | oui (B-3) | D1 |
| android-sdk-platform-tools-common | règles udev | Debian | Apache-2.0 | oui | D1 |
| argon2-cffi | empreintes argon2id des mots de passe GOD / ULTRA | PyPI (ou Debian `python3-argon2`) | MIT | oui | D2 |
| apksigner | vérification des signatures d'APK (v1 à v4) et certificats, sur le PC (programme externe) | paquet Debian `apksigner` | Apache-2.0 | oui | D4 |
| scrcpy 5.0.1 | écran : miroir, contrôle, enregistrement (programme externe, D5) | binaire officiel GitHub Genymobile, installé par user dans `~/scrcpy-linux-x86_64-v5.0.1/` (absent de Debian 13) | Apache-2.0 | à vérifier : FFmpeg (LGPL) et SDL3 (zlib) embarqués ; l'adb 37.0.1 embarqué n'est pas utilisé (adb Debian, B-3) | D5 |
| FastAPI 0.168 | interface web locale (extra `[web]`) | PyPI | MIT | oui | D5 |
| Starlette 1.10 (dépendance de FastAPI) | serveur ASGI, `TestClient` | PyPI | BSD-3-Clause | oui | D5 |
| uvicorn 0.58 | serveur HTTP, 127.0.0.1 seulement | PyPI | BSD-3-Clause | oui | D5 |
| Jinja2 3.1 | gabarits HTML (échappement automatique) | PyPI | BSD-3-Clause | oui | D5 |
| python-multipart 0.0.34 | formulaires et téléversements | PyPI | Apache-2.0 | oui | D5 |
| httpx 0.29 | client de test du web (développement seulement) | PyPI | BSD-3-Clause | non distribué | D5 |
| android-debloat-list (MuntashirAkon) | liste de bloatware (données JSON : aosp, carrier, google, misc, oem ; niveaux delete / replace / caution / unsafe) | github.com/MuntashirAkon/android-debloat-list, téléchargée par `berndroid debloat-update` (git clone --depth 1) dans `<état>/debloat/` avec commit, date et COPYING | AGPL-3.0 | **non livrée** avec BernDroid : chaque installation la télécharge ; à revoir avant toute distribution commerciale (AGPL) | D6 |
| UIBloatwareRegistry (PixelCode01) — liste B | registre de bloatware `packages_registry.json` (15 marques ; niveaux safe / caution / dangerous), fusionné avec la liste A par nom de paquet, niveau le plus prudent gardé | github.com/PixelCode01/UIBloatwareRegistry, téléchargé par `berndroid debloat-update` dans `<état>/debloat/registry-b.json` + LICENSE-B | MIT | oui (avec la mention MIT) ; non livrée pour l'instant, comme la liste A | D6 |
| pytest | tests (développement seulement) | PyPI | MIT | non distribué | D1 |

Candidats évalués plus tard (non installés) : Heimdall (MIT, D6), JADX (Apache-2.0),
APKTool (Apache-2.0), MobSF (GPL-3.0, en conteneur, D7), Frida (wxWindows/LGPL, D7), Appium (Apache-2.0, D8).
Licences à revérifier à l'adoption.

Firmwares tiers (ex. `var/firmware/`) : jamais versionnés ni redistribués ; source notée à chaque usage.

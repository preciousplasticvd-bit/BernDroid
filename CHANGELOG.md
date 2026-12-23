# Journal des versions : BernDroid

## 0.5.0 — 2026-12-19 — première édition community

Première version prête à partager. Tout ce qui suit a été testé sur de vrais téléphones (moto g84 sous
LineageOS 23.2 et Android 13) ; 270 tests automatiques avec un faux `adb` / `fastboot`.

**Détection et identification (D1)**
- `devices`, `info`, `watch` : appareils en adb et fastboot, fabricant, modèle, Android ou ROM custom
  (LineageOS, GrapheneOS), bootloader, slots A/B, FRP ; téléphone vu en USB sans débogage signalé.
- Journal d'audit chaîné (`audit-verify`).

**Registre et niveaux (D2)**
- Enrôlement `lab` / `owned` / `client` ; rien au-delà de l'identification sur un appareil non enrôlé.
- Niveaux NORMAL, ADVANCED, GOD et GOD + ULTRA (mots de passe argon2id, durées limitées, verrouillage
  d'urgence), appliqués dans le moteur.

**Diagnostics (D3)**
- Batterie (capacité réelle), températures, stockage, mémoire, processeur, apps, plantages ; export texte,
  JSON, CSV avec identifiants masqués ; historique et comparaison ; copie du logcat.

**Applications et fichiers (D4)**
- Inventaire trié par date, source (Play, F-Droid, APK, adb…) et taille ; fiche et permissions d'une app.
- Installation, désinstallation, désactivation ; extraction d'APK et signatures.
- Bloatware : listes android-debloat-list et UIBloatwareRegistry (téléchargées, non livrées), retrait en lot
  avec restauration ; vidage de caches.
- Fichiers : liste, occupation, copies vérifiées par SHA-256, suppression confirmée.

**Écran et interface web (D5)**
- Capture, miroir, contrôle et enregistrement par scrcpy.
- Interface web locale (127.0.0.1, jeton de lancement, connexion, CSRF) : appareils, enrôlement,
  diagnostics, apps, bloatware, fichiers, écran, BernScan.

**Aussi inclus, encore jeunes (D6, D6.5)**
- Firmware officiel : registre, empreintes, vérification avant flash, flash et réinitialisation par le
  recovery officiel, seulement sur `lab` / `owned`, en GOD + ULTRA. Premier flash réel réussi le 2026-12-19.
- Anti-virus manuel : collecte en lecture seule (`scan`), surveillance au repos (`idle`), destinations
  réseau par app (`net-dest`, `net-lab`), listes d'empreintes connues ; analyse et rapport par BernScan
  (programme séparé).

**Limites connues**
- Linux seulement (Debian / MX Linux) ; scrcpy à installer à part.
- La réinitialisation par le recovery n'a pas encore été essayée sur un vrai téléphone.
- Documentation en français.

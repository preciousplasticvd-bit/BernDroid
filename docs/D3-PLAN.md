# D3 : diagnostics et rapports — plan, APPROUVÉ (user, 2026-12-10 : « ok go »)

2026-12-10. Tout dans `~/IA/BernDroid`. Toujours **lecture seule** sur l'appareil. Chaque opération passe
par `ops.authorize` (D2) : appareil enrôlé obligatoire, refus audités.

## 1. Nouvelles opérations (lecture seule)

| Opération | Commande | Niveau |
|---|---|---|
| `adb.battery` | `dumpsys battery` | NORMAL |
| `adb.thermal` | `dumpsys thermalservice` (températures) | NORMAL |
| `adb.storage` | `df -k /data /storage/emulated` | NORMAL |
| `adb.memory` | `cat /proc/meminfo` | NORMAL |
| `adb.uptime` | `cat /proc/uptime` | NORMAL |
| `adb.cpu` | `cat /proc/cpuinfo` + propriétés SoC | NORMAL |
| `adb.packages` | `pm list packages` (nombre total, système, tiers) | NORMAL |
| `adb.top` | `top -b -n 1 -m 10` (processus les plus gourmands) | NORMAL |
| `adb.crashes` | `logcat -d -b crash` (plantages récents) | ADVANCED |
| `adb.logcat` | `logcat -d -t N` (journal système) | ADVANCED |

Les journaux (`crash`, `logcat`) peuvent contenir des données personnelles : niveau ADVANCED, gardés en
local, masqués à l'export.

## 2. Commandes

- `berndroid diag SÉRIE` : diagnostic rapide (batterie, températures, stockage, mémoire, uptime).
- `berndroid diag SÉRIE --full [--advanced]` : complet (+ CPU, paquets, processus ; + plantages avec `--advanced`).
- `--format text|json|csv`, `--out FICHIER`. Chaque diagnostic est enregistré dans
  `~/.local/state/berndroid/reports/<série>/<date>.json`.
- `berndroid history SÉRIE` : diagnostics passés ; `berndroid compare SÉRIE` : écart entre les deux derniers
  (batterie, santé, températures, stockage, mémoire, nombre d'apps).
- `berndroid logcat SÉRIE --advanced [--lines N]` : copie locale du journal système.
- Recommandations simples, appuyées sur les mesures (ex. « stockage à 92 % », « batterie en santé
  dégradée », « température > 45 °C ») ; jamais de conclusion sans mesure.

Chaque rapport contient : date, identité de l'appareil (masquée à l'export), versions d'adb et de BernDroid,
mesures, champs indisponibles et pourquoi (limites).

## 3. Signalement « débogage inactif » (idée notée en D1)

`berndroid devices` lit `/sys/bus/usb/devices` (aucune commande vers l'appareil) et signale un appareil
Android vu en USB (Samsung, Motorola, Google…) mais absent d'adb et de fastboot : « débogage USB inactif ? ».

## 4. Report proposé

PDF repoussé à D5 : l'interface web locale pourra imprimer un rapport en PDF depuis le navigateur, sans
nouvelle dépendance.

## 5. Tests

Sorties **réelles** du moto g84 comme fixtures (identifiants masqués), plus des cas limites (champ absent,
appareil non autorisé, ancienne version d'Android). Refus sur appareil non enrôlé ; `crashes`/`logcat`
refusés sans `--advanced` ; masquage à l'export ; comparaison de deux rapports.

## 6. Critère d'acceptation

Diagnostic rapide et complet réels du moto g84, enregistrés, exportés en JSON/CSV, et comparaison entre
deux passages.

## État : FAIT (2026-12-15)

Validé sur le moto g84 réel (LineageOS 23.2, Android 16) : diagnostic rapide et complet enregistrés,
exports JSON et CSV masqués (série, aucun IMEI), comparaison entre passages, chaîne d'audit intacte.
64 tests verts.

Corrections après la première validation réelle :

1. `berndroid logcat SÉRIE --advanced --lines N` (défaut 5000, de 1 à 50000) : le moteur n'accepte
   qu'un entier borné, refus audité sinon. adb ajoute une ligne « beginning of … » par tampon
   (200 demandées → 203 lignes).
2. Stockage : libellé = chemin demandé (`/data`) ; le point de montage affiché par `df`
   (`/storage/emulated/0/Android/obb` sur Android 16) est gardé dans `mounted_on`. Les anciens
   rapports sont relus avec le nouveau libellé.
3. Processeur : nom du SoC d'après `ro.soc.manufacturer`, `ro.soc.model`, `ro.board.platform`,
   `ro.hardware`, sinon « Hardware » de cpuinfo (g84 : « QTI holi (qcom) »).
4. Dates : `history` et `compare` en UTC (suffixe « UTC »), comme les noms des rapports ; les
   journaux logcat sont nommés en UTC (`AAAAMMJJTHHMMSSZ.txt`).
5. ROM custom : `detect_rom(props)` dans `device.py`. LineageOS confirmé sur le g84
   (`ro.lineage.*`) ; GrapheneOS confirmé sur un Pixel 7 (2026-12-15) : aucune propriété à son nom,
   marqueurs retenus = Pixel Google + `verifiedbootstate: yellow` + `ro.build.display.id` au format
   AAAAMMJJNN ; `yellow` seul = « ROM custom probable » ; /e/OS, crDroid, CalyxOS « à confirmer » ; `userdebug`/`eng` =
   « ROM custom probable ». Champs `rom`, `rom_version`, `rom_release_type`, `rom_certain`,
   `rom_evidence`, `fingerprint_android` ; affichés dans `devices`, `info`, `diag` et les exports.
   Constat [info] quand l'empreinte annonce une autre version que le système. En fastboot, la
   version tirée de l'empreinte n'est plus présentée comme certaine (« Android 12 ? (empreinte) »).

## Historique (2026-12-10)

Code écrit, 56 tests verts. Analyseurs validés sur les **sorties réelles** du moto g84 (noms d'apps
remplacés). Découvertes : les capteurs thermiques de type 6, 7, 8 (BCL : tension, courant, pourcentage)
ne sont pas des températures et sont exclus ; Android 16 donne la capacité d'origine et réelle de la
batterie (« Design capacity », « Maximum capacity ») ; `df` montre le même stockage deux fois.
Écart : `adb.logcat` lit 5000 lignes fixes. Reste : validation réelle.

# D6 : root avec Magisk — plan, EN ATTENTE D'ACCORD (2026-12-16)

Demande de user (2026-12-16) : « on peut ajouter une option pour flasher Magisk ou une meilleure option pour
rooter les téléphones ? », puis « ok pour Magisk ». Ce document est **un plan seulement** : aucun code, aucun
téléchargement, aucune commande vers un téléphone tant qu'il n'est pas approuvé.

Références : ROADMAP (D6 : fastboot, firmware, récupération), DECISIONS B-7 (flash seulement sur `lab` /
`owned`, image et modèle vérifiés) et B-8 (opérations root en GOD sur `lab` / `owned`, pas d'enracinement
automatique avant D6), journal du tundra (ne jamais reverrouiller sans vérifier que le système démarre),
SECURITY_MODEL (niveaux, registre, audit).

Faits et hypothèses sont séparés : **[vérifié]** = constaté sur nos appareils, **[à vérifier]** = connaissance
générale à confirmer par une lecture sur l'appareil avant toute écriture.

## 1. Principe

Magisk modifie une seule image de démarrage (`init_boot` ou `boot`) ; le système (`/system`) reste intact.
Le root est donc **réversible** en reflashant l'image d'origine. BernDroid ne fait que :
préparer et vérifier l'image d'origine, la sauvegarder, faire patcher par Magisk, flasher l'image patchée sur
le slot actif, vérifier, et savoir revenir en arrière. Jamais de déverrouillage ni de reverrouillage du
bootloader par BernDroid (le déverrouillage reste une démarche de user, officielle chez le fabricant).

## 2. Opérations

| Opération | Commande | Niveau | Modifie | Appareils |
|---|---|---|---|---|
| `root.detect` | `adb shell su -c id` (absent aujourd'hui : `device.py` renvoie `root: None`) ; attendu `uid=0(root)` ; + `adb shell magisk -v` si présent | NORMAL | non (l'appli Magisk peut demander l'accord à l'écran) | lab, owned, client (lecture) |
| `root.state` | lectures : `getprop ro.boot.flash.locked`, `ro.boot.verifiedbootstate`, `ro.boot.slot_suffix`, `ro.product.first_api_level`, `ro.build.fingerprint` / `ro.build.id` (+ `ro.lineage.version`) ; en fastboot : `getvar unlocked`, `current-slot`, `partition-size:init_boot_a`, `partition-size:boot_a` | NORMAL | non | lab, owned |
| `root.target` | décide la partition : `init_boot` si elle existe (appareils lancés sous Android 13 ou plus **[à vérifier]** sur le g84, lancé en Android 13 → `init_boot` probable), sinon `boot` | — (calcul) | non | — |
| `root.prepare` | image d'origine du **build exact installé** : LineageOS → `init_boot.img` (ou `boot.img`) de la nightly correspondante, publiée à côté du zip ou extraite de `payload.bin` ; stock Motorola → firmware officiel du même build (Motorola Software Fix / Rescue and Smart Assistant). Vérifications : nom du build = `ro.build.id` / version LineageOS, empreinte SHA-256 publiée si disponible, en-tête de l'image lisible (magiskboot `unpack` sur le PC, lecture seule) | ADVANCED (PC seulement) | non | — |
| `root.backup` | copie de l'image d'origine dans `<état>/root/<série>/<build>/init_boot.orig.img` + SHA-256 + fiche JSON (build, slot, partition, source) ; jamais écrasée | ADVANCED (PC) | non | — |
| `root.patch` | voir §3 : l'appli Magisk sur le téléphone patche l'image (push dans `/sdcard/Download`, patch par user dans l'appli, pull de `magisk_patched-*.img`, SHA-256 vérifié aux deux bouts) | ADVANCED | oui (fichiers dans `/sdcard/Download`, appli Magisk installée par l'opération D4 `install`) | lab, owned |
| `root.reboot_bootloader` | `adb reboot bootloader` après les vérifications | GOD | oui (redémarrage) | lab, owned |
| `root.flash` | `fastboot flash init_boot_<slot> magisk_patched.img` (slot **explicite**, celui qui démarre) puis `fastboot reboot` | **GOD + ULTRA** + confirmation par le nom de la partition et du slot (`init_boot_a`) | **oui, critique** | lab, owned ; **jamais client** |
| `root.verify` | après démarrage : `root.detect` = `uid=0(root)`, `getprop` inchangé (même build), appareil joignable en adb | NORMAL | non | lab, owned |
| `root.unroot` | `fastboot flash init_boot_<slot> init_boot.orig.img` (image sauvegardée, SHA-256 revérifié) puis reboot et `root.detect` = pas de root | GOD + ULTRA + confirmation | oui | lab, owned |

Toutes les opérations passent par `ops.authorize` / `ops.execute` (registre, étiquettes, niveau) et sont
auditées : build, partition, slot, SHA-256 de l'image d'origine et de l'image patchée, résultat ; jamais de
contenu. Nouvelles étiquettes : `flash`, `boot_image`. Les étiquettes interdites de B-7 restent interdites.

## 3. Patch : appli Magisk ou magiskboot sur le PC

| | Appli Magisk sur le téléphone (« Installer → Sélectionner et patcher un fichier ») | `magiskboot` sur le PC (binaire tiré de l'APK) |
|---|---|---|
| Fiabilité | méthode officielle ; Magisk choisit lui-même les options (KEEPVERITY, KEEPFORCEENCRYPT, vbmeta) selon l'appareil | il faut reproduire `boot_patch.sh` et ses options à la main ; risque d'écart avec la version de l'appli |
| Automatisation | une étape manuelle (user touche l'écran) | entièrement scriptable |
| Ce qu'il faut | appli installée (opération D4), image copiée vers le téléphone | binaire x86_64 extrait de l'APK, scripts de patch de la même version |

**Recommandation : l'appli Magisk sur le téléphone** pour D6 (méthode officielle, moins de surprises) ;
BernDroid automatise tout le reste (copie, SHA-256, vérifications, flash, retour arrière). `magiskboot` sert
seulement en **lecture** sur le PC (`unpack` pour vérifier que l'image est bien formée). Le patch sur le PC
pourra être ajouté plus tard pour les flottes (D8).

## 4. Garde-fous

- **Refus si le bootloader est verrouillé** (`getvar unlocked: no` ou `flash.locked=1`). BernDroid ne
  déverrouille rien : il indique la démarche officielle du fabricant (Motorola : code de déverrouillage sur le
  site Motorola, **efface les données**).
- **Refus si l'image ne correspond pas au build installé** (build, version LineageOS, taille de partition).
- **Jamais vbmeta** sans raison documentée (pas de `--disable-verity` / `--disable-verification` par défaut).
- **Jamais de reverrouillage du bootloader** par BernDroid, ni de proposition de le faire tant que
  l'appareil a une image modifiée (leçon du tundra : reverrouillé sur un système non signé = appareil qui ne
  démarre plus).
- **Batterie > 50 %** (lue en adb avant `reboot bootloader`), câble USB direct conseillé.
- **Slot actif seulement**, désigné explicitement ; l'autre slot n'est pas touché (secours).
- Avant le flash : image d'origine sauvegardée et revérifiée (SHA-256), procédure de retour affichée.
- Après une **mise à jour OTA ou NIGHTLY**, le root disparaît (nouvelle image de démarrage) : BernDroid
  avertit et propose de recommencer avec l'image du nouveau build. Sur LineageOS, faire la mise à jour **avant**
  de patcher.
- Root = surface d'attaque plus grande : avertissement explicite, et rappel que certaines applis (banque,
  paiement) peuvent refuser un appareil rooté.
- Rien sur un appareil `client` ni non enrôlé, quel que soit le niveau.

## 5. Dépendances

| Composant | Rôle | Source | Licence | Note |
|---|---|---|---|---|
| Magisk (dernière version stable, APK) | patch de l'image, gestion du root sur le téléphone | GitHub officiel `topjohnwu/Magisk` (releases) | GPL-3.0 **[à vérifier à l'adoption]** | **user télécharge lui-même** l'APK officiel dans `var/` (comme les APK F-Droid) ; BernDroid vérifie sa signature avec `apksigner` et note la version et le SHA-256 |
| magiskboot | lecture/vérification d'images sur le PC | contenu dans l'APK Magisk | GPL-3.0 (même projet) | programme externe, non redistribué par BernDroid |
| payload-dumper (si l'image LineageOS n'est publiée que dans `payload.bin`) | extraction de `init_boot.img` | à choisir (outil Go ou Python) | à vérifier | seulement si nécessaire ; sinon image publiée par LineageOS |

À enregistrer dans `DEPENDENCIES.md` à l'adoption. Magisk et magiskboot sont appelés comme programmes externes
(GPL : pas de lien dans le code de BernDroid).

## 6. Appareils candidats

| Appareil | État | Avis |
|---|---|---|
| **g84 LineageOS** (`owned`) | **[vérifié]** bootloader déverrouillé (`verifiedbootstate: orange`), LineageOS 23.2 NIGHTLY 20260320, Android 16 ; **[à vérifier]** `init_boot` (lancé sous Android 13) | **Candidat recommandé** : rien à déverrouiller, image officielle LineageOS du même build disponible. C'est un appareil à préserver : sauvegarde et retour arrière testés d'abord à blanc (faux fastboot) |
| **g84 lab** (`lab`) | **[vérifié]** Android 13 d'origine, bootloader **verrouillé** (`green`) | Possible plus tard : déverrouillage officiel Motorola requis (**efface le téléphone**, démarche de user), puis firmware officiel exact pour l'image d'origine |
| **Pixel 7 GrapheneOS** (non enrôlé) | **[vérifié]** bootloader verrouillé avec la clé GrapheneOS | **Déconseillé** : téléphone principal ; le root casse le modèle de sécurité de GrapheneOS et impose de déverrouiller (efface). Exclu |

## 7. Tests et acceptation

Tests (aucun vrai téléphone) :
- faux fastboot : `getvar unlocked/current-slot/partition-size:*`, `flash init_boot_a`, refus si verrouillé ;
- refus : bootloader verrouillé, build différent, taille d'image ≠ partition, batterie ≤ 50 %, appareil
  `client` ou non enrôlé, niveau < GOD + ULTRA pour le flash, confirmation absente ou fausse, slot non explicite ;
- sauvegarde : jamais écrasée, SHA-256 revérifié avant `unroot` ;
- `root.detect` : `uid=0(root)`, « su: not found », refus de l'accord Magisk ;
- audit : build, partition, slot et empreintes notés, aucun contenu ;
- aucune commande `vbmeta`, `flashing lock`, `oem lock` dans le registre (test statique).

**Critère d'acceptation** : sur un appareil réel `lab` ou `owned` choisi par user, root vérifié par
`su -c id` (`uid=0(root)`), puis **retour à l'image d'origine réussi** (`su` absent, même build, démarrage
normal).

## 8. Questions ouvertes (avec recommandations)

1. **Quel appareil pour la première fois ?** Recommandation : **g84 LineageOS** (`owned`, déjà déverrouillé),
   après une mise à jour NIGHTLY si tu comptes en faire une ; le g84 lab plus tard, s'il est déverrouillé
   officiellement.
2. **Patch par l'appli Magisk ou par magiskboot sur le PC ?** Recommandation : **l'appli** (méthode officielle) ;
   magiskboot seulement pour vérifier les images.
3. **Où ranger les images d'origine ?** Recommandation : dans l'état BernDroid
   (`~/.local/state/berndroid/root/<série>/<build>/`, droits 0600, jamais versionné), plus une copie que tu
   gardes ailleurs si tu le souhaites.

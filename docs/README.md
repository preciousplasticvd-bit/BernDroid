# Documentation de BernDroid

Index des documents du dossier `docs/`. Point d'entrée général : `../README.md` (installation, commandes).

## Cadre du projet

| Document | Contenu |
|---|---|
| `MASTER_BRIEF.md` | vision, architecture, modes privilégiés, critères d'acceptation (§13) |
| `WORKING_CONTEXT.md` | contexte de travail |
| `ROADMAP.md` | étapes D0 à D11 et leur état |
| `DECISIONS.md` | décisions B-1 à B-10, parc de test, journal du tundra |
| `SECURITY_MODEL.md` | modèle de sécurité : registre, niveaux, zones, root, protections non désactivables |
| `DEPENDENCIES.md` | dépendances et licences |

## Plans d'étapes

`D1-PLAN.md`, `D2-PLAN.md`, `D3-PLAN.md`, `D4-PLAN.md`, `D5-PLAN.md`, `D6-ROOT-PLAN.md` (root par Magisk,
en attente d'accord).

## État, qualité, tests

| Document | Contenu |
|---|---|
| `compatibilite.md` | matrice de compatibilité : appareils, versions d'Android, modes de connexion, état de chaque opération par appareil |
| `limites-connues.md` | limites et bugs connus, avec leurs sources dans le code |
| `procedures-de-test.md` | suite pytest, préparation d'un vrai appareil, confirmations exigées, checklist de validation par module |

## Documentation par module (`modules/`)

| Module | Fichier |
|---|---|
| Identification et capacités | `modules/device.md` |
| Moteur ADB et registre des opérations | `modules/adb.md` |
| Moteur Fastboot | `modules/fastboot.md` |
| Firmware officiel et recovery (D6) | `modules/firmware-recovery.md` |
| Bloatware | `modules/debloat.md` |
| Surveillance au repos | `modules/idle.md` |
| Modes privilégiés (NORMAL, ADVANCED, GOD, GOD + ULTRA) | `modules/modes-privilegies.md` |
| Journal d'audit | `modules/audit.md` |

Les points marqués « à vérifier » dans ces documents n'ont pas pu être établis par le code, les tests ou les
fixtures ; ils attendent une vérification sur un appareil réel ou une décision.

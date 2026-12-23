# Module « modes privilégiés » : NORMAL, ADVANCED, GOD, GOD + ULTRA

Référence détaillée : `docs/SECURITY_MODEL.md`. Ce fichier résume le module et cite le code.

## Rôle

Les modes changent le « comment », jamais le « qui » : GOD et ULTRA élargissent les opérations permises sur
**un** appareil enrôlé `lab` ou `owned`, jamais la liste des appareils sur lesquels BernDroid peut agir.

| Niveau | Obtention | Durée |
|---|---|---|
| NORMAL | par défaut | — |
| ADVANCED | `--advanced` sur la commande (ou case du web) | la commande |
| GOD | `berndroid god on SÉRIE [--days N]`, mot de passe GOD | 1 à 7 jours (`GOD_MAX_DAYS`) |
| GOD + ULTRA | `berndroid god ultra SÉRIE --reason … [--hours N]`, mot de passe ULTRA ; active GOD au besoin | 8 h au plus (`ULTRA_MAX_HOURS`), jamais au-delà de GOD |

## Commandes CLI

`god setup`, `god ultra-setup`, `god on`, `god ultra`, `god status`, `god off`, `lock` (verrouillage
d'urgence), `god unlock`. Web : page « Modes privilégiés » (`/priv`), mêmes règles, mot de passe web insuffisant
pour activer GOD ou ULTRA.

## Fichiers sources

- `src/berndroid/levels.py` : `Level` (NORMAL 0, ADVANCED 1, GOD 2, ULTRA 3).
- `src/berndroid/session.py` : `Privileges` (mots de passe argon2id, session, blocage, verrouillage d'urgence).
- `src/berndroid/ops.py:331-338` : le niveau demandé est plafonné à ADVANCED ; GOD / ULTRA ne viennent que de
  la session, et seulement pour la série liée (`Privileges.level_for`, `session.py:157-161`).
- `src/berndroid/protections.py` : étiquettes interdites en toutes circonstances (FRP, antivol, écran de
  verrouillage, extraction sur appareil non enrôlé, interception, vol d'identifiants).
- `src/berndroid/registry.py` : registre (le « qui »), types `lab` / `owned` / `client`.
- `src/berndroid/web/auth.py`, `web/app.py:960-1000` : connexion web et page `/priv`.
- Tests : `tests/test_d2.py`, `tests/test_protections.py`, `tests/test_d5.py`.

## Dépendances

`argon2-cffi` (MIT).

## Garde-fous

| Garde-fou | Source |
|---|---|
| Mots de passe GOD et ULTRA différents ; ULTRA exige GOD configuré | `session.py:118-141` |
| GOD seulement sur `lab` / `owned`, enrôlé, non expiré, identité inchangée ; limité à la fin d'enrôlement | `session.py:164-184` |
| ULTRA exige une session GOD active et un motif écrit (`MIN_REASON` caractères) | `session.py:186-204` |
| 5 erreurs de mot de passe : blocage 1 h et fin de session | `session.py:30-31`, `88-96` |
| Verrouillage d'urgence : coupe GOD et ULTRA, levée par le mot de passe GOD | `session.py:213-228` |
| Appareil retiré du registre : session privilégiée terminée | `cli.py:179` |
| Protections B-7 non désactivables : une opération étiquetée ne peut pas figurer au registre | `protections.py`, `ops.py:296` |
| Fichiers `secrets.json`, `session.json` en 0600 | `session.py:43-50` |
| Chaque activation, refus et fin est audité (`priv_*`, `god_on`, `ultra_on`, `emergency_lock`…) | `session.py` |

## État

**Implémenté** et validé (D2, 2026-12-10, moto g84).

## Limites

- Un utilisateur local peut modifier les fichiers d'état : les verrous protègent contre l'erreur, pas contre
  le propriétaire du poste (`session.py:10-11`).
- **À vérifier** : la copie de travail non commitée de `session.py` passe `MIN_PASSWORD` de 12 à 6 et
  `MIN_REASON` de 10 à 8 caractères par rapport au dernier commit ; ce document décrit le code sans figer ces
  valeurs.

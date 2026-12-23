# Module « idle » : surveillance au repos

## Rôle

Répondre à « que fait le téléphone quand personne ne s'en sert ? » : deux relevés en lecture seule, avant et
après une période débranchée écran éteint, puis la différence par app : données réseau en arrière-plan,
réveils par alarme, tâches de fond, wakelocks, CPU, services de premier plan.

## Commandes CLI

| Commande | Effet |
|---|---|
| `berndroid idle start SÉRIE` | premier relevé (téléphone branché) |
| `berndroid idle stop SÉRIE [--top N] [--all] [--json]` | second relevé et différence (25 apps par défaut ; `--all` : uids système compris) |

Le résultat peut être attaché à la collecte anti-virus (`idle.attach`).

## Fichiers sources

- `src/berndroid/idle.py` : `snapshot`, `start`, `stop`, `diff`, `latest`, `attach` ; relevés dans
  `<état>/idle/<série>/`.
- `src/berndroid/engines/idle.py` : analyse de `dumpsys batterystats -c` (format checkin **sans** `--checkin`,
  qui peut effacer le fichier de checkin du téléphone), `dumpsys netstats detail`, `dumpsys deviceidle`.
- `src/berndroid/ops.py:153-158` : `adb.idle_batterystats`, `adb.idle_netstats`, `adb.idle_deviceidle`.
- Tests : `tests/test_idle.py` ; fixtures réelles du OnePlus IV2201 (`tests/fixtures/idle/`).

## Dépendances

`adb`. Aucune dépendance Python externe.

## Opérations destructives et garde-fous

Aucune : trois lectures de niveau NORMAL, permises sur `client` (`tests/test_idle.py:116`). Les noms de compte
(adresses e-mail) sont masqués avant écriture (`idle.py:11`).

## État

**Implémenté**, validé sur appareil réel (OnePlus IV2201 et moto g55, d'après les fixtures et le journal).

## Limites

- Branché en USB, le téléphone se charge et n'entre pas en Doze : seule la période débranchée compte
  (`idle.py:9`) ; le rapport signale une période restée branchée.
- Sans root, on voit combien chaque app envoie, pas vers où (`idle.py:10`).
- Remise à zéro de batterystats ou redémarrage entre les relevés : détectés et notés, la différence repart
  alors de zéro (`idle.py:107-113`).

# Module « audit » : journal chaîné

## Rôle

Garder une trace de chaque opération lancée, de chaque refus et de chaque changement de privilège, dans un
journal JSONL dont chaque ligne porte le hachage SHA-256 de la précédente : toute ligne modifiée casse la chaîne.

## Commandes CLI

| Commande | Effet |
|---|---|
| `berndroid audit-verify` | vérifie la chaîne entière ; donne la ligne de la première rupture |

## Emplacement

`$BERNDROID_STATE/audit.jsonl`, sinon `$XDG_STATE_HOME/berndroid/audit.jsonl`, sinon
`~/.local/state/berndroid/audit.jsonl` (`audit.py:1-8`, `state_dir`).

## Format d'une ligne

`{"ts", "event", "data", "prev", "hash"}` ; `hash = SHA-256(prev + JSON canonique de {ts, event, data, prev})`
(`audit.py:24-26`, `45-53`). Première ligne : `prev` = valeur `GENESIS`.

Événements principaux : `op` (opération lancée : nom, série, niveau, `modifies_state`, code de retour, durée,
paramètres sans contenu), `refused` (raison), `priv_*`, `god_on`, `ultra_on`, `emergency_lock`, `web_action`,
`web_priv`, `flash_start` / `flash_failed` / `flash_done`, `factory_reset_recovery`, `bernscan*`. Origine notée
par `actor` (`via: web` et l'utilisateur).

## Fichiers sources

- `src/berndroid/audit.py` : `state_dir`, `AuditLog.append`, `AuditLog.verify`.
- Appels : `ops.py:486-488` (`_audit`), `session.py`, `firmware.py`, `web/app.py`.
- Tests : vérification de chaîne dans `tests/test_d2.py` et suivants (dossier d'état temporaire).

## Dépendances

Bibliothèque standard Python (`hashlib`, `json`).

## Ce qui n'est jamais écrit

Contenu des fichiers, sortie du shell libre (seulement le nombre de lignes et son SHA-256, `ops.py:456-459`),
mots de passe, clé MalwareBazaar, noms de comptes Google (seulement leur nombre).

## Opérations destructives

Aucune : le journal n'est qu'ajouté. Ne jamais le modifier à la main ; pour un essai de rupture, utiliser une
copie dans un dossier `BERNDROID_STATE` d'essai.

## État

**Implémenté** depuis D1 ; chaîne vérifiée lors des validations réelles (D3).

## Limites

- Pas d'ancrage externe : un journal entièrement réécrit avec une chaîne recalculée ne serait pas détecté
  (déduit du code, **à vérifier** si ce besoin existe).
- Chaque ajout relit tout le fichier pour trouver le dernier hachage (`audit.py:35-43`) : le coût croît avec la
  taille du journal (non mesuré, **à vérifier**).
- Le journal contient les numéros de série en clair : ne pas le partager sans masquage.

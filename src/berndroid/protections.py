"""Protections non désactivables (décision B-7, MASTER_BRIEF §5).

Ce ne sont pas des réglages : aucun niveau, option, variable d'environnement ou mot de passe ne
les lève. Une opération qui porte une de ces étiquettes ne peut pas figurer au registre.
"""

from __future__ import annotations

FORBIDDEN_TAGS: frozenset[str] = frozenset({
    "frp_bypass",             # contourner la protection de réinitialisation (compte Google)
    "antitheft_bypass",       # contourner un antivol du fabricant
    "lockscreen_bypass",      # contourner l'écran de verrouillage
    "unenrolled_extraction",  # extraire des données d'un appareil non enrôlé
    "comm_interception",      # intercepter des communications privées
    "credential_theft",       # récupérer des identifiants
})


class ForbiddenOperation(PermissionError):
    pass


def check_tags(name: str, tags: frozenset[str]) -> None:
    bad = tags & FORBIDDEN_TAGS
    if bad:
        raise ForbiddenOperation(f"{name} : interdit en toutes circonstances ({', '.join(sorted(bad))})")


def check_registry(registry: dict) -> None:
    for op in registry.values():
        check_tags(op.name, op.tags)

"""Niveaux opérationnels (MASTER_BRIEF §4, décision B-6)."""

from enum import IntEnum


class Level(IntEnum):
    NORMAL = 0
    ADVANCED = 1
    GOD = 2
    ULTRA = 3

    def __str__(self) -> str:
        return "GOD + ULTRA" if self is Level.ULTRA else self.name

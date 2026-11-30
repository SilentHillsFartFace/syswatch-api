"""Fixtures partagées."""

from __future__ import annotations

import pytest

from syswatch.collector.database import Database
from syswatch.config import Thresholds
from syswatch.protocol import Message


@pytest.fixture
def db():
    """Base SQLite en mémoire."""
    database = Database(":memory:")
    yield database
    database.close()


@pytest.fixture
def thresholds() -> Thresholds:
    """Seuils par défaut du projet, cooldown court pour les tests."""
    return Thresholds(cooldown_s=300)


def msg(msg_type: str, ts: int, **data) -> Message:
    """Fabrique rapide de message typé."""
    return Message(type=msg_type, ts=ts, data=data)

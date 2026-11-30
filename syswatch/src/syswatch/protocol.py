"""Protocole agent -> collecteur : enveloppe JSON et types de messages.

Format d'un lot (POST /ingest)::

    {"hostname": "PC01", "sent_at": 1700000000,
     "messages": [{"type": "host_metrics", "ts": 1700000000, "data": {...}}, ...]}
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

HOST_METRICS = "host_metrics"
DISK_PARTITIONS = "disk_partitions"
PROCESS_METRICS = "process_metrics"
SERVICE_HEALTH = "service_health"

MESSAGE_TYPES = frozenset({HOST_METRICS, DISK_PARTITIONS, PROCESS_METRICS, SERVICE_HEALTH})
MAX_HOSTNAME_LEN = 128


class ProtocolError(ValueError):
    """Lot mal formé (rejeté en bloc avec un code HTTP 400)."""


@dataclass(frozen=True)
class Message:
    """Un message de mesure typé."""

    type: str
    ts: int
    data: dict[str, Any]


@dataclass(frozen=True)
class Batch:
    """Un lot de messages émis par un agent."""

    hostname: str
    messages: list[dict[str, Any]]


def make_message(msg_type: str, data: dict[str, Any], ts: float | None = None) -> dict[str, Any]:
    """Construit un message prêt à être sérialisé.

    Args:
        msg_type: Un des types de ``MESSAGE_TYPES``.
        data: Charge utile.
        ts: Horodatage epoch (secondes) ; heure courante par défaut.

    Returns:
        Le message sous forme de dictionnaire JSON-compatible.
    """
    if msg_type not in MESSAGE_TYPES:
        raise ValueError(f"Type de message inconnu : {msg_type}")
    return {"type": msg_type, "ts": int(time.time() if ts is None else ts), "data": data}


def build_batch(hostname: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Enveloppe des messages dans un lot."""
    return {"hostname": hostname, "sent_at": int(time.time()), "messages": messages}


def parse_batch(payload: Any) -> Batch:
    """Valide l'enveloppe d'un lot reçu.

    Args:
        payload: Objet JSON décodé.

    Returns:
        Le lot validé (les messages individuels sont validés plus tard un par un).

    Raises:
        ProtocolError: Si l'enveloppe est invalide.
    """
    if not isinstance(payload, dict):
        raise ProtocolError("Le corps doit être un objet JSON")
    hostname = payload.get("hostname")
    if not isinstance(hostname, str) or not hostname.strip():
        raise ProtocolError("'hostname' manquant ou invalide")
    if len(hostname) > MAX_HOSTNAME_LEN:
        raise ProtocolError("'hostname' trop long")
    messages = payload.get("messages")
    if not isinstance(messages, list):
        raise ProtocolError("'messages' doit être une liste")
    return Batch(hostname=hostname.strip(), messages=messages)


def parse_message(raw: Any, now: float | None = None) -> Message:
    """Valide un message individuel.

    Args:
        raw: Élément de ``messages``.
        now: Heure de référence si ``ts`` est absent (défaut : heure courante).

    Returns:
        Le message typé.

    Raises:
        ProtocolError: Si le type est inconnu ou la charge utile invalide.
    """
    if not isinstance(raw, dict):
        raise ProtocolError("message : objet attendu")
    msg_type = raw.get("type")
    if msg_type not in MESSAGE_TYPES:
        raise ProtocolError(f"message : type inconnu {msg_type!r}")
    data = raw.get("data")
    if not isinstance(data, dict):
        raise ProtocolError("message : 'data' doit être un objet")
    ts = raw.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or ts <= 0:
        ts = time.time() if now is None else now
    return Message(type=msg_type, ts=int(ts), data=data)

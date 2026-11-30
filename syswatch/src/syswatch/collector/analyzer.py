"""Analyse des mesures : seuils CPU/RAM/disque/SSL, fuites mémoire, services en panne.

L'analyseur est volontairement indépendant de SQLite et du réseau : il reçoit
des messages, renvoie des ``Incident`` et se teste donc sans infrastructure.
"""

from __future__ import annotations

import logging
from collections import deque
from collections.abc import Sequence

from syswatch.collector.database import Incident
from syswatch.config import Thresholds
from syswatch.protocol import (
    DISK_PARTITIONS,
    HOST_METRICS,
    PROCESS_METRICS,
    SERVICE_HEALTH,
    Message,
)

logger = logging.getLogger(__name__)

WARNING = "WARNING"
CRITICAL = "CRITICAL"
_RANK = {WARNING: 1, CRITICAL: 2}


def is_leaking(samples: Sequence[float], min_growth_mb: float) -> bool:
    """Détecte une croissance monotone de la mémoire résidente.

    Critères : relevés non décroissants, croissance totale d'au moins
    ``min_growth_mb`` et augmentation effective sur au moins la moitié des pas
    (écarte un simple palier unique suivi d'un plateau).

    Args:
        samples: RSS en Mo, du plus ancien au plus récent.
        min_growth_mb: Croissance minimale sur la fenêtre.
    """
    values = list(samples)  # accepte aussi un deque (pas de slicing natif)
    if len(values) < 2:
        return False
    steps = [b - a for a, b in zip(values, values[1:], strict=False)]
    if any(step < 0 for step in steps):
        return False
    rising = sum(1 for step in steps if step > 0)
    return values[-1] - values[0] >= min_growth_mb and rising >= len(steps) / 2


class Analyzer:
    """Évalue les seuils et applique un anti-répétition (cooldown) par incident."""

    def __init__(self, thresholds: Thresholds) -> None:
        self._thr = thresholds
        self._last_emitted: dict[tuple[str, str, str], tuple[float, int]] = {}
        self._rss_history: dict[tuple[str, int, str], deque[float]] = {}

    def analyze(self, hostname: str, msg: Message) -> list[Incident]:
        """Analyse un message et retourne les incidents à journaliser."""
        handlers = {
            HOST_METRICS: self._host,
            DISK_PARTITIONS: self._disks,
            PROCESS_METRICS: self._processes,
            SERVICE_HEALTH: self._service,
        }
        handler = handlers.get(msg.type)
        return handler(hostname, msg) if handler else []

    # -- règles -------------------------------------------------------------------------------

    def _host(self, host: str, msg: Message) -> list[Incident]:
        thr = self._thr
        out: list[Incident] = []
        for key, label, warn, crit in (
            ("cpu_pct", "CPU", thr.cpu_pct, thr.cpu_critical_pct),
            ("ram_pct", "RAM", thr.ram_pct, thr.ram_critical_pct),
        ):
            value = msg.data.get(key)
            if isinstance(value, (int, float)):
                out += self._high(host, msg.ts, label.lower(), label, value, warn, crit, "%")
        return out

    def _disks(self, host: str, msg: Message) -> list[Incident]:
        out: list[Incident] = []
        items = msg.data.get("items")
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            usage, mount = item.get("usage_pct"), item.get("mountpoint")
            if isinstance(usage, (int, float)) and isinstance(mount, str):
                out += self._high(
                    host, msg.ts, "disk", mount, usage, self._thr.disk_pct,
                    self._thr.disk_critical_pct, "%",
                )  # fmt: skip
        return out

    def _service(self, host: str, msg: Message) -> list[Incident]:
        data, thr = msg.data, self._thr
        name = str(data.get("service_name", "?"))
        out: list[Incident] = []
        if data.get("is_healthy") in (False, 0):
            reason = data.get("error_msg") or "échec de la sonde"
            incident = self._emit(
                host, msg.ts, "service_down", name, CRITICAL, 0, 1,
                f"Service '{name}' indisponible : {reason}",
            )  # fmt: skip
            out += [incident] if incident else []
        days = data.get("ssl_days_left")
        if isinstance(days, (int, float)) and not isinstance(days, bool):
            severity = (
                CRITICAL if days <= thr.ssl_critical_days
                else WARNING if days <= thr.ssl_days else None
            )  # fmt: skip
            if severity:
                limit = thr.ssl_critical_days if severity == CRITICAL else thr.ssl_days
                incident = self._emit(
                    host, msg.ts, "ssl_expiry", name, severity, days, limit,
                    f"Certificat SSL de '{name}' : {days:g} jour(s) restant(s) (seuil {limit:g})",
                )  # fmt: skip
                out += [incident] if incident else []
        return out

    def _processes(self, host: str, msg: Message) -> list[Incident]:
        thr = self._thr
        items = msg.data.get("items")
        if not isinstance(items, list):
            return []
        current: set[tuple[str, int, str]] = set()
        out: list[Incident] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            pid, name, rss = item.get("pid"), item.get("name"), item.get("rss_mb")
            if not (isinstance(pid, int) and isinstance(name, str)):
                continue
            key = (host, pid, name)
            current.add(key)
            if not isinstance(rss, (int, float)):
                continue
            history = self._rss_history.setdefault(key, deque(maxlen=max(2, thr.leak_samples)))
            history.append(float(rss))
            if len(history) == history.maxlen and is_leaking(history, thr.leak_min_growth_mb):
                growth = history[-1] - history[0]
                incident = self._emit(
                    host, msg.ts, "memory_leak", f"{name} (PID {pid})", WARNING,
                    round(history[-1], 1), thr.leak_min_growth_mb,
                    f"Fuite mémoire probable : {name} (PID {pid}) a gagné {growth:.1f} Mo "
                    f"sur {len(history)} relevés consécutifs (RSS : {history[-1]:.1f} Mo)",
                )  # fmt: skip
                if incident:
                    out.append(incident)
                    history.clear()  # une nouvelle fenêtre complète est requise pour ré-alerter
        # Processus disparus de ce relevé : historique obsolète (PID recyclable).
        for key in [k for k in self._rss_history if k[0] == host and k not in current]:
            del self._rss_history[key]
        return out

    # -- utilitaires --------------------------------------------------------------------------

    def _high(
        self, host: str, ts: int, category: str, resource: str, value: float,
        warn: float, crit: float, unit: str,
    ) -> list[Incident]:  # fmt: skip
        severity = CRITICAL if value >= crit else WARNING if value >= warn else None
        if severity is None:
            return []
        limit = crit if severity == CRITICAL else warn
        label = {"cpu": "CPU", "ram": "RAM", "disk": "Disque"}.get(category, category)
        incident = self._emit(
            host, ts, category, resource, severity, value, limit,
            f"{label} {resource if category == 'disk' else ''} à {value:g}{unit} "
            f"(seuil {severity} : {limit:g}{unit})".replace("  ", " "),
        )  # fmt: skip
        return [incident] if incident else []

    def _emit(
        self, host: str, ts: int, category: str, resource: str, severity: str,
        value: float | None, threshold: float | None, description: str,
    ) -> Incident | None:  # fmt: skip
        """Crée l'incident sauf si le même est déjà signalé dans la fenêtre de cooldown.

        Une aggravation (WARNING -> CRITICAL) traverse toujours le cooldown.
        """
        key = (host, category, resource)
        rank = _RANK[severity]
        last = self._last_emitted.get(key)
        if last and ts - last[0] < self._thr.cooldown_s and rank <= last[1]:
            return None
        self._last_emitted[key] = (ts, rank)
        logger.warning("Incident %s/%s sur %s : %s", category, severity, host, description)
        return Incident(ts, host, category, severity, resource, value, threshold, description)

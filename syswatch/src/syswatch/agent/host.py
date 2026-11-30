"""Collecte des métriques de l'hôte avec psutil (CPU, mémoire, disques, I/O)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import psutil

logger = logging.getLogger(__name__)

MIB = 1024 * 1024
GIB = 1024**3


@dataclass(frozen=True)
class DiskCounters:
    """Compteurs cumulés d'E/S disque à un instant donné."""

    read_bytes: int
    write_bytes: int
    read_count: int
    write_count: int
    at: float


def compute_io_rates(prev: DiskCounters | None, curr: DiskCounters) -> dict[str, float | None]:
    """Transforme deux relevés de compteurs cumulés en débits et IOPS.

    Un compteur qui diminue (reset, redémarrage du pilote) produit ``None``
    pour la mesure concernée plutôt qu'un débit négatif absurde.

    Args:
        prev: Relevé précédent (``None`` au premier cycle).
        curr: Relevé courant.

    Returns:
        Débits en Mo/s et IOPS (``None`` si non calculables).
    """
    empty: dict[str, float | None] = {
        "disk_read_mb_s": None,
        "disk_write_mb_s": None,
        "disk_read_iops": None,
        "disk_write_iops": None,
    }
    if prev is None:
        return empty
    dt = curr.at - prev.at
    if dt <= 0:
        return empty

    def rate(new: int, old: int, divisor: float = 1.0) -> float | None:
        delta = new - old
        return None if delta < 0 else round(delta / divisor / dt, 3)

    return {
        "disk_read_mb_s": rate(curr.read_bytes, prev.read_bytes, MIB),
        "disk_write_mb_s": rate(curr.write_bytes, prev.write_bytes, MIB),
        "disk_read_iops": rate(curr.read_count, prev.read_count),
        "disk_write_iops": rate(curr.write_count, prev.write_count),
    }


def read_load_average() -> tuple[float | None, float | None, float | None]:
    """Load Average 1/5/15 min, avec repli propre si indisponible.

    Sous Windows, psutil l'émule (valeurs à 0 durant les premières secondes) ;
    si la plateforme ne le supporte pas, on renvoie ``None`` (NULL en base).
    """
    try:
        one, five, fifteen = psutil.getloadavg()
    except (AttributeError, OSError):
        return None, None, None
    return round(one, 2), round(five, 2), round(fifteen, 2)


def _round(value: float | None, digits: int = 2) -> float | None:
    return None if value is None else round(value, digits)


class HostCollector:
    """Collecteur de métriques hôte conservant l'état entre deux cycles."""

    def __init__(self) -> None:
        self._prev_io: DiskCounters | None = None
        # Amorçage : le premier appel de psutil renvoie une valeur sans signification.
        psutil.cpu_percent(interval=None)
        psutil.cpu_percent(interval=None, percpu=True)
        psutil.cpu_times_percent(interval=None)

    def collect_host(self, now: float) -> dict[str, Any]:
        """Collecte CPU, mémoire, swap et I/O disque.

        Args:
            now: Horodatage monotone ou epoch du relevé (sert au calcul des débits).

        Returns:
            Dictionnaire aligné sur les colonnes de ``host_metrics``.
        """
        times = psutil.cpu_times_percent(interval=None)
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        cached = getattr(mem, "cached", None)
        buffers = getattr(mem, "buffers", None)
        cache_mb = None if cached is None else (cached + (buffers or 0)) / MIB
        load1, load5, load15 = read_load_average()
        data: dict[str, Any] = {
            "cpu_pct": _round(psutil.cpu_percent(interval=None), 1),
            "cpu_per_core": [round(v, 1) for v in psutil.cpu_percent(interval=None, percpu=True)],
            "cpu_user_pct": _round(getattr(times, "user", None), 1),
            "cpu_system_pct": _round(getattr(times, "system", None), 1),
            "cpu_iowait_pct": _round(getattr(times, "iowait", None), 1),  # absent sous Windows
            "load_1m": load1,
            "load_5m": load5,
            "load_15m": load15,
            "ram_total_mb": round(mem.total / MIB, 1),
            "ram_used_mb": round(mem.used / MIB, 1),
            "ram_available_mb": round(mem.available / MIB, 1),
            "ram_cache_mb": _round(cache_mb, 1),
            "ram_pct": mem.percent,
            "swap_used_mb": round(swap.used / MIB, 1),
            "swap_pct": swap.percent,
        }
        data.update(self._collect_io(now))
        return data

    def _collect_io(self, now: float) -> dict[str, float | None]:
        try:
            counters = psutil.disk_io_counters()
        except (OSError, RuntimeError) as exc:
            logger.warning("Compteurs d'E/S disque indisponibles : %s", exc)
            counters = None
        if counters is None:
            return compute_io_rates(None, DiskCounters(0, 0, 0, 0, now))
        curr = DiskCounters(
            counters.read_bytes,
            counters.write_bytes,
            counters.read_count,
            counters.write_count,
            now,
        )
        rates = compute_io_rates(self._prev_io, curr)
        self._prev_io = curr
        return rates

    @staticmethod
    def collect_partitions() -> list[dict[str, Any]]:
        """Taux d'occupation des partitions montées.

        Les lecteurs inaccessibles (CD vide, lecteur réseau déconnecté, accès
        refusé) sont ignorés sans interrompre la collecte.

        Returns:
            Une entrée par partition (``mountpoint``, ``total_gb``, ``used_gb``,
            ``usage_pct``).
        """
        result: list[dict[str, Any]] = []
        try:
            partitions = psutil.disk_partitions(all=False)
        except OSError as exc:
            logger.warning("Liste des partitions indisponible : %s", exc)
            return result
        for part in partitions:
            if "cdrom" in part.opts or not part.fstype:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError as exc:
                logger.debug("Partition %s ignorée : %s", part.mountpoint, exc)
                continue
            result.append(
                {
                    "mountpoint": part.mountpoint,
                    "total_gb": round(usage.total / GIB, 2),
                    "used_gb": round(usage.used / GIB, 2),
                    "usage_pct": usage.percent,
                }
            )
        return result

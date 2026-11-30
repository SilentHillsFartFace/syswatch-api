"""Profilage des processus : liste surveillée (regex) et top N CPU / RAM."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import psutil

logger = logging.getLogger(__name__)

MIB = 1024 * 1024


@dataclass(frozen=True)
class ProcSnapshot:
    """Relevé instantané d'un processus."""

    pid: int
    name: str
    status: str | None
    cpu_pct: float | None
    rss_mb: float | None
    num_threads: int | None
    open_files: int | None


def compile_patterns(patterns: Iterable[str]) -> list[re.Pattern[str]]:
    """Compile les expressions régulières (insensibles à la casse).

    Les expressions invalides sont ignorées avec un avertissement.
    """
    compiled: list[re.Pattern[str]] = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern, re.IGNORECASE))
        except re.error as exc:
            logger.warning("Expression régulière de processus invalide %r : %s", pattern, exc)
    return compiled


def select_processes(
    snapshots: list[ProcSnapshot], patterns: list[re.Pattern[str]], top_n: int
) -> list[tuple[ProcSnapshot, str]]:
    """Sélectionne processus surveillés et top N, sans doublon de PID.

    Args:
        snapshots: Tous les processus relevés.
        patterns: Expressions appliquées au nom du processus.
        top_n: Taille des classements CPU et RAM.

    Returns:
        Couples (processus, étiquette de source) où la source combine
        ``watched``, ``top_cpu`` et ``top_ram`` séparés par des virgules.
    """
    sources: dict[int, set[str]] = {}
    by_pid = {snap.pid: snap for snap in snapshots}
    for snap in snapshots:
        if any(p.search(snap.name) for p in patterns):
            sources.setdefault(snap.pid, set()).add("watched")
    if top_n > 0:
        ranked_cpu = sorted(snapshots, key=lambda s: s.cpu_pct or 0.0, reverse=True)[:top_n]
        ranked_ram = sorted(snapshots, key=lambda s: s.rss_mb or 0.0, reverse=True)[:top_n]
        for snap in ranked_cpu:
            if (snap.cpu_pct or 0.0) > 0:
                sources.setdefault(snap.pid, set()).add("top_cpu")
        for snap in ranked_ram:
            sources.setdefault(snap.pid, set()).add("top_ram")
    order = ("watched", "top_cpu", "top_ram")
    return [
        (by_pid[pid], ",".join(s for s in order if s in tags))
        for pid, tags in sorted(sources.items())
    ]


class ProcessCollector:
    """Collecte les processus ; garde les objets ``Process`` pour le calcul du CPU %."""

    def __init__(self, watched: Iterable[str], top_n: int) -> None:
        self._patterns = compile_patterns(watched)
        self._top_n = top_n
        self._cpu_count = psutil.cpu_count(logical=True) or 1
        self.snapshot_all()  # amorçage des compteurs CPU par processus

    def snapshot_all(self) -> list[ProcSnapshot]:
        """Relève tous les processus accessibles.

        Le CPU % est normalisé par le nombre de cœurs logiques (100 % = machine
        entière, comme dans le Gestionnaire des tâches). Les processus qui
        disparaissent ou refusent l'accès sont ignorés ou partiellement remplis.
        """
        snapshots: list[ProcSnapshot] = []
        for proc in psutil.process_iter():
            try:
                with proc.oneshot():
                    name = proc.name()
                    status = proc.status()
                    cpu = proc.cpu_percent(interval=None) / self._cpu_count
                    rss = proc.memory_info().rss / MIB
                    threads = proc.num_threads()
                    handles = self._open_handles(proc)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                snapshots.append(
                    ProcSnapshot(proc.pid, self._safe_name(proc), None, None, None, None, None)
                )
                continue
            snapshots.append(
                ProcSnapshot(proc.pid, name, status, round(cpu, 2), round(rss, 1), threads, handles)
            )
        return snapshots

    @staticmethod
    def _safe_name(proc: psutil.Process) -> str:
        try:
            return proc.name()
        except psutil.Error:
            return "?"

    @staticmethod
    def _open_handles(proc: psutil.Process) -> int | None:
        """Descripteurs (Unix) ou handles (Windows) ouverts ; ``None`` si inaccessible."""
        try:
            if hasattr(proc, "num_handles"):
                return proc.num_handles()
            return proc.num_fds()
        except (psutil.Error, OSError):
            return None

    def collect(self) -> list[dict[str, Any]]:
        """Retourne les processus à enregistrer (surveillés + top N)."""
        selected = select_processes(self.snapshot_all(), self._patterns, self._top_n)
        return [
            {
                "pid": snap.pid,
                "name": snap.name,
                "status": snap.status,
                "cpu_pct": snap.cpu_pct,
                "rss_mb": snap.rss_mb,
                "num_threads": snap.num_threads,
                "open_files": snap.open_files,
                "source": source,
            }
            for snap, source in selected
        ]

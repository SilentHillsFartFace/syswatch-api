"""Couche de persistance SQLite (mode WAL, index temporels, purge, SLA).

Toutes les requêtes sont paramétrées. Les noms de tables et de colonnes
interpolés dans le SQL proviennent exclusivement des constantes de ce module,
jamais des données reçues.
"""

from __future__ import annotations

import json
import logging
import math
import sqlite3
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from syswatch.protocol import (
    DISK_PARTITIONS,
    HOST_METRICS,
    PROCESS_METRICS,
    SERVICE_HEALTH,
    Message,
)

logger = logging.getLogger(__name__)

MAX_TEXT_LEN = 500

SCHEMA = """
CREATE TABLE IF NOT EXISTS host_metrics (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        INTEGER NOT NULL,           -- epoch UTC (secondes)
    hostname         TEXT    NOT NULL,
    cpu_pct          REAL,
    cpu_user_pct     REAL,
    cpu_system_pct   REAL,
    cpu_iowait_pct   REAL,                       -- NULL sous Windows
    cpu_per_core     TEXT,                       -- tableau JSON
    load_1m          REAL,
    load_5m          REAL,
    load_15m         REAL,
    ram_total_mb     REAL,
    ram_used_mb      REAL,
    ram_available_mb REAL,
    ram_cache_mb     REAL,                       -- NULL sous Windows
    ram_pct          REAL,
    swap_used_mb     REAL,
    swap_pct         REAL,
    disk_read_mb_s   REAL,
    disk_write_mb_s  REAL,
    disk_read_iops   REAL,
    disk_write_iops  REAL
);
CREATE INDEX IF NOT EXISTS idx_host_metrics_ts ON host_metrics (timestamp);
CREATE INDEX IF NOT EXISTS idx_host_metrics_host_ts ON host_metrics (hostname, timestamp);

CREATE TABLE IF NOT EXISTS disk_partitions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  INTEGER NOT NULL,
    hostname   TEXT    NOT NULL,
    mountpoint TEXT    NOT NULL,
    total_gb   REAL,
    used_gb    REAL,
    usage_pct  REAL
);
CREATE INDEX IF NOT EXISTS idx_disk_partitions_ts ON disk_partitions (timestamp);
CREATE INDEX IF NOT EXISTS idx_disk_partitions_mount_ts
    ON disk_partitions (hostname, mountpoint, timestamp);

CREATE TABLE IF NOT EXISTS process_metrics (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   INTEGER NOT NULL,
    hostname    TEXT    NOT NULL,
    pid         INTEGER NOT NULL,
    name        TEXT    NOT NULL,
    status      TEXT,
    cpu_pct     REAL,
    rss_mb      REAL,
    num_threads INTEGER,
    open_files  INTEGER,
    source      TEXT                              -- watched / top_cpu / top_ram
);
CREATE INDEX IF NOT EXISTS idx_process_metrics_ts ON process_metrics (timestamp);
CREATE INDEX IF NOT EXISTS idx_process_metrics_name_ts ON process_metrics (name, timestamp);

CREATE TABLE IF NOT EXISTS service_health (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        INTEGER NOT NULL,
    hostname         TEXT    NOT NULL,
    service_name     TEXT    NOT NULL,
    url              TEXT,
    check_type       TEXT,
    status_code      INTEGER,
    response_time_ms REAL,
    is_healthy       INTEGER NOT NULL,
    ssl_days_left    INTEGER,
    error_msg        TEXT
);
CREATE INDEX IF NOT EXISTS idx_service_health_ts ON service_health (timestamp);
CREATE INDEX IF NOT EXISTS idx_service_health_svc_ts
    ON service_health (hostname, service_name, timestamp);

CREATE TABLE IF NOT EXISTS system_incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       INTEGER NOT NULL,
    hostname        TEXT    NOT NULL,
    category        TEXT    NOT NULL,
    severity        TEXT    NOT NULL,             -- WARNING / CRITICAL
    resource_name   TEXT,
    metric_value    REAL,
    threshold_value REAL,
    description     TEXT
);
CREATE INDEX IF NOT EXISTS idx_system_incidents_ts ON system_incidents (timestamp);
CREATE INDEX IF NOT EXISTS idx_system_incidents_cat_ts ON system_incidents (category, timestamp);

CREATE TABLE IF NOT EXISTS service_sla (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp      INTEGER NOT NULL,
    hostname       TEXT    NOT NULL,
    service_name   TEXT    NOT NULL,
    window_hours   REAL    NOT NULL,
    total_checks   INTEGER NOT NULL,
    healthy_checks INTEGER NOT NULL,
    sla_pct        REAL    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_service_sla_ts ON service_sla (timestamp);
CREATE INDEX IF NOT EXISTS idx_service_sla_svc_ts
    ON service_sla (hostname, service_name, timestamp);
"""

HOST_COLUMNS = (
    "cpu_pct", "cpu_user_pct", "cpu_system_pct", "cpu_iowait_pct", "cpu_per_core",
    "load_1m", "load_5m", "load_15m", "ram_total_mb", "ram_used_mb", "ram_available_mb",
    "ram_cache_mb", "ram_pct", "swap_used_mb", "swap_pct", "disk_read_mb_s",
    "disk_write_mb_s", "disk_read_iops", "disk_write_iops",
)  # fmt: skip
DISK_COLUMNS = ("mountpoint", "total_gb", "used_gb", "usage_pct")
PROCESS_COLUMNS = (
    "pid", "name", "status", "cpu_pct", "rss_mb", "num_threads", "open_files", "source",
)  # fmt: skip
SERVICE_COLUMNS = (
    "service_name", "url", "check_type", "status_code", "response_time_ms", "is_healthy",
    "ssl_days_left", "error_msg",
)  # fmt: skip

#: Tables purgées par la rétention (toutes portent une colonne ``timestamp``).
RETENTION_TABLES = (
    "host_metrics",
    "disk_partitions",
    "process_metrics",
    "service_health",
    "system_incidents",
    "service_sla",
)


@dataclass(frozen=True)
class Incident:
    """Dépassement de seuil détecté (une ligne de ``system_incidents``)."""

    timestamp: int
    hostname: str
    category: str
    severity: str
    resource_name: str
    metric_value: float | None
    threshold_value: float | None
    description: str


def _scalar(value: Any) -> Any:
    """Normalise une valeur reçue en type SQLite sûr (``None`` si inexploitable)."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value[:MAX_TEXT_LEN]
    return None


def _row(columns: Sequence[str], data: dict[str, Any]) -> list[Any]:
    values = []
    for column in columns:
        raw = data.get(column)
        if column == "cpu_per_core" and isinstance(raw, list):
            values.append(json.dumps([_scalar(v) for v in raw[:512]]))
        else:
            values.append(_scalar(raw))
    return values


def _items(data: dict[str, Any]) -> list[dict[str, Any]]:
    items = data.get("items")
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


class Database:
    """Accès SQLite thread-safe (une connexion partagée, écritures sérialisées).

    Le mode WAL permet à Grafana de lire pendant que le collecteur écrit, sans
    erreur ``database is locked``.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        self._lock = threading.RLock()
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._path, timeout=10.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init()

    def _init(self) -> None:
        with self._lock:
            mode = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode.lower() not in ("wal", "memory"):
                logger.warning("Mode WAL non activé (mode courant : %s)", mode)
            self._conn.execute("PRAGMA synchronous=NORMAL")  # sûr en WAL, bien plus rapide
            self._conn.execute("PRAGMA busy_timeout=10000")
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        logger.info("Base SQLite prête : %s (journal_mode=%s)", self._path, mode)

    # -- écriture -----------------------------------------------------------------------------

    def _insert_many(
        self, table: str, columns: Sequence[str], rows: Iterable[Sequence[Any]]
    ) -> int:
        cols = ", ".join(columns)
        marks = ", ".join("?" for _ in columns)
        cursor = self._conn.executemany(f"INSERT INTO {table} ({cols}) VALUES ({marks})", rows)  # noqa: S608
        return cursor.rowcount

    def insert_messages(self, hostname: str, messages: Iterable[Message]) -> int:
        """Insère un lot de messages validés en une seule transaction.

        Args:
            hostname: Machine émettrice.
            messages: Messages typés.

        Returns:
            Nombre de lignes insérées.
        """
        inserted = 0
        with self._lock, self._conn:
            for msg in messages:
                if msg.type == HOST_METRICS:
                    rows = [[msg.ts, hostname, *_row(HOST_COLUMNS, msg.data)]]
                    inserted += self._insert_many(
                        "host_metrics", ("timestamp", "hostname", *HOST_COLUMNS), rows
                    )
                elif msg.type == DISK_PARTITIONS:
                    rows = [[msg.ts, hostname, *_row(DISK_COLUMNS, i)] for i in _items(msg.data)]
                    inserted += self._insert_many(
                        "disk_partitions", ("timestamp", "hostname", *DISK_COLUMNS), rows
                    )
                elif msg.type == PROCESS_METRICS:
                    rows = [[msg.ts, hostname, *_row(PROCESS_COLUMNS, i)] for i in _items(msg.data)]
                    inserted += self._insert_many(
                        "process_metrics", ("timestamp", "hostname", *PROCESS_COLUMNS), rows
                    )
                elif msg.type == SERVICE_HEALTH:
                    rows = [[msg.ts, hostname, *_row(SERVICE_COLUMNS, msg.data)]]
                    inserted += self._insert_many(
                        "service_health", ("timestamp", "hostname", *SERVICE_COLUMNS), rows
                    )
        return inserted

    def insert_incidents(self, incidents: Iterable[Incident]) -> int:
        """Enregistre des dépassements de seuils.

        Returns:
            Nombre d'incidents insérés.
        """
        columns = (
            "timestamp", "hostname", "category", "severity", "resource_name",
            "metric_value", "threshold_value", "description",
        )  # fmt: skip
        rows = [
            [i.timestamp, i.hostname, i.category, i.severity, i.resource_name[:MAX_TEXT_LEN],
             i.metric_value, i.threshold_value, i.description[:MAX_TEXT_LEN]]
            for i in incidents
        ]  # fmt: skip
        if not rows:
            return 0
        with self._lock, self._conn:
            return self._insert_many("system_incidents", columns, rows)

    # -- maintenance --------------------------------------------------------------------------

    def purge(self, older_than_ts: float) -> dict[str, int]:
        """Supprime les données antérieures à ``older_than_ts``.

        Args:
            older_than_ts: Seuil epoch (secondes) ; tout ce qui est plus ancien est supprimé.

        Returns:
            Nombre de lignes supprimées par table.
        """
        deleted: dict[str, int] = {}
        with self._lock:
            for table in RETENTION_TABLES:
                with self._conn:
                    cursor = self._conn.execute(
                        f"DELETE FROM {table} WHERE timestamp < ?",  # noqa: S608
                        (int(older_than_ts),),
                    )
                deleted[table] = cursor.rowcount
            if self._path != ":memory:":
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        return deleted

    def compute_sla(self, now: float | None = None, window_hours: float = 24) -> int:
        """Calcule le taux de disponibilité par service sur la fenêtre glissante.

        ``SLA % = 100 x sondes réussies / sondes totales`` ; un point par service
        est ajouté à ``service_sla`` (historique exploitable dans Grafana).

        Args:
            now: Heure de calcul epoch (défaut : maintenant).
            window_hours: Taille de la fenêtre glissante en heures.

        Returns:
            Nombre de lignes ajoutées.
        """
        now_ts = int(time.time() if now is None else now)
        since = now_ts - int(window_hours * 3600)
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO service_sla (timestamp, hostname, service_name, window_hours,
                                         total_checks, healthy_checks, sla_pct)
                SELECT ?, hostname, service_name, ?, COUNT(*), SUM(is_healthy),
                       ROUND(100.0 * SUM(is_healthy) / COUNT(*), 3)
                FROM service_health
                WHERE timestamp >= ?
                GROUP BY hostname, service_name
                """,
                (now_ts, window_hours, since),
            )
        return cursor.rowcount

    # -- lecture ------------------------------------------------------------------------------

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        """Exécute une requête de lecture paramétrée (tests, diagnostic)."""
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        """Ferme la connexion (checkpoint WAL implicite à la fermeture)."""
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                logger.exception("Erreur à la fermeture de la base")
        logger.info("Base SQLite fermée")

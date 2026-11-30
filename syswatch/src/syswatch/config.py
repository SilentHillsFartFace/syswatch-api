"""Chargement et validation de la configuration (config.yaml).

Un seul fichier configure l'agent et le collecteur. Les chemins relatifs sont
résolus par rapport au fichier de configuration, et le jeton d'API peut être
surchargé par la variable d'environnement ``SYSWATCH_API_TOKEN``.
"""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

TOKEN_ENV_VAR = "SYSWATCH_API_TOKEN"
DEFAULT_TOKEN = "change-me"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ConfigError(ValueError):
    """Configuration absente, illisible ou invalide."""


@dataclass(frozen=True)
class LoggingConfig:
    """Paramètres de journalisation."""

    level: str = "INFO"
    file: str = "logs/app-{component}.log"
    max_bytes: int = 1_048_576
    backup_count: int = 5


@dataclass(frozen=True)
class ServiceConfig:
    """Un service applicatif à surveiller (sonde HTTP ou TCP)."""

    name: str
    type: str
    url: str
    expected_status: int = 200
    timeout_s: float = 5.0
    json_key: str | None = None
    json_expected: str | None = None
    verify_ssl: bool = True


@dataclass(frozen=True)
class ProcessConfig:
    """Processus surveillés (expressions régulières) et taille du top N."""

    watched: tuple[str, ...] = ()
    top_n: int = 5


@dataclass(frozen=True)
class AgentConfig:
    """Paramètres de l'agent."""

    hostname: str
    collector_url: str
    api_token: str
    send_timeout_s: float = 5.0
    send_interval_s: float = 2.0
    batch_size: int = 200
    buffer_max_messages: int = 5000
    host_interval_s: float = 5.0
    process_interval_s: float = 5.0
    health_interval_s: float = 30.0
    processes: ProcessConfig = field(default_factory=ProcessConfig)
    services: tuple[ServiceConfig, ...] = ()


@dataclass(frozen=True)
class CollectorConfig:
    """Paramètres du collecteur."""

    host: str
    port: int
    api_token: str
    db_path: Path
    max_body_bytes: int = 5_242_880
    retention_days: float = 7
    purge_interval_s: float = 3600
    sla_interval_s: float = 60
    sla_window_hours: float = 24


@dataclass(frozen=True)
class Thresholds:
    """Seuils d'alerte (WARNING / CRITICAL)."""

    cpu_pct: float = 90
    cpu_critical_pct: float = 98
    ram_pct: float = 90
    ram_critical_pct: float = 98
    disk_pct: float = 85
    disk_critical_pct: float = 95
    ssl_days: float = 15
    ssl_critical_days: float = 5
    leak_samples: int = 10
    leak_min_growth_mb: float = 5
    cooldown_s: float = 300


@dataclass(frozen=True)
class Config:
    """Configuration complète."""

    logging: LoggingConfig
    agent: AgentConfig
    collector: CollectorConfig
    thresholds: Thresholds
    base_dir: Path


def _section(raw: dict[str, Any], name: str) -> dict[str, Any]:
    value = raw.get(name) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"La section '{name}' doit être un dictionnaire")
    return value


def _positive(value: float, name: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
        raise ConfigError(f"'{name}' doit être un nombre strictement positif (reçu : {value!r})")
    return value


def _parse_service(raw: Any) -> ServiceConfig:
    if not isinstance(raw, dict):
        raise ConfigError("Chaque service doit être un dictionnaire")
    try:
        name, svc_type, url = str(raw["name"]), str(raw["type"]).lower(), str(raw["url"])
    except KeyError as exc:
        raise ConfigError(f"Service incomplet, clé manquante : {exc}") from exc
    if svc_type not in ("http", "tcp"):
        raise ConfigError(f"Service '{name}' : type '{svc_type}' inconnu (http ou tcp)")
    json_expected = raw.get("json_expected")
    return ServiceConfig(
        name=name,
        type=svc_type,
        url=url,
        expected_status=int(raw.get("expected_status", 200)),
        timeout_s=float(_positive(raw.get("timeout_s", 5), f"services.{name}.timeout_s")),
        json_key=raw.get("json_key"),
        json_expected=None if json_expected is None else str(json_expected),
        verify_ssl=bool(raw.get("verify_ssl", True)),
    )


def _parse_agent(raw: dict[str, Any], token_override: str | None) -> AgentConfig:
    procs = _section(raw, "processes")
    services = tuple(_parse_service(s) for s in raw.get("services") or [])
    names = [s.name for s in services]
    if len(names) != len(set(names)):
        raise ConfigError("Les noms de services doivent être uniques")
    return AgentConfig(
        hostname=str(raw.get("hostname") or socket.gethostname()),
        collector_url=str(raw.get("collector_url", "http://127.0.0.1:8765/ingest")),
        api_token=token_override or str(raw.get("api_token", DEFAULT_TOKEN)),
        send_timeout_s=float(_positive(raw.get("send_timeout_s", 5), "agent.send_timeout_s")),
        send_interval_s=float(_positive(raw.get("send_interval_s", 2), "agent.send_interval_s")),
        batch_size=int(_positive(raw.get("batch_size", 200), "agent.batch_size")),
        buffer_max_messages=int(
            _positive(raw.get("buffer_max_messages", 5000), "agent.buffer_max_messages")
        ),
        host_interval_s=float(_positive(raw.get("host_interval_s", 5), "agent.host_interval_s")),
        process_interval_s=float(
            _positive(raw.get("process_interval_s", 5), "agent.process_interval_s")
        ),
        health_interval_s=float(
            _positive(raw.get("health_interval_s", 30), "agent.health_interval_s")
        ),
        processes=ProcessConfig(
            watched=tuple(str(p) for p in procs.get("watched") or []),
            top_n=int(procs.get("top_n", 5)),
        ),
        services=services,
    )


def _parse_collector(
    raw: dict[str, Any], base_dir: Path, token_override: str | None
) -> CollectorConfig:
    db_path = Path(str(raw.get("db_path", "data/syswatch.db")))
    if str(db_path) != ":memory:" and not db_path.is_absolute():
        db_path = (base_dir / db_path).resolve()
    cfg = CollectorConfig(
        host=str(raw.get("host", "127.0.0.1")),
        port=int(raw.get("port", 8765)),
        api_token=token_override or str(raw.get("api_token", DEFAULT_TOKEN)),
        db_path=db_path,
        max_body_bytes=int(_positive(raw.get("max_body_bytes", 5_242_880), "max_body_bytes")),
        retention_days=_positive(raw.get("retention_days", 7), "collector.retention_days"),
        purge_interval_s=_positive(raw.get("purge_interval_s", 3600), "purge_interval_s"),
        sla_interval_s=_positive(raw.get("sla_interval_s", 60), "collector.sla_interval_s"),
        sla_window_hours=_positive(raw.get("sla_window_hours", 24), "sla_window_hours"),
    )
    if not 0 <= cfg.port <= 65535:
        raise ConfigError(f"Port invalide : {cfg.port}")
    if cfg.host not in LOOPBACK_HOSTS and cfg.api_token == DEFAULT_TOKEN:
        raise ConfigError(
            "Le collecteur écoute sur une interface non locale avec le jeton par défaut : "
            f"définissez un vrai jeton (config.yaml ou variable {TOKEN_ENV_VAR})"
        )
    return cfg


def load_config(path: str | os.PathLike[str]) -> Config:
    """Charge et valide le fichier de configuration.

    Args:
        path: Chemin du fichier YAML.

    Returns:
        La configuration typée.

    Raises:
        ConfigError: Si le fichier est absent, mal formé ou invalide.
    """
    config_path = Path(path).resolve()
    try:
        with config_path.open(encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except OSError as exc:
        raise ConfigError(f"Impossible de lire {config_path} : {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"YAML invalide dans {config_path} : {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("La racine du fichier de configuration doit être un dictionnaire")

    base_dir = config_path.parent
    token_override = os.environ.get(TOKEN_ENV_VAR) or None
    log_raw = _section(raw, "logging")
    defaults = LoggingConfig()
    thr_raw = _section(raw, "thresholds")
    try:
        thresholds = Thresholds(
            **{k: v for k, v in thr_raw.items() if k in Thresholds.__dataclass_fields__}
        )
    except TypeError as exc:
        raise ConfigError(f"Seuils invalides : {exc}") from exc
    return Config(
        logging=LoggingConfig(
            level=str(log_raw.get("level", defaults.level)).upper(),
            file=str(log_raw.get("file", defaults.file)),
            max_bytes=int(log_raw.get("max_bytes", defaults.max_bytes)),
            backup_count=int(log_raw.get("backup_count", defaults.backup_count)),
        ),
        agent=_parse_agent(_section(raw, "agent"), token_override),
        collector=_parse_collector(_section(raw, "collector"), base_dir, token_override),
        thresholds=thresholds,
        base_dir=base_dir,
    )

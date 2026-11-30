"""Healthchecks applicatifs : sondes HTTP(S) et TCP exécutées en parallèle.

Implémentation 100 % bibliothèque standard (``http.client`` + ``ssl`` +
``concurrent.futures``) : aucune dépendance supplémentaire à installer.
"""

from __future__ import annotations

import http.client
import json
import logging
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from syswatch.config import ServiceConfig

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 1_048_576
USER_AGENT = "SysWatch-API/1.0"


@dataclass(frozen=True)
class HealthResult:
    """Résultat d'un healthcheck (une ligne de ``service_health``)."""

    service_name: str
    url: str
    check_type: str
    status_code: int | None
    response_time_ms: float | None
    is_healthy: bool
    ssl_days_left: int | None
    error_msg: str | None

    def to_dict(self) -> dict[str, Any]:
        """Version dictionnaire pour la sérialisation JSON."""
        return asdict(self)


def ssl_days_left(cert: dict[str, Any] | None, now: float | None = None) -> int | None:
    """Jours restants avant l'expiration d'un certificat.

    Args:
        cert: Résultat de ``SSLSocket.getpeercert()`` (clé ``notAfter``).
        now: Heure de référence epoch (défaut : heure courante).

    Returns:
        Nombre de jours entiers (négatif si expiré) ou ``None`` si inconnu.
    """
    if not cert or "notAfter" not in cert:
        return None
    try:
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
    except (ValueError, TypeError):
        return None
    return int((expires - (time.time() if now is None else now)) // 86400)


def check_json_content(body: bytes, key: str, expected: str | None) -> str | None:
    """Vérifie la présence (et la valeur) d'une clé JSON, notation pointée acceptée.

    Returns:
        ``None`` si le contrôle réussit, sinon un message d'erreur.
    """
    try:
        document: Any = json.loads(body)
    except ValueError:
        return "réponse non JSON"
    value = document
    for part in key.split("."):
        if not isinstance(value, dict) or part not in value:
            return f"clé JSON '{key}' absente"
        value = value[part]
    if expected is not None and str(value) != expected:
        return f"clé JSON '{key}' = {value!r} (attendu : {expected!r})"
    return None


def _failure(svc: ServiceConfig, message: str, **extra: Any) -> HealthResult:
    return HealthResult(
        service_name=svc.name,
        url=svc.url,
        check_type=svc.type,
        status_code=extra.get("status_code"),
        response_time_ms=extra.get("response_time_ms"),
        is_healthy=False,
        ssl_days_left=extra.get("ssl_days_left"),
        error_msg=message[:300],
    )


def check_http(svc: ServiceConfig) -> HealthResult:
    """Sonde HTTP(S) : code retour, TTFB, contenu JSON et validité du certificat.

    Le TTFB est mesuré entre l'envoi de la requête et la réception de
    l'état + en-têtes de la réponse (la connexion TCP/TLS est établie avant).
    """
    parts = urlsplit(svc.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return _failure(svc, f"URL invalide : {svc.url}")
    https = parts.scheme == "https"
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    conn: http.client.HTTPConnection
    if https:
        context = ssl.create_default_context()
        if not svc.verify_ssl:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=svc.timeout_s, context=context
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=svc.timeout_s)

    days_left: int | None = None
    status: int | None = None
    ttfb_ms: float | None = None
    try:
        conn.connect()
        if https and svc.verify_ssl and isinstance(conn.sock, ssl.SSLSocket):
            days_left = ssl_days_left(conn.sock.getpeercert())
        started = time.perf_counter()
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        response = conn.getresponse()
        ttfb_ms = round((time.perf_counter() - started) * 1000, 1)
        status = response.status
        error: str | None = None
        if status != svc.expected_status:
            error = f"code HTTP {status} (attendu : {svc.expected_status})"
        elif svc.json_key:
            error = check_json_content(
                response.read(MAX_BODY_BYTES), svc.json_key, svc.json_expected
            )
    except ssl.SSLCertVerificationError as exc:
        return _failure(svc, f"certificat invalide : {exc.verify_message}")
    except TimeoutError:
        return _failure(svc, f"délai dépassé ({svc.timeout_s:g}s)")
    except (OSError, http.client.HTTPException) as exc:
        return _failure(svc, f"{type(exc).__name__} : {exc}")
    finally:
        conn.close()

    return HealthResult(
        service_name=svc.name,
        url=svc.url,
        check_type="http",
        status_code=status,
        response_time_ms=ttfb_ms,
        is_healthy=error is None,
        ssl_days_left=days_left,
        error_msg=error,
    )


def check_tcp(svc: ServiceConfig) -> HealthResult:
    """Sonde TCP : l'ouverture de la connexion mesure le temps de réponse."""
    parts = urlsplit(svc.url)
    if parts.scheme != "tcp" or not parts.hostname or parts.port is None:
        return _failure(svc, f"URL TCP invalide (attendu tcp://hôte:port) : {svc.url}")
    started = time.perf_counter()
    try:
        with socket.create_connection((parts.hostname, parts.port), timeout=svc.timeout_s):
            pass
    except TimeoutError:
        return _failure(svc, f"délai dépassé ({svc.timeout_s:g}s)")
    except OSError as exc:
        return _failure(svc, f"{type(exc).__name__} : {exc}")
    elapsed = round((time.perf_counter() - started) * 1000, 1)
    return HealthResult(svc.name, svc.url, "tcp", None, elapsed, True, None, None)


def run_check(svc: ServiceConfig) -> HealthResult:
    """Exécute la sonde adaptée au type du service, sans jamais lever d'exception."""
    try:
        return check_tcp(svc) if svc.type == "tcp" else check_http(svc)
    except Exception as exc:  # noqa: BLE001 - une sonde ne doit jamais faire tomber l'agent
        logger.exception("Erreur inattendue pendant la sonde '%s'", svc.name)
        return _failure(svc, f"erreur interne : {exc}")


class HealthChecker:
    """Exécute la batterie de sondes en parallèle (pool de threads)."""

    def __init__(self, services: tuple[ServiceConfig, ...]) -> None:
        self._services = services
        workers = max(1, min(8, len(services)))
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="healthcheck")

    def run(self) -> list[HealthResult]:
        """Lance toutes les sondes et attend leurs résultats."""
        return list(self._pool.map(run_check, self._services))

    def close(self) -> None:
        """Libère le pool de threads."""
        self._pool.shutdown(wait=True, cancel_futures=True)

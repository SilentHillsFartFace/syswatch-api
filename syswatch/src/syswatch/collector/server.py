"""Serveur HTTP d'ingestion (bibliothèque standard) et service de traitement des lots."""

from __future__ import annotations

import hmac
import json
import logging
import sqlite3
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from syswatch.collector.analyzer import Analyzer
from syswatch.collector.database import Database
from syswatch.protocol import Message, ProtocolError, parse_batch, parse_message

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class IngestResult:
    """Bilan du traitement d'un lot."""

    accepted: int
    rejected: int
    incidents: int


class IngestService:
    """Valide un lot, l'enregistre, puis évalue les seuils."""

    def __init__(self, database: Database, analyzer: Analyzer) -> None:
        self._db = database
        self._analyzer = analyzer

    def ingest(self, payload: Any) -> IngestResult:
        """Traite un lot décodé.

        Args:
            payload: Objet JSON reçu.

        Returns:
            Nombre de messages acceptés, rejetés et d'incidents générés.

        Raises:
            ProtocolError: Enveloppe invalide.
            sqlite3.Error: Erreur de persistance (le lot doit être renvoyé).
        """
        batch = parse_batch(payload)
        valid: list[Message] = []
        rejected = 0
        for raw in batch.messages:
            try:
                valid.append(parse_message(raw))
            except ProtocolError as exc:
                rejected += 1
                logger.debug("Message rejeté (%s) : %s", batch.hostname, exc)
        if rejected:
            logger.warning("%d message(s) invalide(s) ignoré(s) pour %s", rejected, batch.hostname)

        self._db.insert_messages(batch.hostname, valid)

        incidents = []
        for msg in valid:
            try:
                incidents += self._analyzer.analyze(batch.hostname, msg)
            except Exception:  # noqa: BLE001 - les mesures sont déjà sauvegardées
                logger.exception("Erreur d'analyse d'un message %s", msg.type)
        self._db.insert_incidents(incidents)
        return IngestResult(len(valid), rejected, len(incidents))


class IngestHandler(BaseHTTPRequestHandler):
    """Gestionnaire HTTP : ``POST /ingest`` (authentifié) et ``GET /health``."""

    server: CollectorHTTPServer
    server_version = "SysWatchCollector/1.0"
    timeout = 15  # secondes : coupe les clients lents (anti-slowloris basique)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug("%s - %s", self.address_string(), format % args)

    def _reply(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        """Sonde de vivacité du collecteur."""
        if self.path == "/health":
            self._reply(HTTPStatus.OK, {"status": "ok"})
        else:
            self._reply(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer":
            return False
        return hmac.compare_digest(token.encode("utf-8"), self.server.token.encode("utf-8"))

    def do_POST(self) -> None:  # noqa: N802
        """Reçoit un lot de mesures."""
        if self.path != "/ingest":
            self._reply(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not self._authorized():
            logger.warning("Requête non autorisée depuis %s", self.client_address[0])
            self._reply(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._reply(HTTPStatus.LENGTH_REQUIRED, {"error": "Content-Length requis"})
            return
        if length < 0 or length > self.server.max_body_bytes:
            self.close_connection = True
            self._reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "corps trop volumineux"})
            return
        try:
            payload = json.loads(self.rfile.read(length))
            result = self.server.service.ingest(payload)
        except (ValueError, ProtocolError) as exc:  # JSON invalide ou enveloppe invalide
            self._reply(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        except sqlite3.Error:
            logger.exception("Erreur SQLite pendant l'ingestion")
            self._reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "database error"})
            return
        except Exception:  # noqa: BLE001
            logger.exception("Erreur inattendue pendant l'ingestion")
            self._reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})
            return
        self._reply(
            HTTPStatus.OK,
            {
                "accepted": result.accepted,
                "rejected": result.rejected,
                "incidents": result.incidents,
            },
        )


class CollectorHTTPServer(ThreadingHTTPServer):
    """Serveur HTTP multi-threads portant la configuration du collecteur."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        service: IngestService,
        token: str,
        max_body_bytes: int,
    ) -> None:
        super().__init__(address, IngestHandler)
        self.service = service
        self.token = token
        self.max_body_bytes = max_body_bytes

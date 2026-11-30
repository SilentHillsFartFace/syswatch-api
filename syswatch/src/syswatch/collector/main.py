"""Point d'entrée du collecteur : ``python -m syswatch.collector --config config.yaml``."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
import time
from collections.abc import Sequence

from syswatch import __version__
from syswatch.collector.analyzer import Analyzer
from syswatch.collector.database import Database
from syswatch.collector.server import CollectorHTTPServer, IngestService
from syswatch.config import DEFAULT_TOKEN, CollectorConfig, ConfigError, Thresholds, load_config
from syswatch.logging_setup import setup_logging
from syswatch.runtime import PeriodicTask, install_signal_handlers, wait_for_stop

logger = logging.getLogger("syswatch.collector")


class Collector:
    """Orchestre la base, le serveur HTTP et les tâches de fond (purge, SLA)."""

    def __init__(self, config: CollectorConfig, thresholds: Thresholds) -> None:
        self._config = config
        self._stop = threading.Event()
        self._db = Database(config.db_path)
        service = IngestService(self._db, Analyzer(thresholds))
        self._server = CollectorHTTPServer(
            (config.host, config.port), service, config.api_token, config.max_body_bytes
        )
        self._server_thread = threading.Thread(
            target=self._server.serve_forever, args=(0.5,), name="http", daemon=True
        )
        self._tasks = [
            PeriodicTask("purge", config.purge_interval_s, self._purge, self._stop),
            PeriodicTask("sla", config.sla_interval_s, self._sla, self._stop, False),
        ]

    @property
    def stop_event(self) -> threading.Event:
        """Événement d'arrêt (positionné par les signaux)."""
        return self._stop

    @property
    def port(self) -> int:
        """Port effectivement écouté (utile avec le port 0)."""
        return int(self._server.server_address[1])

    def _purge(self) -> None:
        cutoff = time.time() - self._config.retention_days * 86400
        deleted = self._db.purge(cutoff)
        total = sum(deleted.values())
        if total:
            logger.info("Purge : %d lignes supprimées (%s)", total, deleted)
        else:
            logger.debug("Purge : rien à supprimer")

    def _sla(self) -> None:
        count = self._db.compute_sla(window_hours=self._config.sla_window_hours)
        logger.debug("SLA recalculé pour %d service(s)", count)

    def start(self) -> None:
        """Démarre le serveur et les tâches de fond."""
        self._server_thread.start()
        for task in self._tasks:
            task.start()
        logger.info(
            "Collecteur à l'écoute sur http://%s:%d/ingest (rétention %g j)",
            self._config.host, self.port, self._config.retention_days,
        )  # fmt: skip

    def stop(self) -> None:
        """Arrêt propre : plus de requêtes, threads terminés, base fermée."""
        self._stop.set()
        self._server.shutdown()  # sort de serve_forever
        self._server.server_close()
        self._server_thread.join(timeout=5)
        for task in self._tasks:
            task.join(timeout=5)
        self._db.close()
        logger.info("Collecteur arrêté")


def main(argv: Sequence[str] | None = None) -> int:
    """Lance le collecteur.

    Args:
        argv: Arguments de ligne de commande (défaut : ``sys.argv``).

    Returns:
        Code de sortie du processus.
    """
    parser = argparse.ArgumentParser(prog="syswatch-collector", description="Collecteur SysWatch")
    parser.add_argument("-c", "--config", default="config.yaml", help="fichier de configuration")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Configuration invalide : {exc}", file=sys.stderr)  # logging pas encore prêt
        return 2
    setup_logging(config, "collector")
    if config.collector.api_token == DEFAULT_TOKEN:
        logger.warning("Jeton d'API par défaut ('change-me') : à changer en production")
    try:
        collector = Collector(config.collector, config.thresholds)
    except OSError as exc:
        logger.error("Démarrage impossible (port occupé ?) : %s", exc)
        return 1
    install_signal_handlers(collector.stop_event)
    collector.start()
    wait_for_stop(collector.stop_event)
    collector.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Point d'entrée de l'agent : ``python -m syswatch.agent --config config.yaml``."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
import time
from collections.abc import Sequence

from syswatch import __version__
from syswatch.agent.healthchecks import HealthChecker
from syswatch.agent.host import HostCollector
from syswatch.agent.processes import ProcessCollector
from syswatch.agent.sender import MessageBuffer, Sender
from syswatch.config import DEFAULT_TOKEN, AgentConfig, ConfigError, load_config
from syswatch.logging_setup import setup_logging
from syswatch.protocol import (
    DISK_PARTITIONS,
    HOST_METRICS,
    PROCESS_METRICS,
    SERVICE_HEALTH,
    make_message,
)
from syswatch.runtime import PeriodicTask, install_signal_handlers, wait_for_stop

logger = logging.getLogger("syswatch.agent")


class Agent:
    """Orchestre les collecteurs, le tampon et l'envoi."""

    def __init__(self, config: AgentConfig) -> None:
        self._config = config
        self._stop = threading.Event()
        self._buffer = MessageBuffer(config.buffer_max_messages)
        self._host = HostCollector()
        self._procs = ProcessCollector(config.processes.watched, config.processes.top_n)
        self._health = HealthChecker(config.services)
        self._sender = Sender(config, self._buffer)
        self._threads: list[threading.Thread] = []

    @property
    def stop_event(self) -> threading.Event:
        """Événement d'arrêt (positionné par les signaux)."""
        return self._stop

    def _collect_host(self) -> None:
        now = time.time()
        self._buffer.put(make_message(HOST_METRICS, self._host.collect_host(time.monotonic()), now))
        partitions = self._host.collect_partitions()
        if partitions:
            self._buffer.put(make_message(DISK_PARTITIONS, {"items": partitions}, now))

    def _collect_processes(self) -> None:
        items = self._procs.collect()
        if items:
            self._buffer.put(make_message(PROCESS_METRICS, {"items": items}))

    def _collect_health(self) -> None:
        if not self._config.services:
            return
        for result in self._health.run():
            self._buffer.put(make_message(SERVICE_HEALTH, result.to_dict()))

    def start(self) -> None:
        """Démarre les threads de collecte et d'envoi."""
        cfg = self._config
        tasks = [
            PeriodicTask("host", cfg.host_interval_s, self._collect_host, self._stop),
            PeriodicTask("processes", cfg.process_interval_s, self._collect_processes, self._stop),
            PeriodicTask("health", cfg.health_interval_s, self._collect_health, self._stop),
        ]
        sender_thread = threading.Thread(
            target=self._sender.run, args=(self._stop,), name="sender", daemon=True
        )
        self._threads = [*tasks, sender_thread]
        for thread in self._threads:
            thread.start()
        logger.info(
            "Agent '%s' démarré -> %s (tampon max %d)",
            cfg.hostname,
            cfg.collector_url,
            cfg.buffer_max_messages,
        )

    def stop(self) -> None:
        """Arrête proprement les threads (le tampon est vidé une dernière fois)."""
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=cfg_timeout(self._config))
        self._health.close()
        logger.info("Agent arrêté (messages non envoyés : %d)", len(self._buffer))


def cfg_timeout(config: AgentConfig) -> float:
    """Délai maximal d'attente de chaque thread à l'arrêt."""
    return config.send_timeout_s * 3 + 5


def main(argv: Sequence[str] | None = None) -> int:
    """Lance l'agent.

    Args:
        argv: Arguments de ligne de commande (défaut : ``sys.argv``).

    Returns:
        Code de sortie du processus.
    """
    parser = argparse.ArgumentParser(prog="syswatch-agent", description="Agent SysWatch-API")
    parser.add_argument("-c", "--config", default="config.yaml", help="fichier de configuration")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Configuration invalide : {exc}", file=sys.stderr)  # logging pas encore prêt
        return 2
    setup_logging(config, "agent")
    if config.agent.api_token == DEFAULT_TOKEN:
        logger.warning("Jeton d'API par défaut ('change-me') : à changer en production")

    agent = Agent(config.agent)
    install_signal_handlers(agent.stop_event)
    agent.start()
    wait_for_stop(agent.stop_event)
    agent.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

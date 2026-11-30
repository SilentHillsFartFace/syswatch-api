"""Briques d'exécution communes : arrêt propre et tâches périodiques."""

from __future__ import annotations

import logging
import signal
import threading
import time
from collections.abc import Callable

logger = logging.getLogger(__name__)


def install_signal_handlers(stop_event: threading.Event) -> None:
    """Relie SIGINT / SIGTERM (et SIGBREAK sous Windows) à ``stop_event``.

    Doit être appelée depuis le thread principal.

    Args:
        stop_event: Événement positionné à la réception d'un signal d'arrêt.
    """

    def _handler(signum: int, _frame: object) -> None:
        logger.info("Signal %s reçu : arrêt demandé", signal.Signals(signum).name)
        stop_event.set()

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, _handler)


def wait_for_stop(stop_event: threading.Event) -> None:
    """Attend l'arrêt par tranches courtes (Ctrl+C reste réactif sous Windows)."""
    while not stop_event.wait(0.5):
        pass


class PeriodicTask(threading.Thread):
    """Thread exécutant ``func`` à intervalle fixe, sans dérive cumulée.

    Une exception dans ``func`` est journalisée mais ne tue jamais le thread.
    """

    def __init__(
        self,
        name: str,
        interval_s: float,
        func: Callable[[], None],
        stop_event: threading.Event,
        run_immediately: bool = True,
    ) -> None:
        super().__init__(name=name, daemon=True)
        self._interval = interval_s
        self._func = func
        self._stop_event = stop_event
        self._run_immediately = run_immediately

    def run(self) -> None:
        """Boucle principale du thread."""
        next_run = time.monotonic() + (0 if self._run_immediately else self._interval)
        while not self._stop_event.wait(max(0.0, next_run - time.monotonic())):
            try:
                self._func()
            except Exception:  # noqa: BLE001 - un cycle raté ne doit pas arrêter la tâche
                logger.exception("Échec du cycle de la tâche '%s'", self.name)
            next_run += self._interval
            if next_run < time.monotonic():  # retard (veille, charge) : on resynchronise
                next_run = time.monotonic() + self._interval

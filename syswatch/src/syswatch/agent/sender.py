"""Tampon mémoire et envoi par lots vers le collecteur (HTTP + jeton)."""

from __future__ import annotations

import json
import logging
import threading
import urllib.error
import urllib.request
from collections import deque
from typing import Any

from syswatch.config import AgentConfig
from syswatch.protocol import build_batch

logger = logging.getLogger(__name__)

MAX_BACKOFF_S = 60.0


class MessageBuffer:
    """File bornée thread-safe : les plus anciens messages sont perdus en cas de débordement."""

    def __init__(self, max_messages: int) -> None:
        self._items: deque[dict[str, Any]] = deque()
        self._max = max_messages
        self._lock = threading.Lock()
        self.dropped = 0

    def put(self, message: dict[str, Any]) -> None:
        """Ajoute un message (supprime le plus ancien si le tampon est plein)."""
        with self._lock:
            if len(self._items) >= self._max:
                self._items.popleft()
                self.dropped += 1
            self._items.append(message)

    def peek(self, count: int) -> list[dict[str, Any]]:
        """Retourne jusqu'à ``count`` messages sans les retirer."""
        with self._lock:
            return [self._items[i] for i in range(min(count, len(self._items)))]

    def ack(self, count: int) -> None:
        """Retire les ``count`` premiers messages (acquittés par le collecteur)."""
        with self._lock:
            for _ in range(min(count, len(self._items))):
                self._items.popleft()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


class SendError(Exception):
    """Échec d'envoi ; ``permanent`` vaut True si un renvoi identique est inutile."""

    def __init__(self, message: str, permanent: bool = False, too_large: bool = False) -> None:
        super().__init__(message)
        self.permanent = permanent
        self.too_large = too_large


class Sender:
    """Envoie périodiquement le contenu du tampon au collecteur.

    Un lot n'est retiré du tampon qu'après acquittement HTTP 2xx : si le
    collecteur est injoignable, les mesures sont conservées (dans la limite du
    tampon) et renvoyées dans l'ordre, avec un délai croissant entre essais.
    """

    def __init__(self, config: AgentConfig, buffer: MessageBuffer) -> None:
        self._config = config
        self._buffer = buffer
        self._batch_size = config.batch_size
        self._failures = 0
        self._was_down = False

    def _post(self, messages: list[dict[str, Any]]) -> None:
        body = json.dumps(build_batch(self._config.hostname, messages)).encode("utf-8")
        request = urllib.request.Request(
            self._config.collector_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._config.api_token}",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self._config.send_timeout_s) as resp:
                resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 413:
                raise SendError("lot trop volumineux (413)", too_large=True) from exc
            permanent = exc.code in (400, 422)
            raise SendError(f"HTTP {exc.code}", permanent=permanent) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise SendError(f"collecteur injoignable : {exc}") from exc

    def flush_once(self) -> int:
        """Tente d'envoyer un lot.

        Returns:
            Nombre de messages sortis du tampon (envoyés ou abandonnés).
        """
        batch = self._buffer.peek(self._batch_size)
        if not batch:
            return 0
        try:
            self._post(batch)
        except SendError as exc:
            return self._on_failure(exc, len(batch))
        self._buffer.ack(len(batch))
        if self._was_down:
            logger.info(
                "Collecteur de nouveau joignable (%d messages en attente)", len(self._buffer)
            )
        self._failures = 0
        self._was_down = False
        return len(batch)

    def _on_failure(self, exc: SendError, size: int) -> int:
        if exc.too_large and size > 1:
            self._batch_size = max(1, size // 2)
            logger.warning("Lot refusé (trop gros) : taille ramenée à %d", self._batch_size)
            return 0
        if exc.permanent or exc.too_large:
            logger.error("Lot de %d messages rejeté définitivement (%s) : abandonné", size, exc)
            self._buffer.ack(size)
            return size
        self._failures += 1
        self._was_down = True
        level = (
            logging.WARNING
            if self._failures in (1, 10) or self._failures % 60 == 0
            else logging.DEBUG
        )
        logger.log(level, "Envoi impossible (%s) ; %d messages en tampon", exc, len(self._buffer))
        return 0

    def next_delay(self) -> float:
        """Délai avant le prochain essai (croissance exponentielle plafonnée)."""
        base = self._config.send_interval_s
        return min(base * (2 ** min(self._failures, 6)), max(base, MAX_BACKOFF_S))

    def run(self, stop_event: threading.Event) -> None:
        """Boucle d'envoi ; vide une dernière fois le tampon à l'arrêt."""
        while not stop_event.is_set():
            try:
                sent = self.flush_once()
            except Exception:  # noqa: BLE001
                logger.exception("Erreur inattendue dans la boucle d'envoi")
                sent = 0
            # S'il reste des messages et que l'envoi marche, on enchaîne sans attendre.
            if sent and len(self._buffer) and self._failures == 0:
                continue
            stop_event.wait(self.next_delay())
        self._final_flush()

    def _final_flush(self) -> None:
        for _ in range(5):
            if not len(self._buffer) or not self.flush_once():
                break

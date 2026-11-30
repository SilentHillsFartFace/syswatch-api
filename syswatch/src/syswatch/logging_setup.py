"""Configuration du module logging : console + fichier rotatif."""

from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

from syswatch.config import Config

LOG_FORMAT = "%(asctime)s %(levelname)-8s [%(threadName)s] %(name)s : %(message)s"


def setup_logging(config: Config, component: str) -> None:
    """Initialise la journalisation d'un processus (``agent`` ou ``collector``).

    Le fichier est suffixé par composant : deux processus ne doivent pas
    partager un fichier rotatif sous Windows (verrouillage à la rotation).

    Args:
        config: Configuration complète.
        component: Nom du composant, substitué à ``{component}``.
    """
    settings = config.logging
    level = getattr(logging, settings.level, logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(LOG_FORMAT)
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    root.addHandler(console)

    log_path = Path(settings.file.replace("{component}", component))
    if not log_path.is_absolute():
        log_path = (config.base_dir / log_path).resolve()
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_path,
            maxBytes=settings.max_bytes,
            backupCount=settings.backup_count,
            encoding="utf-8",
        )
    except OSError as exc:
        root.warning("Journal fichier indisponible (%s) : console uniquement", exc)
        return
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)

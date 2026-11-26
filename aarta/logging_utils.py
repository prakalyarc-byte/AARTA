from __future__ import annotations

import logging
from pathlib import Path


_CONFIGURED = False


def setup_logging(log_file: str | Path = "aarta.log") -> logging.Logger:
    global _CONFIGURED
    logger = logging.getLogger("aarta")
    if _CONFIGURED:
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False

    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)

    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    _CONFIGURED = True
    logger.info("Logging initialized", extra={})
    return logger

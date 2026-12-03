#!/usr/bin/env python3
"""Shared console and file logging for umadump."""
from __future__ import annotations

import logging
import sys
from contextlib import suppress
from pathlib import Path
from typing import Optional

logger = logging.getLogger("umadump")

LOG_FILE_MAX_BYTES = 5 * 1024 * 1024
"""Size past which umadump.log is set aside as umadump.log.1 when umadump starts."""


def configure_logging(verbose: bool, log_path: Optional[Path] = None, *,
                      display_handler: Optional[logging.Handler] = None) -> Optional[Path]:
    """Log to the console or the supplied display handler, plus the optional debug file.

    The display shows DEBUG only when verbose; the file always records DEBUG for bug reports.
    Returns the log file in use, or None when there is none.
    """
    close_log_file()
    logger.handlers.clear()
    display = logging.StreamHandler(sys.stdout) if display_handler is None else display_handler
    display.setLevel(logging.DEBUG if verbose else logging.INFO)
    display.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(display)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    if log_path is None:
        return None
    _set_aside_large_log(log_path)
    try:
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
    except OSError as error:
        logger.warning("Cannot write %s; continuing without the debug log file: %s", log_path, error)
        return None
    file_handler.setFormatter(logging.Formatter("%(asctime)s.%(msecs)03d %(levelname)s: %(message)s",
                                                "%Y-%m-%d %H:%M:%S"))
    logger.addHandler(file_handler)
    return log_path


def _set_aside_large_log(log_path: Path) -> None:
    """Keep a large log as umadump.log.1 and start a new one, only at startup.

    Renaming while running fails on Windows whenever another umadump has the file open, so a
    rename that fails here leaves the file to be appended to.
    """
    with suppress(OSError):
        if log_path.stat().st_size >= LOG_FILE_MAX_BYTES:
            log_path.replace(log_path.with_name(log_path.name + ".1"))


def close_log_file() -> None:
    """Flush and close the log file, so it is complete and can be moved or deleted."""
    for handler in [h for h in logger.handlers if isinstance(h, logging.FileHandler)]:
        logger.removeHandler(handler)
        handler.close()

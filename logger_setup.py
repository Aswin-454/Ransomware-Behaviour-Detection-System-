# logger_setup.py
import logging
import logging.handlers
import os

LOG_FILE     = "alerts.log"
MAX_LOG_SIZE = 5 * 1024 * 1024
BACKUP_COUNT = 3


class SuppressSignalRecorded(logging.Filter):
    """Block 'Signal recorded' lines from console — they go to file only."""
    def filter(self, record):
        return "Signal recorded" not in record.getMessage()


def setup_logger(log_level=logging.DEBUG):
    logger = logging.getLogger("RansomwareMonitor")

    if logger.handlers:
        return logger

    logger.setLevel(log_level)

    formatter = logging.Formatter(
        fmt     = "%(asctime)s - %(levelname)s - %(message)s",
        datefmt = "%Y-%m-%d %H:%M:%S"
    )

    # File handler — receives everything including Signal recorded lines
    file_handler = logging.handlers.RotatingFileHandler(
        LOG_FILE,
        maxBytes    = MAX_LOG_SIZE,
        backupCount = BACKUP_COUNT,
        encoding    = "utf-8"
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)

    # Console handler — INFO+ but suppresses Signal recorded spam
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)
    console_handler.addFilter(SuppressSignalRecorded())

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    logger.info(
        "Logger initialised — writing to %s", os.path.abspath(LOG_FILE)
    )
    return logger
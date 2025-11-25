import logging
from logging.handlers import RotatingFileHandler


def setup_logger(log_path: str = "firewall.log") -> logging.Logger:
    logger = logging.getLogger("personal_firewall")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=3)
        fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger

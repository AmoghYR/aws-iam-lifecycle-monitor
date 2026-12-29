import logging
import os
from datetime import datetime, timezone

def get_logger(name: str = "iam_monitor") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    os.makedirs("reports/logs", exist_ok=True)
    log_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    log_file = f"reports/logs/iam_monitor_{log_date}.log"

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S UTC",
    )

    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger

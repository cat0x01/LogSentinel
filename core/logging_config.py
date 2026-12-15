import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

def configure_logging(debug: bool=False):
    Path("storage").mkdir(exist_ok=True)
    handler = RotatingFileHandler("storage/logsentinel.log", maxBytes=2_000_000, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s [%(threadName)s] %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    if not any(isinstance(h, RotatingFileHandler) for h in root.handlers): root.addHandler(handler)

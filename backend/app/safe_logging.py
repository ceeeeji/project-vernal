"""Local rotating diagnostics for explicitly sanitized application events only."""
import logging
from logging.handlers import RotatingFileHandler
from app.config import BACKEND_DIR

logger = logging.getLogger('uvicorn.error.vernal')


def configure_diagnostics():
    if any(isinstance(handler, RotatingFileHandler) for handler in logger.handlers):
        return
    try:
        folder = BACKEND_DIR / 'logs'
        folder.mkdir(exist_ok=True)
        handler = RotatingFileHandler(folder / 'security.log', maxBytes=1_000_000,
                                      backupCount=3, encoding='utf-8', delay=False)
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
        handler.setLevel(logging.WARNING)
        logger.addHandler(handler)
        logger.setLevel(logging.WARNING)
    except OSError:
        logger.warning('SECURITY_DIAGNOSTIC_FILE_UNAVAILABLE')

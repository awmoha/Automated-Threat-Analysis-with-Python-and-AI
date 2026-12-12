import logging
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path

def setup_logger(name='threat_intel'):
    directory = Path(__file__).resolve().parent / 'logs'
    directory.mkdir(exist_ok=True)
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        fmt = logging.Formatter('%(asctime)s | %(levelname)s | %(name)s | %(message)s')
        for handler in (TimedRotatingFileHandler(directory / 'threat_intel.log', when='midnight', backupCount=30, encoding='utf-8'), logging.StreamHandler()):
            handler.setFormatter(fmt)
            logger.addHandler(handler)
    return logger

"""
Structured logging for EDR
"""
import logging
from pathlib import Path
import sys
from config import config

def setup_logger():
    """Setup console + file logging"""
    log_file = config.LOG_FILE
    
    # Create log dir
    log_file.parent.mkdir(exist_ok=True)
    
    logging.basicConfig(
        level=getattr(logging, config.LOG_LEVEL),
        format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
        handlers=[
            logging.FileHandler(log_file, encoding='utf-8'),
            logging.StreamHandler(sys.stdout)
        ]
    )
    
    logger = logging.getLogger('EDR')
    logger.info(f"Logging initialized: {log_file}")
    return logger

# Global logger
logger = setup_logger()

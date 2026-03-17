"""
EDR Configuration
"""
from pathlib import Path
import os

class Config:
    # Telemetry
    PIPE_NAME = r'\\.\pipe\KernelTracingPipe'
    
    # Detection thresholds
    ALERT_THRESHOLD = 0.85
    SUSPICIOUS_THRESHOLD = 0.60
    WHITELIST_RATIO = 0.85
    
    # Model
    MODEL_PATH = Path(__file__).parent / 'edr_model.keras'
    SCALER_PATH = Path(__file__).parent / 'edr_scaler.pkl'
    
    # Logging
    LOG_FILE = Path(__file__).parent / 'edr.log'
    LOG_LEVEL = 'INFO'
    
    # Windows
    WINDOW_SIZE = 20
    CHECK_INTERVAL = 5
    
    @classmethod
    def from_env(cls):
        """Override with env vars"""
        cfg = cls()
        cfg.PIPE_NAME = os.getenv('EDR_PIPE', cfg.PIPE_NAME)
        cfg.ALERT_THRESHOLD = float(os.getenv('EDR_THRESHOLD', cfg.ALERT_THRESHOLD))
        return cfg

config = Config.from_env()

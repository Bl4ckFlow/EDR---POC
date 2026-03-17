"""
Model persistence and auto-training manager
"""
import pickle
import pandas as pd

from Shared_Utils.config import config
from improved_detector import ImprovedDeepLearningDetector


class ModelManager:
    def __init__(self):
        self.detector = ImprovedDeepLearningDetector(window_size=config.WINDOW_SIZE)
        self._load_model_if_exists()

    def _load_model_if_exists(self):
        """Load trained model and scaler if they exist."""
        model_path = config.MODEL_PATH
        scaler_path = config.SCALER_PATH

        if model_path.exists() and scaler_path.exists():
            try:
                import keras
                self.detector.model = keras.models.load_model(str(model_path))  # type: ignore
                with open(scaler_path, 'rb') as f:
                    self.detector.scaler = pickle.load(f)
                print(f"Loaded trained model from {model_path}")
                return True
            except Exception as e:
                print(f"Failed to load model: {e}. Will train a new one.")

        print("No existing model found. Will train on startup.")
        return False

    def ensure_trained(self, synthetic_fallback=True):
        """Ensure that the detector model is trained."""
        if self.detector.model is None:
            print("Training new LSTM model...")
            self._train_synthetic()

        print("Detector ready")
        return self.detector

    def _train_synthetic(self):
        """Train the model using synthetic data sequences."""
        # Generate benign sequences
        benign = []
        for i in range(50):
            seq = pd.DataFrame([
                {'EventType': 'ProcessStart', 'Timestamp': '10:00:00', 'PID': 1000 + i, 'Name': 'explorer.exe', 'CommandLine': ''},
                {'EventType': 'ProcessStart', 'Timestamp': '10:00:01', 'PID': 1100 + i, 'Name': 'chrome.exe', 'CommandLine': ''},
                {'EventType': 'NetworkConnect', 'Timestamp': '10:00:02', 'PID': 1100 + i, 'Name': 'chrome.exe', 'DestIP': '142.250.190.46'},
            ])
            benign.append(seq)

        # Generate malicious sequences
        malicious = []
        for i in range(50):
            seq = pd.DataFrame([
                {'EventType': 'ProcessStart', 'Timestamp': '10:00:00', 'PID': 2000 + i, 'Name': 'winword.exe', 'CommandLine': 'invoice.docm'},
                {'EventType': 'ProcessStart', 'Timestamp': '10:00:00.2', 'PID': 2100 + i, 'Name': 'powershell.exe', 'CommandLine': '-EncodedCommand JAB...'},
                {'EventType': 'NetworkConnect', 'Timestamp': '10:00:00.5', 'PID': 2100 + i, 'Name': 'powershell.exe', 'DestIP': '185.10.10.10'},
            ])
            malicious.append(seq)

        # Prepare data and labels
        X = benign + malicious
        y = [0] * 50 + [1] * 50

        # Train model
        self.detector.train(X, y, epochs=15, batch_size=8)
        self.save()

        import keras
        keras.backend.clear_session()

    def save(self):
        """Persist the model and scaler to disk."""
        if self.detector.model is None or self.detector.scaler is None:
            print("No model to save")
            return

        try:
            self.detector.model.save(config.MODEL_PATH)
            with open(config.SCALER_PATH, 'wb') as f:
                pickle.dump(self.detector.scaler, f)
            print(f"Model saved to {config.MODEL_PATH}")
        except Exception as e:
            print(f"Failed to save model: {e}")


# Global instance
model_mgr = ModelManager()
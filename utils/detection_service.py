import os
import builtins
from typing import Any, Dict

import joblib
import numpy as np

from inference.feature_mapper import build_detection_features


MODEL_BINARY_PATH = "models/model_binary.pkl"
MODEL_THREAT_PATH = "models/model_threat.pkl"
LABEL_ENCODER_PATH = "models/label_encoder.pkl"
FEATURES_PATH = "models/features.pkl"

THREAT_THRESHOLD = 0.40
DDOS_THRESHOLD = 0.50


class DetectionService:
    def __init__(self) -> None:
        self.model_binary = None
        self.model_threat = None
        self.label_encoder = None
        self.features_list = []
        self.loaded = False
        self.load_models()

    def load_models(self) -> None:
        try:
            required_paths = [
                MODEL_BINARY_PATH,
                MODEL_THREAT_PATH,
                LABEL_ENCODER_PATH,
                FEATURES_PATH,
            ]
            missing = [path for path in required_paths if not os.path.exists(path)]
            if missing:
                raise FileNotFoundError(f"Missing model artifacts: {', '.join(missing)}")

            self.model_binary = joblib.load(MODEL_BINARY_PATH)
            self.model_threat = joblib.load(MODEL_THREAT_PATH)
            self.label_encoder = joblib.load(LABEL_ENCODER_PATH)
            self.features_list = list(joblib.load(FEATURES_PATH))
            if hasattr(self.model_binary, "n_jobs"):
                self.model_binary.n_jobs = 1
            if hasattr(self.model_threat, "n_jobs"):
                self.model_threat.n_jobs = 1
            self.loaded = True
            self._safe_print("✅ New models loaded: model_binary + model_threat")
        except Exception as exc:
            self.loaded = False
            self.model_binary = None
            self.model_threat = None
            self.label_encoder = None
            self.features_list = []
            self._safe_print(f"[Detection] WARNING: falling back to mock inference: {exc}")

    def predict(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        try:
            if not self.loaded:
                return self._mock_predict(feature_dict)

            X = np.array(
                [[self._safe_number(feature_dict.get(feature_name, 0)) for feature_name in self.features_list]],
                dtype=np.float64,
            )

            # TEMPORARY DEBUG — remove after fix confirmed
            import logging
            logging.warning(f"MODEL INPUT: {{ {', '.join(f'{repr(f)}: {round(float(feature_dict.get(f, 0)), 2)}' for f in self.features_list)} }}")
            logging.warning(f"RAW PROBA: {self.model_binary.predict_proba(np.nan_to_num(X))[0][1]:.4f}")

            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

            feature_idx = {feature_name: idx for idx, feature_name in enumerate(self.features_list)}

            if "Flow Bytes/s" in feature_idx:
                X[0][feature_idx["Flow Bytes/s"]] = min(X[0][feature_idx["Flow Bytes/s"]], 1e9)
            if "Flow Packets/s" in feature_idx:
                X[0][feature_idx["Flow Packets/s"]] = min(X[0][feature_idx["Flow Packets/s"]], 1e6)
            if "Flow Duration" in feature_idx and X[0][feature_idx["Flow Duration"]] <= 0:
                X[0][feature_idx["Flow Duration"]] = 1.0

            proba = float(self.model_binary.predict_proba(X)[0][1])

            if proba < THREAT_THRESHOLD:
                return {
                    "state": "NORMAL",
                    "threat_score": round(proba, 4),
                    "ddos_score": 0.0,
                    "threat_type": None,
                    "confidence": round((1 - proba) * 100, 1),
                }

            if proba < 0.72:
                return {
                    "state": "THREAT",
                    "threat_score": round(proba, 4),
                    "ddos_score": 0.0,
                    "threat_type": None,
                    "confidence": round(proba * 100, 1),
                }

            threat_raw = self.model_threat.predict(X)[0]
            threat_type = self.label_encoder.inverse_transform([threat_raw])[0]
            ddos_score = self._score_ddos_risk(threat_type)
            return {
                "state": "DDOS" if ddos_score >= DDOS_THRESHOLD else "THREAT",
                "threat_score": round(proba, 4),
                "ddos_score": round(ddos_score, 4),
                "threat_type": threat_type,
                "confidence": round(proba * 100, 1),
            }
        except Exception as exc:
            self._safe_print(f"[Detection] Prediction error, using mock inference: {exc}")
            return self._mock_predict(feature_dict)

    def predict_flow(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        return self.predict(build_detection_features(flow))

    @staticmethod
    def _safe_number(value: Any) -> float:
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            return 0.0

        if not np.isfinite(numeric):
            return 0.0
        return numeric

    def _mock_predict(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        packets_per_second = self._safe_number(feature_dict.get("Flow Packets/s", 0))
        bytes_per_second = self._safe_number(feature_dict.get("Flow Bytes/s", 0))
        syn_count = self._safe_number(feature_dict.get("SYN Flag Count", 0))
        ack_count = self._safe_number(feature_dict.get("ACK Flag Count", 0))

        signals = [
            min(packets_per_second / 5000.0, 1.0),
            min(bytes_per_second / 5_000_000.0, 1.0),
            min(syn_count / 50.0, 1.0),
            min(max(syn_count - ack_count, 0.0) / 25.0, 1.0),
        ]
        proba = max(signals) if signals else 0.0

        if proba < THREAT_THRESHOLD:
            return {
                "state": "NORMAL",
                "threat_score": round(proba, 4),
                "ddos_score": 0.0,
                "threat_type": None,
                "confidence": round((1 - proba) * 100, 1),
            }

        if proba < 0.72:
            return {
                "state": "THREAT",
                "threat_score": round(proba, 4),
                "ddos_score": 0.0,
                "threat_type": None,
                "confidence": round(proba * 100, 1),
            }

        threat_type = "DDoS Fallback" if syn_count >= ack_count else "Threat Fallback"
        ddos_score = self._score_ddos_risk(threat_type)
        return {
            "state": "DDOS" if ddos_score >= DDOS_THRESHOLD else "THREAT",
            "threat_score": round(proba, 4),
            "ddos_score": round(ddos_score, 4),
            "threat_type": threat_type,
            "confidence": round(proba * 100, 1),
        }

    @staticmethod
    def _score_ddos_risk(threat_type: Any) -> float:
        label = str(threat_type or "").strip().lower()

        if "ddos" in label:
            return 1.0
        if "dos" in label:
            return 0.9
        if "portscan" in label or "port scan" in label:
            return 0.2
        return 0.3

    @staticmethod
    def _safe_print(message: str) -> None:
        try:
            builtins.print(message)
        except UnicodeEncodeError:
            builtins.print(message.encode("ascii", "ignore").decode("ascii"))


detection_service = DetectionService()

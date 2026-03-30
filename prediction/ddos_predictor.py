"""
Compatibility wrapper around the staged detector used by the sniffer.
"""

from inference.feature_mapper import build_detection_features
from utils.detection_service import detection_service, DDOS_THRESHOLD, THREAT_THRESHOLD


DDOS_CONFIDENCE_THRESHOLD = DDOS_THRESHOLD
THREAT_CONFIDENCE_THRESHOLD = THREAT_THRESHOLD


class MultiClassIDS:
    @staticmethod
    def _display_label(state):
        return {
            "NORMAL": "Normal",
            "THREAT": "Threat",
            "DDOS": "DDoS",
        }.get(state, "Normal")

    def predict(self, flow):
        prediction = detection_service.predict(build_detection_features(flow))
        confidence = round(float(prediction.get("confidence", 0.0)) / 100.0, 4)
        return self._display_label(prediction.get("state", "NORMAL")), confidence

    def predict_full(self, flow):
        prediction = detection_service.predict(build_detection_features(flow))
        state = prediction.get("state", "NORMAL")
        confidence = round(float(prediction.get("confidence", 0.0)) / 100.0, 4)
        threat_score = round(float(prediction.get("threat_score", 0.0)), 4)
        ddos_score = round(float(prediction.get("ddos_score", 0.0)), 4)
        probabilities = {
            "Normal": round(max(0.0, 1.0 - threat_score), 4),
            "Threat": threat_score,
            "DDoS": ddos_score,
        }
        return {
            "prediction": self._display_label(state),
            "confidence": confidence,
            "probabilities": probabilities,
        }


ids_predictor = MultiClassIDS()

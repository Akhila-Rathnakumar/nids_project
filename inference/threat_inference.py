from inference.feature_mapper import build_detection_features
from utils.detection_service import detection_service, THREAT_THRESHOLD


def predict_threat(flow, return_score=False):
    prediction = detection_service.predict(build_detection_features(flow))
    score = float(prediction.get("threat_score", 0.0))

    if return_score:
        if prediction.get("state") == "NORMAL":
            return score, "Normal traffic"
        return score, prediction.get("threat_type") or prediction.get("state", "THREAT")

    return int(score >= THREAT_THRESHOLD)

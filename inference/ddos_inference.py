from inference.feature_mapper import build_detection_features
from utils.detection_service import detection_service, DDOS_THRESHOLD


def predict_ddos(flow, return_score=True, debug=False):
    prediction = detection_service.predict(build_detection_features(flow))
    score = float(prediction.get("ddos_score", 0.0))

    if debug:
        feature_dict = build_detection_features(flow)
        print(f"\n[DEBUG] Detection Feature Vector for {flow.get('src_ip', '?')} -> {flow.get('dst_ip', '?')}:")
        for key, value in feature_dict.items():
            print(f"  {key}: {value}")
        print(f"  [DEBUG] DDoS score={score:.4f} Threshold={DDOS_THRESHOLD}")

    return score if return_score else int(score >= DDOS_THRESHOLD)

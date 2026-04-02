import builtins
import os
from typing import Any, Dict, Tuple

import joblib
import numpy as np
import xgboost as xgb

from inference.feature_mapper import REQUIRED_FEATURES, build_detection_features


BINARY_MODEL_PATH = "models/model_binary.pkl"
THREAT_MODEL_PATH = "models/model_threat.pkl"
FEATURES_PATH = "models/features.pkl"
LABEL_ENCODER_PATH = "models/label_encoder.pkl"

THREAT_THRESHOLD = 0.50
PREDICTED_THRESHOLD = 0.75
MICROSECONDS_PER_SECOND = 1_000_000.0
TIME_FEATURES = (
    "Flow Duration",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "Active Mean",
    "Idle Mean",
)


class DetectionService:
    def __init__(self) -> None:
        self.binary_model = None
        self.threat_model = None
        self.label_encoder = None
        self.features_list: tuple[str, ...] = tuple(REQUIRED_FEATURES)
        self.loaded = False
        self.load_models()

    def load_models(self) -> None:
        try:
            required_paths = [
                BINARY_MODEL_PATH,
                THREAT_MODEL_PATH,
                FEATURES_PATH,
                LABEL_ENCODER_PATH,
            ]
            missing = [path for path in required_paths if not os.path.exists(path)]
            if missing:
                raise FileNotFoundError(f"Missing model artifacts: {', '.join(missing)}")

            binary_model = joblib.load(BINARY_MODEL_PATH)
            threat_model = joblib.load(THREAT_MODEL_PATH)
            label_encoder = joblib.load(LABEL_ENCODER_PATH)
            loaded_features = tuple(str(feature_name) for feature_name in joblib.load(FEATURES_PATH))

            if tuple(loaded_features) != tuple(REQUIRED_FEATURES):
                raise ValueError(
                    "models/features.pkl does not match the required 27-feature schema used by the sniffer"
                )

            self._validate_feature_count(binary_model, loaded_features, BINARY_MODEL_PATH)
            self._validate_feature_count(threat_model, loaded_features, THREAT_MODEL_PATH)

            for model in (binary_model, threat_model):
                if hasattr(model, "n_jobs"):
                    model.n_jobs = 1

            self.binary_model = binary_model
            self.threat_model = threat_model
            self.label_encoder = label_encoder
            self.features_list = loaded_features
            self.loaded = True
            self._safe_print(
                f"[Detection] Loaded binary and threat models with {len(self.features_list)} aligned features"
            )
        except Exception as exc:
            self.loaded = False
            self.binary_model = None
            self.threat_model = None
            self.label_encoder = None
            self.features_list = tuple(REQUIRED_FEATURES)
            self._safe_print(f"[Detection] WARNING: falling back to mock inference: {exc}")

    def predict(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        try:
            if not self.loaded:
                return self._mock_predict(feature_dict)

            normalized_features = self._normalize_feature_units(feature_dict)
            X = self._build_model_input(normalized_features)
            binary_probability = self._predict_binary_probability(X)

            if binary_probability < THREAT_THRESHOLD:
                return {
                    "state": "NORMAL",
                    "threat_score": round(binary_probability, 4),
                    "ddos_score": 0.0,
                    "threat_type": None,
                    "confidence": round((1 - binary_probability) * 100, 1),
                }

            threat_label, threat_probability = self._predict_threat_label(X)
            canonical_label = self._canonicalize_threat_label(threat_label)
            confidence_source = threat_probability if threat_probability > 0 else binary_probability

            if binary_probability < PREDICTED_THRESHOLD:
                # Early warning zone
                if canonical_label in ["DDoS", "DoS"]:
                    return {
                        "state": "DDOS_PREDICTED",
                        "threat_score": round(binary_probability, 4),
                        "ddos_score": round(binary_probability, 4),
                        "threat_type": "DDoS Predicted",
                        "confidence": round(confidence_source * 100, 1),
                    }
                else:
                    return {
                        "state": "THREAT",
                        "threat_score": round(binary_probability, 4),
                        "ddos_score": round(binary_probability, 4),
                        "threat_type": f"{canonical_label} Detected",
                        "confidence": round(confidence_source * 100, 1),
                    }
            else:
                # Confirmed attack
                if canonical_label in ["DDoS", "DoS"]:
                    return {
                        "state": "DDOS_DETECTED",
                        "threat_score": round(binary_probability, 4),
                        "ddos_score": 1.0,
                        "threat_type": "DDoS Detected",
                        "confidence": round(confidence_source * 100, 1),
                    }
                else:
                    return {
                        "state": "THREAT",
                        "threat_score": round(binary_probability, 4),
                        "ddos_score": round(binary_probability, 4),
                        "threat_type": f"{canonical_label} Detected",
                        "confidence": round(confidence_source * 100, 1),
                    }

            return response
        except Exception as exc:
            self._safe_print(f"[Detection] Prediction error, using mock inference: {exc}")
            return self._mock_predict(feature_dict)

    def predict_flow(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        return self.predict(build_detection_features(flow))

    def explain(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        normalized_features = self._normalize_feature_units(feature_dict)
        if not self.loaded or self.binary_model is None:
            return self._mock_explain(normalized_features)

        try:
            X = self._build_model_input(normalized_features)
            contributions = self._predict_contributions(X)

            explanations = []
            for index, feature_name in enumerate(self.features_list):
                contribution = float(contributions[index]) if index < len(contributions) else 0.0
                feature_value = self._safe_number(normalized_features.get(feature_name, 0.0))
                explanations.append(
                    {
                        "feature": feature_name,
                        "value": round(feature_value, 4),
                        "shap_value": round(contribution, 6),
                        "direction": "attack" if contribution > 0 else "normal",
                        "abs_impact": abs(contribution),
                    }
                )

            explanations.sort(key=lambda item: item["abs_impact"], reverse=True)
            return {
                "top_features": explanations[: min(10, len(explanations))],
                "all_features": explanations,
                "summary": self._build_summary(explanations[:5]),
            }
        except Exception as exc:
            self._safe_print(f"[Detection] Explain error, using mock explanation: {exc}")
            return self._mock_explain(normalized_features)

    def _build_model_input(self, normalized_features: Dict[str, float]) -> np.ndarray:
        X = np.array(
            [[self._safe_number(normalized_features.get(feature_name, 0.0)) for feature_name in self.features_list]],
            dtype=np.float64,
        )
        return np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    def _predict_binary_probability(self, X: np.ndarray) -> float:
        proba_matrix = np.asarray(self.binary_model.predict_proba(X), dtype=np.float64)
        if proba_matrix.ndim != 2 or proba_matrix.shape[0] == 0:
            raise ValueError("model_binary.pkl returned an invalid probability matrix")

        classes = list(getattr(self.binary_model, "classes_", []))
        if 1 in classes:
            attack_index = classes.index(1)
        else:
            attack_index = proba_matrix.shape[1] - 1
        return float(proba_matrix[0][attack_index])

    def _predict_threat_label(self, X: np.ndarray) -> Tuple[str, float]:
        proba_matrix = np.asarray(self.threat_model.predict_proba(X), dtype=np.float64)
        if proba_matrix.ndim != 2 or proba_matrix.shape[0] == 0:
            raise ValueError("model_threat.pkl returned an invalid probability matrix")

        class_index = int(np.argmax(proba_matrix[0]))
        raw_class = self.threat_model.classes_[class_index]
        decoded_label = self._decode_threat_label(raw_class)
        probability = float(proba_matrix[0][class_index])
        return decoded_label, probability

    def _decode_threat_label(self, raw_class: Any) -> str:
        if self.label_encoder is None:
            return str(raw_class)

        try:
            decoded = self.label_encoder.inverse_transform([raw_class])[0]
            return str(decoded)
        except Exception:
            return str(raw_class)

    def _predict_contributions(self, X: np.ndarray) -> np.ndarray:
        booster = self.binary_model.get_booster()
        dmatrix = xgb.DMatrix(X, feature_names=list(self.features_list))
        contributions = np.asarray(booster.predict(dmatrix, pred_contribs=True), dtype=np.float64)
        if contributions.ndim != 2 or contributions.shape[0] == 0:
            raise ValueError("model_binary.pkl returned invalid feature contributions")

        row = contributions[0]
        if row.size == len(self.features_list) + 1:
            row = row[:-1]
        return row

    def _normalize_feature_units(self, feature_dict: Dict[str, Any]) -> Dict[str, float]:
        normalized = {str(key): self._safe_number(value) for key, value in (feature_dict or {}).items()}
        raw_flow_duration = self._safe_number(normalized.get("Flow Duration", 0.0))

        if self._should_convert_time_features(normalized):
            self._safe_print(
                "DEBUG: Detected second-based time features; converting timing fields to microseconds."
            )
            for feature_name in TIME_FEATURES:
                if feature_name in normalized:
                    normalized[feature_name] = (
                        self._safe_number(normalized.get(feature_name, 0.0)) * MICROSECONDS_PER_SECOND
                    )

            self._adjust_rate_feature_if_needed(
                normalized,
                rate_feature="Flow Packets/s",
                total_feature_names=("Total Fwd Packets", "Total Backward Packets"),
                raw_duration_seconds=raw_flow_duration,
            )
            self._adjust_rate_feature_if_needed(
                normalized,
                rate_feature="Flow Bytes/s",
                total_feature_names=("Total Length of Fwd Packets", "Total Length of Bwd Packets"),
                raw_duration_seconds=raw_flow_duration,
            )

        return normalized

    def _should_convert_time_features(self, feature_dict: Dict[str, float]) -> bool:
        raw_duration = self._safe_number(feature_dict.get("Flow Duration", 0.0))
        if raw_duration <= 0.0:
            return False

        inferred_duration_us = self._infer_duration_microseconds(feature_dict)
        if inferred_duration_us <= 0.0:
            return False

        duration_matches_microseconds = self._is_same_scale(raw_duration, inferred_duration_us)
        duration_matches_seconds = self._is_same_scale(
            raw_duration * MICROSECONDS_PER_SECOND,
            inferred_duration_us,
        )
        return duration_matches_seconds and not duration_matches_microseconds

    def _infer_duration_microseconds(self, feature_dict: Dict[str, float]) -> float:
        duration_estimates_us = []

        total_packets = self._sum_features(
            feature_dict,
            ("Total Fwd Packets", "Total Backward Packets"),
        )
        packets_per_second = self._safe_number(feature_dict.get("Flow Packets/s", 0.0))
        if total_packets > 0.0 and packets_per_second > 0.0:
            duration_estimates_us.append((total_packets / packets_per_second) * MICROSECONDS_PER_SECOND)

        total_bytes = self._sum_features(
            feature_dict,
            ("Total Length of Fwd Packets", "Total Length of Bwd Packets"),
        )
        bytes_per_second = self._safe_number(feature_dict.get("Flow Bytes/s", 0.0))
        if total_bytes > 0.0 and bytes_per_second > 0.0:
            duration_estimates_us.append((total_bytes / bytes_per_second) * MICROSECONDS_PER_SECOND)

        if not duration_estimates_us:
            return 0.0
        return float(np.median(duration_estimates_us))

    def _adjust_rate_feature_if_needed(
        self,
        feature_dict: Dict[str, float],
        rate_feature: str,
        total_feature_names: tuple[str, str],
        raw_duration_seconds: float,
    ) -> None:
        if raw_duration_seconds <= 0.0:
            return

        total_value = self._sum_features(feature_dict, total_feature_names)
        rate_value = self._safe_number(feature_dict.get(rate_feature, 0.0))
        if total_value <= 0.0 or rate_value <= 0.0:
            return

        inferred_duration_from_rate = total_value / rate_value
        if not self._is_same_scale(
            inferred_duration_from_rate,
            raw_duration_seconds * MICROSECONDS_PER_SECOND,
        ):
            return

        adjusted_rate_value = rate_value * MICROSECONDS_PER_SECOND
        self._safe_print(
            f"DEBUG: Adjusted {rate_feature} from {rate_value:.6f} to {adjusted_rate_value:.6f}"
        )
        feature_dict[rate_feature] = adjusted_rate_value

    @staticmethod
    def _validate_feature_count(model: Any, loaded_features: tuple[str, ...], model_path: str) -> None:
        model_feature_count = getattr(model, "n_features_in_", None)
        if model_feature_count is not None and int(model_feature_count) != len(loaded_features):
            raise ValueError(
                f"{model_path} expects {model_feature_count} features, but models/features.pkl defines "
                f"{len(loaded_features)}"
            )

    @staticmethod
    def _canonicalize_threat_label(label: Any) -> str:
        normalized = str(label or "").strip()
        simplified = normalized.lower().replace("-", "").replace("_", "").replace(" ", "")

        if not simplified or simplified in {"benign", "normal"}:
            return "Normal"
        if "portscan" in simplified:
            return "PortScan"
        if any(token in simplified for token in ("ftp", "ssh", "patator", "bruteforce")):
            return "BruteForce"
        if "bot" in simplified:
            return "Botnet"
        if any(token in simplified for token in ("ddos", "hulk", "goldeneye", "slowloris", "slowhttptest")):
            return "DDoS"
        return normalized.replace("_", " ").strip() or "Unknown Threat"

    @staticmethod
    def _sum_features(feature_dict: Dict[str, float], feature_names: tuple[str, str]) -> float:
        return sum(float(feature_dict.get(feature_name, 0.0) or 0.0) for feature_name in feature_names)

    @staticmethod
    def _is_same_scale(left_value: float, right_value: float, tolerance_ratio: float = 10.0) -> bool:
        if left_value <= 0.0 or right_value <= 0.0:
            return False
        larger = max(left_value, right_value)
        smaller = min(left_value, right_value)
        return larger / max(smaller, 1e-12) <= tolerance_ratio

    @staticmethod
    def _safe_number(value: Any) -> float:
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            return 0.0

        if not np.isfinite(numeric):
            return 0.0
        return numeric

    def _build_summary(self, top_features: list[Dict[str, Any]]) -> str:
        attack_reasons = [feature for feature in top_features if feature["direction"] == "attack"]
        if not attack_reasons:
            return "No clear attack-driving features detected"

        lead_feature = attack_reasons[0]
        summary_parts = [f"Flagged mainly due to {lead_feature['feature']} = {lead_feature['value']:.2f}"]
        if len(attack_reasons) > 1:
            other_features = ", ".join(feature["feature"] for feature in attack_reasons[1:3])
            if other_features:
                summary_parts.append(f"Also influenced by {other_features}")

        return ". ".join(summary_parts)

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

        if proba < PREDICTED_THRESHOLD:
            return {
                "state": "DDOS_PREDICTED",
                "threat_score": round(proba, 4),
                "ddos_score": round(proba, 4),
                "threat_type": "DDoS Predicted",
                "confidence": round(proba * 100, 1),
            }

        return {
            "state": "DDOS_DETECTED",
            "threat_score": round(proba, 4),
            "ddos_score": 1.0,
            "threat_type": "DDoS Detected",
            "confidence": round(proba * 100, 1),
        }

    def _mock_explain(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        explanations = []
        for feature_name in self.features_list[:7]:
            feature_value = self._safe_number(feature_dict.get(feature_name, 0.0))
            impact = float(np.log1p(abs(feature_value)))
            explanations.append(
                {
                    "feature": feature_name,
                    "value": round(feature_value, 4),
                    "shap_value": round(impact, 6),
                    "direction": "attack" if impact > 0 else "normal",
                    "abs_impact": abs(impact),
                }
            )

        explanations.sort(key=lambda item: item["abs_impact"], reverse=True)
        return {
            "top_features": explanations[: min(10, len(explanations))],
            "all_features": explanations,
            "summary": "Binary model contributions unavailable - showing aligned feature magnitudes",
        }

    @staticmethod
    def _safe_print(message: str) -> None:
        try:
            builtins.print(message)
        except UnicodeEncodeError:
            builtins.print(message.encode("ascii", "ignore").decode("ascii"))


detection_service = DetectionService()

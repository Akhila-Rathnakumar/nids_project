import builtins

import joblib
import numpy as np


class ModelExplainer:
    def __init__(self):
        self.explainer = None
        self.features_list = []
        self.loaded = False
        self._load()

    def _load(self):
        try:
            import shap

            model = joblib.load("models/model_binary.pkl")
            self.features_list = list(joblib.load("models/features.pkl"))
            self.explainer = shap.TreeExplainer(model)
            self.loaded = True
            self._safe_print("[INFO] SHAP Explainer loaded successfully")
        except Exception as exc:
            self._safe_print(f"[WARN] SHAP Explainer failed to load: {exc}")
            self.loaded = False

    def explain(self, feature_dict):
        """
        Returns explanation for a single prediction.
        feature_dict: dict of feature_name -> value
        Returns: list of {feature, value, shap_value, direction} sorted by abs(shap_value) desc
        """
        if not self.loaded:
            return self._mock_explain(feature_dict)

        try:
            X = np.array([[feature_dict.get(f, 0) for f in self.features_list]], dtype=np.float64)
            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

            shap_values = self.explainer.shap_values(X)

            if isinstance(shap_values, list):
                shap_values = shap_values[1]

            if getattr(shap_values, "ndim", 0) == 3:
                sv = shap_values[0, :, 1]
            elif getattr(shap_values, "ndim", 0) == 2:
                sv = shap_values[0]
            else:
                sv = np.asarray(shap_values).reshape(-1)

            explanations = []
            for i, fname in enumerate(self.features_list):
                shap_val = float(sv[i])
                feat_val = float(feature_dict.get(fname, 0))
                explanations.append(
                    {
                        "feature": fname,
                        "value": round(feat_val, 4),
                        "shap_value": round(shap_val, 6),
                        "direction": "attack" if shap_val > 0 else "normal",
                        "abs_impact": abs(shap_val),
                    }
                )

            explanations.sort(key=lambda x: x["abs_impact"], reverse=True)

            return {
                "top_features": explanations[:10],
                "all_features": explanations,
                "summary": self._build_summary(explanations[:5]),
            }

        except Exception as exc:
            self._safe_print(f"[Explainer] SHAP error: {exc}")
            return self._mock_explain(feature_dict)

    def _build_summary(self, top_features):
        """Build a human-readable explanation string."""
        attack_reasons = [f for f in top_features if f["direction"] == "attack"]

        parts = []
        if attack_reasons:
            top = attack_reasons[0]
            parts.append(f"Flagged mainly due to {top['feature']} = {top['value']:.2f}")
        if len(attack_reasons) > 1:
            others = [f["feature"] for f in attack_reasons[1:3]]
            parts.append(f"Also influenced by {', '.join(others)}")

        return ". ".join(parts) if parts else "No clear explanation available"

    def _mock_explain(self, feature_dict):
        """Fallback when SHAP not available."""
        key_features = [
            "SYN Flag Count",
            "Flow Packets/s",
            "Flow Duration",
            "Total Fwd Packets",
            "Flow Bytes/s",
        ]
        explanations = []
        for fname in key_features:
            val = float(feature_dict.get(fname, 0))
            explanations.append(
                {
                    "feature": fname,
                    "value": round(val, 4),
                    "shap_value": round(val * 0.001, 6),
                    "direction": "attack" if val > 100 else "normal",
                    "abs_impact": abs(val * 0.001),
                }
            )
        return {
            "top_features": explanations,
            "all_features": explanations,
            "summary": "SHAP not available - showing raw feature values",
        }

    @staticmethod
    def _safe_print(message):
        try:
            builtins.print(message)
        except UnicodeEncodeError:
            builtins.print(str(message).encode("ascii", "ignore").decode("ascii"))


explainer = ModelExplainer()

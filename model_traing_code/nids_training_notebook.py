# %% [markdown]
# # NIDS Model Training Notebook
#
# Notebook-style training code for Kaggle or Colab.
# It trains:
# - `model_binary.pkl` on the sniffer-aligned `training_data.csv`
# - `model_threat.pkl` on combined user data + CICIDS2017 attack classes
# - `label_encoder.pkl`
# - `features.pkl`
#
# Target taxonomy for the multi-class model:
# - `Normal`
# - `DDoS`
# - `PortScan`
# - `BruteForce`
#
# Notes:
# - The 27 features are identical to the live sniffer feature builder.
# - CICIDS2017 rows are column-mapped into the same 27-feature schema.
# - Missing CICIDS features are filled with `0.0`.
# - Bot/Botnet rows are intentionally excluded because the requested model uses `num_class=4`.

# %%
from pathlib import Path
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")
pd.set_option("display.max_columns", 200)


# %%
# Update these paths for your Kaggle or Colab session.
USER_TRAINING_CSV = Path("training_data.csv")
CICIDS_FILES = [
    Path("wednesday.csv"),
    Path("friday.csv"),
    Path("tuesday.csv"),
]
ARTIFACT_DIR = Path("artifacts")
RANDOM_STATE = 42


# %%
REQUIRED_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Active Mean",
    "Idle Mean",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "min_seg_size_forward",
]


# Common CICIDS2017 aliases. Keys are the exact sniffer feature names.
CICIDS_COLUMN_ALIASES = {
    "Flow Duration": ["Flow Duration"],
    "Total Fwd Packets": ["Total Fwd Packets", "Tot Fwd Pkts", "Fwd Pkts Tot"],
    "Total Backward Packets": ["Total Backward Packets", "Tot Bwd Pkts", "Bwd Pkts Tot"],
    "Total Length of Fwd Packets": [
        "Total Length of Fwd Packets",
        "TotLen Fwd Pkts",
        "Tot Fwd Pkts Len",
    ],
    "Total Length of Bwd Packets": [
        "Total Length of Bwd Packets",
        "TotLen Bwd Pkts",
        "Tot Bwd Pkts Len",
    ],
    "Fwd Packet Length Max": ["Fwd Packet Length Max", "Fwd Pkt Len Max"],
    "Fwd Packet Length Min": ["Fwd Packet Length Min", "Fwd Pkt Len Min"],
    "Fwd Packet Length Mean": ["Fwd Packet Length Mean", "Fwd Pkt Len Mean"],
    "Bwd Packet Length Max": ["Bwd Packet Length Max", "Bwd Pkt Len Max"],
    "Bwd Packet Length Min": ["Bwd Packet Length Min", "Bwd Pkt Len Min"],
    "Bwd Packet Length Mean": ["Bwd Packet Length Mean", "Bwd Pkt Len Mean"],
    "Flow Bytes/s": ["Flow Bytes/s", "Flow Byts/s"],
    "Flow Packets/s": ["Flow Packets/s", "Flow Pkts/s"],
    "Flow IAT Mean": ["Flow IAT Mean"],
    "Flow IAT Std": ["Flow IAT Std"],
    "Fwd IAT Mean": ["Fwd IAT Mean"],
    "Bwd IAT Mean": ["Bwd IAT Mean"],
    "SYN Flag Count": ["SYN Flag Count", "SYN Flag Cnt"],
    "ACK Flag Count": ["ACK Flag Count", "ACK Flag Cnt"],
    "URG Flag Count": ["URG Flag Count", "URG Flag Cnt"],
    "Average Packet Size": ["Average Packet Size", "Pkt Size Avg"],
    "Avg Fwd Segment Size": ["Avg Fwd Segment Size", "Fwd Seg Size Avg"],
    "Active Mean": ["Active Mean"],
    "Idle Mean": ["Idle Mean"],
    "Init_Win_bytes_forward": ["Init_Win_bytes_forward", "Init Fwd Win Byts"],
    "Init_Win_bytes_backward": ["Init_Win_bytes_backward", "Init Bwd Win Byts"],
    "min_seg_size_forward": ["min_seg_size_forward", "Fwd Seg Size Min", "Min Fwd Segment Size"],
}


# %%
def normalize_name(value: str) -> str:
    return "".join(ch.lower() for ch in str(value) if ch.isalnum())


def pick_label_column(df: pd.DataFrame) -> str:
    for candidate in ["Label", "label"]:
        if candidate in df.columns:
            return candidate
    raise KeyError("Could not find a label column in the dataset.")


def sanitize_numeric_frame(df: pd.DataFrame) -> pd.DataFrame:
    numeric_df = df.copy()
    for column in numeric_df.columns:
        numeric_df[column] = pd.to_numeric(numeric_df[column], errors="coerce")
    numeric_df = numeric_df.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    return numeric_df


def align_cicids_features(df: pd.DataFrame) -> pd.DataFrame:
    normalized_columns = {normalize_name(column): column for column in df.columns}
    aligned = pd.DataFrame(index=df.index)

    for feature in REQUIRED_FEATURES:
        matched_column = None
        for alias in CICIDS_COLUMN_ALIASES[feature]:
            alias_key = normalize_name(alias)
            if alias_key in normalized_columns:
                matched_column = normalized_columns[alias_key]
                break

        if matched_column is None:
            aligned[feature] = 0.0
        else:
            aligned[feature] = pd.to_numeric(df[matched_column], errors="coerce").fillna(0.0)

    return sanitize_numeric_frame(aligned)


def normalize_multiclass_label(raw_label: str) -> str | None:
    value = str(raw_label).strip().lower()
    compact = value.replace("-", "").replace("_", "").replace(" ", "")

    if compact in {"benign", "normal"}:
        return "Normal"
    if "portscan" in compact:
        return "PortScan"
    if any(token in compact for token in ["ftppatator", "sshpatator", "bruteforce", "bruteforcessh", "bruteforceftp", "patator"]):
        return "BruteForce"
    if any(token in compact for token in ["ddos", "goldeneye", "slowloris", "slowhttptest", "hulk", "httpflood", "synflood"]):
        return "DDoS"

    # Bot/Botnet is excluded because the requested target model is 4-class.
    return None


def load_user_training_frame(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    df = df.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    df["Label"] = df["Label"].astype(str)
    return df


def load_cicids_training_frame(paths: list[Path]) -> pd.DataFrame:
    frames = []
    for path in paths:
        if not path.exists():
            print(f"Skipping missing CICIDS file: {path}")
            continue

        raw_df = pd.read_csv(path, low_memory=False)
        label_column = pick_label_column(raw_df)
        target_labels = raw_df[label_column].map(normalize_multiclass_label)
        raw_df = raw_df.loc[target_labels.notna()].copy()
        raw_df["TargetLabel"] = target_labels[target_labels.notna()].values

        aligned = align_cicids_features(raw_df)
        aligned["Label"] = raw_df["TargetLabel"].values
        frames.append(aligned)
        print(f"Loaded {path.name}: {aligned['Label'].value_counts().to_dict()}")

    if not frames:
        raise FileNotFoundError("No CICIDS2017 files were loaded. Check the dataset paths.")

    combined = pd.concat(frames, ignore_index=True)
    combined = combined[combined["Label"].isin(["PortScan", "BruteForce"])]
    return combined


def build_binary_training_set(df: pd.DataFrame) -> pd.DataFrame:
    binary_df = df.copy()
    binary_df["BinaryLabel"] = binary_df["Label"].str.upper().map(
        {"BENIGN": 0, "NORMAL": 0, "DDOS": 1, "DDoS": 1}
    )
    binary_df = binary_df.loc[binary_df["BinaryLabel"].notna()].copy()

    class_counts = binary_df["BinaryLabel"].value_counts()
    target_count = int(class_counts.min())

    balanced = (
        binary_df.groupby("BinaryLabel", group_keys=False)
        .apply(lambda part: part.sample(n=target_count, random_state=RANDOM_STATE))
        .reset_index(drop=True)
    )
    return balanced


def build_multiclass_training_set(user_df: pd.DataFrame, cicids_df: pd.DataFrame) -> pd.DataFrame:
    ddos_df = user_df.loc[user_df["Label"].str.upper() == "DDOS", REQUIRED_FEATURES].copy()
    ddos_df["Label"] = "DDoS"

    normal_df = user_df.loc[user_df["Label"].str.upper().isin(["BENIGN", "NORMAL"]), REQUIRED_FEATURES].copy()
    normal_df["Label"] = "Normal"

    portscan_df = cicids_df.loc[cicids_df["Label"] == "PortScan", REQUIRED_FEATURES + ["Label"]].copy()
    bruteforce_df = cicids_df.loc[cicids_df["Label"] == "BruteForce", REQUIRED_FEATURES + ["Label"]].copy()

    target_count = min(len(ddos_df), len(normal_df), len(portscan_df), len(bruteforce_df))
    if target_count == 0:
        raise ValueError("At least one multi-class target class is empty after preprocessing.")

    ddos_df = ddos_df.sample(n=target_count, random_state=RANDOM_STATE)
    normal_df = normal_df.sample(n=target_count, random_state=RANDOM_STATE)
    portscan_df = portscan_df.sample(n=target_count, random_state=RANDOM_STATE)
    bruteforce_df = bruteforce_df.sample(n=target_count, random_state=RANDOM_STATE)

    combined = pd.concat([normal_df, ddos_df, portscan_df, bruteforce_df], ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)
    return combined


def evaluate_binary_model(model: XGBClassifier, x_test: pd.DataFrame, y_test: pd.Series) -> None:
    predictions = model.predict(x_test)
    print("Binary Accuracy :", round(accuracy_score(y_test, predictions), 4))
    print("Binary Precision:", round(precision_score(y_test, predictions, zero_division=0), 4))
    print("Binary Recall   :", round(recall_score(y_test, predictions, zero_division=0), 4))
    print(classification_report(y_test, predictions, target_names=["Normal", "DDoS"]))


def evaluate_multiclass_model(
    model: XGBClassifier,
    encoder: LabelEncoder,
    x_test: pd.DataFrame,
    y_test: np.ndarray,
) -> None:
    predictions = model.predict(x_test)
    print("Multi Accuracy :", round(accuracy_score(y_test, predictions), 4))
    print("Multi Precision:", round(precision_score(y_test, predictions, average="macro", zero_division=0), 4))
    print("Multi Recall   :", round(recall_score(y_test, predictions, average="macro", zero_division=0), 4))
    print(classification_report(y_test, predictions, target_names=encoder.classes_))


# %% [markdown]
# ## 1. Load and verify the sniffer-aligned training CSV

# %%
user_df = load_user_training_frame(USER_TRAINING_CSV)
print("User training shape:", user_df.shape)
print("User label counts:", user_df["Label"].value_counts().to_dict())
print("Feature columns aligned:", user_df.columns.tolist()[:-1] == REQUIRED_FEATURES)


# %% [markdown]
# ## 2. Train the binary Random Forest model on balanced user data only

# %%
binary_df = build_binary_training_set(user_df)
x_binary = binary_df[REQUIRED_FEATURES]
y_binary = binary_df["BinaryLabel"].astype(int)

xb_train, xb_test, yb_train, yb_test = train_test_split(
    x_binary,
    y_binary,
    test_size=0.2,
    random_state=RANDOM_STATE,
    stratify=y_binary,
)

binary_model = XGBClassifier(
    n_estimators=350,
    max_depth=6,
    learning_rate=0.05,
    subsample=0.9,
    colsample_bytree=0.9,
    objective="binary:logistic",
    eval_metric="logloss",
    tree_method="hist",
    random_state=RANDOM_STATE,
)
binary_model.fit(xb_train, yb_train)
evaluate_binary_model(binary_model, xb_test, yb_test)


# %% [markdown]
# ## 3. Load CICIDS2017 attack files and align them to the same 27 features

# %%
cicids_df = load_cicids_training_frame(CICIDS_FILES)
print("CICIDS aligned shape:", cicids_df.shape)
print("CICIDS target counts:", cicids_df["Label"].value_counts().to_dict())


# %% [markdown]
# ## 4. Build the 4-class training set and train the multi-class model

# %%
multiclass_df = build_multiclass_training_set(user_df, cicids_df)
print("Multi-class counts:", multiclass_df["Label"].value_counts().to_dict())

label_encoder = LabelEncoder()
y_multi = label_encoder.fit_transform(multiclass_df["Label"])
x_multi = multiclass_df[REQUIRED_FEATURES]

xm_train, xm_test, ym_train, ym_test = train_test_split(
    x_multi,
    y_multi,
    test_size=0.2,
    random_state=RANDOM_STATE,
    stratify=y_multi,
)

threat_model = XGBClassifier(
    n_estimators=450,
    max_depth=7,
    learning_rate=0.05,
    subsample=0.9,
    colsample_bytree=0.9,
    objective="multi:softprob",
    num_class=4,
    eval_metric="mlogloss",
    tree_method="hist",
    random_state=RANDOM_STATE,
)
threat_model.fit(xm_train, ym_train)
evaluate_multiclass_model(threat_model, label_encoder, xm_test, ym_test)


# %% [markdown]
# ## 5. Save artifacts for the Flask backend

# %%
ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

joblib.dump(binary_model, ARTIFACT_DIR / "model_binary.pkl")
joblib.dump(threat_model, ARTIFACT_DIR / "model_threat.pkl")
joblib.dump(label_encoder, ARTIFACT_DIR / "label_encoder.pkl")
joblib.dump(REQUIRED_FEATURES, ARTIFACT_DIR / "features.pkl")

print("Saved artifacts:")
for artifact_name in [
    "model_binary.pkl",
    "model_threat.pkl",
    "label_encoder.pkl",
    "features.pkl",
]:
    print(" -", ARTIFACT_DIR / artifact_name)


# %% [markdown]
# ## 6. Optional sanity check on one row

# %%
sample_features = x_multi.iloc[[0]]
binary_prob = float(binary_model.predict_proba(sample_features)[0][1])
multi_prob = threat_model.predict_proba(sample_features)[0]
multi_label = label_encoder.inverse_transform([int(np.argmax(multi_prob))])[0]

print("Binary probability:", round(binary_prob, 4))
print("Threat label      :", multi_label)
print("Threat probabilities:", dict(zip(label_encoder.classes_, np.round(multi_prob, 4))))

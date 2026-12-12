"""Event-level technique classifier. Labels come from Wazuh rule tags, not manual ground truth."""
import json, re, warnings
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.pipeline import make_pipeline
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).parent
MODEL, DATA = ROOT / "models" / "model.joblib", ROOT / "datasets" / "training_data.csv.gz"
MASKS = [(r"(?i)\b(?:desktop|laptop|win)-[\w-]+", "HOST"), (r"[\w.+-]+@[\w-]+\.[\w.]+", "EMAIL"), (r"(?i)(\\+users\\+)[^\\\s\"]+", r"\1USER"),
         (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IPADDR"), (r"S-1-[\d-]+", "SID"),
         (r"\{?[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?", "GUID"), (r"\b(?:0x)?[0-9a-fA-F]{6,}\b", "HEX")]

def mask(text):
    for pattern, repl in MASKS:
        text = re.sub(pattern, repl, text)
    return text

def event_text(df):
    """Raw event fields only. Rule names and messages are left out to avoid label leakage."""
    cols = [df[c] for c in ("process_name", "parent_image", "command_line", "target")]
    return ("eid" + df.event_id.astype(str)).str.cat(cols, sep=" ").map(mask).str.slice(0, 600)

def build(kind):
    model = (RandomForestClassifier(n_estimators=60, max_depth=30, min_samples_leaf=2, class_weight="balanced_subsample", random_state=42, n_jobs=-1)
             if kind == "rf" else DecisionTreeClassifier(max_depth=30, min_samples_leaf=2, class_weight="balanced", random_state=42))
    return make_pipeline(CountVectorizer(max_features=3000, token_pattern=r"[A-Za-z0-9_.\-]{2,}", binary=True), model)

def load_model():
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", UserWarning)
            return joblib.load(MODEL)
    except Exception:  # missing file or different scikit-learn version: retrain from shipped data
        data = pd.read_csv(DATA).fillna("")
        names = json.loads((ROOT / "models" / "techniques.json").read_text())
        bundle = {"pipe": build("rf").fit(data.text, data.label), "names": names}
        joblib.dump(bundle, MODEL, compress=3)
        return bundle

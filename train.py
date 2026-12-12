"""Usage: python train.py export1.csv export2.csv export3.csv   (Wazuh CSV exports)"""
import json, sys
from pathlib import Path
import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from core import load
from ml import ROOT, MODEL, DATA, build, event_text

frames, names, summary = [], {}, []
for path in sys.argv[1:]:
    df = load(path, Path(path).read_bytes())
    total = len(df)
    df = df[df.event_id > 0].copy()
    # T1078 alone is how Wazuh tags every successful logon, so it counts as normal
    df["label"] = df.mitre_id.where(~df.mitre_id.isin(["", "T1078"]), "normal")
    names.update({i: (n, t) for i, n, t in zip(df.mitre_id, df.mitre_name, df.mitre_tactic) if i})
    part = pd.DataFrame({"text": event_text(df), "label": df.label, "file": Path(path).name})
    frames.append(part)
    summary.append((Path(path).name, total, len(part), int((part.label == "normal").sum())))
data = pd.concat(frames, ignore_index=True)
data = data[data.label.map(data.label.value_counts()) >= 10]

results = []
for held in data.file.unique():
    train, test = data[data.file != held], data[data.file == held]
    test = test[~test.text.isin(set(train.text))]  # only events the model has never seen
    for kind in ("dt", "rf"):
        pred = build(kind).fit(train.text, train.label).predict(test.text)
        truth, flag = test.label != "normal", pred != "normal"
        results.append({"model": kind, "test_file": held, "test_events": len(test),
                        "precision": precision_score(truth, flag), "recall": recall_score(truth, flag),
                        "f1": f1_score(truth, flag), "technique_accuracy": accuracy_score(test.label, pred)})
table = pd.DataFrame(results)
print(table.round(3).to_string(index=False))
means = table.groupby("model")[["precision", "recall", "f1", "technique_accuracy"]].mean().round(3)
print(means)

DATA.parent.mkdir(exist_ok=True); MODEL.parent.mkdir(exist_ok=True)
data[["text", "label"]].to_csv(DATA, index=False)
(ROOT / "models" / "techniques.json").write_text(json.dumps(names))
joblib.dump({"pipe": build("rf").fit(data.text, data.label), "names": names}, MODEL, compress=3)

(ROOT / "datasets" / "samples").mkdir(exist_ok=True)
data.groupby("label").head(5).to_csv(ROOT / "datasets" / "samples" / "training_samples.csv", index=False)
lines = ["# Datasets used", "", "Source: Wazuh alert exports (CSV) provided by the project owner. Original link and license: to be filled in.",
         "Labels: MITRE ID tagged by Wazuh rules (first ID only). These are rule tags, not manually verified ground truth.", "",
         "| File | Rows | Windows events used | Normal |", "|---|---|---|---|"]
lines += [f"| {f} | {t} | {u} | {n} |" for f, t, u, n in summary]
lines += ["", "Sysmon XML sample (win-log-sample): unlabelled, used only to test the parser.", "",
          "## Evaluation (leave one file out, unseen event texts only)", "", "```", table.round(3).to_string(index=False), "", means.to_string(), "```", "",
          "Rows in samples/ and training_data.csv.gz are masked (users in paths, emails, IPs, SIDs, GUIDs). Check for remaining names before sharing."]
(ROOT / "datasets" / "DATASETS.md").write_text("\n".join(lines))

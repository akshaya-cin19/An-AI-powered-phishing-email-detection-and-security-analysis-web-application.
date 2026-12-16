"""Train and evaluate the PhishLens model.  Usage: python -m ml.train [--data emails.csv]"""
import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

import config
from ml.classifier import build_pipeline, preprocess
from ml.generate_dataset import generate, write_csv


def load_data(path: Path):
    with open(path, newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["label"] in config.LABELS]
    return [preprocess(r["subject"], r["body"]) for r in rows], [r["label"] for r in rows]


def train(data_path: Path = config.DATASET_PATH, model_path: Path = config.MODEL_PATH,
          metrics_path: Path = config.METRICS_PATH, verbose: bool = True) -> dict:
    data_path = Path(data_path)
    if not data_path.exists():
        write_csv(data_path, generate())
    X, y = load_data(data_path)
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

    pipe = build_pipeline()
    cv = cross_val_score(pipe, X_tr, y_tr, cv=StratifiedKFold(5, shuffle=True, random_state=42), scoring="f1_macro")
    pipe.fit(X_tr, y_tr)
    pred = pipe.predict(X_te)

    labels = list(config.LABELS)
    report = classification_report(y_te, pred, labels=labels, output_dict=True, zero_division=0)
    clf, tfidf = pipe.named_steps["clf"], pipe.named_steps["tfidf"]
    names = tfidf.get_feature_names_out()
    top_features = {c: [names[i] for i in np.argsort(clf.coef_[k])[-10:][::-1]] for k, c in enumerate(clf.classes_)}

    metrics = {
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "algorithm": "TF-IDF (1-2 grams) + Logistic Regression",
        "n_train": len(X_tr), "n_test": len(X_te),
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "macro_f1": round(f1_score(y_te, pred, average="macro"), 4),
        "cv_macro_f1_mean": round(float(cv.mean()), 4), "cv_macro_f1_std": round(float(cv.std()), 4),
        "per_class": {l: {k: round(report[l][k], 4) for k in ("precision", "recall", "f1-score")} | {"support": int(report[l]["support"])} for l in labels},
        "labels": labels,
        "confusion_matrix": confusion_matrix(y_te, pred, labels=labels).tolist(),
        "top_features": top_features,
    }
    # Refit on everything for the shipped model
    pipe.fit(X, y)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, model_path)
    metrics_path.write_text(json.dumps(metrics, indent=2))
    if verbose:
        print(f"accuracy={metrics['accuracy']}  macro_f1={metrics['macro_f1']}  cv_f1={metrics['cv_macro_f1_mean']}±{metrics['cv_macro_f1_std']}")
        print(classification_report(y_te, pred, labels=labels, zero_division=0))
    return metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(config.DATASET_PATH), help="CSV with subject, body, label columns")
    args = ap.parse_args()
    train(Path(args.data))

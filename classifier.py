"""TF-IDF + Logistic Regression email classifier with per-phrase explanations."""
import re

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

URL_RE = re.compile(r"https?://\S+|www\.\S+", re.I)
EMAIL_RE = re.compile(r"\S+@\S+\.\S+")
PLACEHOLDERS = {"httpurl", "emailaddr", "numtoken"}


def preprocess(subject: str, body: str) -> str:
    """Normalise text: URLs, addresses and numbers become placeholder tokens so the model learns
    patterns rather than memorising specific values. (URL risk is scored separately.)"""
    text = f"{subject or ''} . {body or ''}"
    text = URL_RE.sub(" httpurl ", text)
    text = EMAIL_RE.sub(" emailaddr ", text)
    text = re.sub(r"\d+", " numtoken ", text)
    return text.lower()


def build_pipeline() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20000, sublinear_tf=True)),
        ("clf", LogisticRegression(C=3.0, max_iter=2000, class_weight="balanced")),
    ])


class PhishClassifier:
    def __init__(self, pipeline: Pipeline):
        self.pipeline = pipeline
        self.classes = list(pipeline.named_steps["clf"].classes_)

    @classmethod
    def load(cls, path):
        return cls(joblib.load(path))

    def predict(self, subject: str, body: str, top_n: int = 10) -> dict:
        text = preprocess(subject, body)
        probs = self.pipeline.predict_proba([text])[0]
        prob_map = {c: round(float(p), 4) for c, p in zip(self.classes, probs)}
        label = self.classes[int(np.argmax(probs))]

        # Explanation: each present n-gram contributes tfidf * coefficient toward the "phishing" class.
        tfidf, clf = self.pipeline.named_steps["tfidf"], self.pipeline.named_steps["clf"]
        X = tfidf.transform([text])
        names = tfidf.get_feature_names_out()
        coef = clf.coef_[self.classes.index("phishing")]
        contrib = [(names[j], float(X[0, j] * coef[j])) for j in X.nonzero()[1]]
        contrib = [(t, w) for t, w in contrib if not (set(t.split()) & PLACEHOLDERS)]
        risky = sorted((c for c in contrib if c[1] > 0), key=lambda c: -c[1])[:top_n]
        safe = sorted((c for c in contrib if c[1] < 0), key=lambda c: c[1])[:5]
        return {
            "label": label,
            "probabilities": prob_map,
            "confidence": prob_map[label],
            "top_terms": [{"term": t, "weight": round(w, 4)} for t, w in risky],
            "safe_terms": [{"term": t, "weight": round(w, 4)} for t, w in safe],
        }

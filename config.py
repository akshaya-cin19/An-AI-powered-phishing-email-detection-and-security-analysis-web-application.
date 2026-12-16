"""Central configuration for PhishLens."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DB_PATH = BASE_DIR / "data" / "phishlens.db"
DATASET_PATH = BASE_DIR / "data" / "emails.csv"
MODEL_PATH = BASE_DIR / "models" / "phishlens_model.joblib"
METRICS_PATH = BASE_DIR / "models" / "metrics.json"

# Input limits (defence against oversized / abusive requests)
MAX_BODY_CHARS = 20_000
MAX_HEADER_CHARS = 20_000
MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB request cap
RATE_LIMIT_PER_MIN = 30

# Verdict thresholds applied to the final 0-100 risk score
THRESH_PHISHING = 60
THRESH_SUSPICIOUS = 30

LABELS = ("legitimate", "suspicious", "phishing")

"""Rule-based explanation of social-engineering cues in the text (the ML model does the classification)."""
import re

from .common import make_finding

CUES = [
    ("Urgency or pressure", 10,
     r"\b(urgent(ly)?|immediately|act now|within \d+ hours?|final notice|expires? today|last chance|limited time|asap|suspended|deactivat\w+)\b"),
    ("Asks for credentials or personal data", 15,
     r"\b(password|passcode|otp|one[- ]time password|pin|cvv|card number|ssn|social security|aadhaar|pan number|bank details|account number|log ?in|sign ?in|verify your|confirm your)\b"),
    ("Money or prize lure", 10,
     r"\b(prize|lottery|winner|won|gift card|refund|inheritance|wire transfer|bitcoin|crypto|processing fee|unclaimed)\b"),
    ("Threat of consequences", 10,
     r"\b(legal action|permanently|terminated?|locked|closed?|suspension|penalty|arrest)\b"),
    ("Generic greeting", 8,
     r"\bdear (customer|user|member|client|account holder|valued|sir|madam|friend)\b"),
    ("Attachment lure", 8,
     r"\b(open the attach\w+|see attached|enable (macros|content)|attached invoice|download the attach\w+)\b"),
]


def analyze_content(subject: str, body: str) -> dict:
    text = f"{subject}\n{body}"
    findings, total = [], 0
    for title, points, pattern in CUES:
        hits = sorted({m.group(0).lower() for m in re.finditer(pattern, text, re.I)})
        if hits:
            total += points
            findings.append(make_finding("Content", title, "Phrases seen: " + ", ".join(hits[:6]), points))
    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 8 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        total += 5
        findings.append(make_finding("Content", "Subject is mostly capital letters", "Shouting subjects are a pressure tactic.", 5))
    if text.count("!") >= 3:
        total += 4
        findings.append(make_finding("Content", "Excessive exclamation marks", "Hype punctuation is common in scams.", 4))
    if not findings:
        findings.append(make_finding("Content", "No social-engineering cues", "No urgency, credential requests or lures detected."))
    return {"score": min(100, total), "findings": findings}

"""Blend the ML probabilities with rule-based evidence into one verdict."""
from datetime import datetime, timezone

import config
from .common import SEVERITY_ORDER

COMPONENT_WEIGHTS = {"urls": 0.35, "sender": 0.25, "headers": 0.25, "content": 0.15}
ML_WEIGHT = 0.55

RECOMMENDATIONS = {
    "phishing": [
        "Do not click links or open attachments in this message.",
        "Do not reply, and never share passwords, OTPs, card or bank details.",
        "Report it to your IT/security team and use the 'report phishing' option in your mail client.",
        "If you already clicked or entered credentials, change that password now, enable multi-factor authentication and contact your bank if money is involved.",
    ],
    "suspicious": [
        "Treat the message with caution and do not click links until you have checked them.",
        "Visit the organisation's website by typing the address yourself, or call a number you already trust.",
        "Ask the sender to confirm through another channel if the request is unexpected.",
        "When in doubt, forward it to your security team instead of acting on it.",
    ],
    "legitimate": [
        "No significant phishing indicators were found.",
        "Stay alert: no tool is perfect. Be careful with unexpected requests for money or credentials.",
    ],
}


def ml_risk(probs: dict) -> float:
    """0-100 risk implied by the model: phishing counts fully, suspicious partially."""
    return 100 * probs.get("phishing", 0) + 60 * probs.get("suspicious", 0)


def combine(ml: dict, urls: dict, sender: dict, headers: dict, content: dict) -> dict:
    components = {"urls": urls, "sender": sender, "headers": headers, "content": content}
    available = {k: v for k, v in components.items() if k != "headers" or v.get("provided")}
    if sender.get("address") is None or not sender.get("address"):
        available.pop("sender", None)

    wsum = sum(COMPONENT_WEIGHTS[k] for k in available)
    weighted = sum(COMPONENT_WEIGHTS[k] * v["score"] for k, v in available.items()) / wsum if wsum else 0
    strongest = max((v["score"] for v in available.values()), default=0)
    heuristic = 0.5 * strongest + 0.5 * weighted

    mlr = ml_risk(ml["probabilities"])
    risk = round(ML_WEIGHT * mlr + (1 - ML_WEIGHT) * heuristic)

    findings = []
    for v in components.values():
        findings.extend(v["findings"])
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["points"]))

    if risk >= config.THRESH_PHISHING:
        verdict = "phishing"
    elif risk >= config.THRESH_SUSPICIOUS:
        verdict = "suspicious"
    else:
        verdict = "legitimate"
    # A single strong technical red flag should never end as "legitimate".
    strong = any(f["points"] >= 35 and f["category"] in ("Links", "Sender") for f in findings)
    if verdict == "legitimate" and strong:
        verdict, risk = "suspicious", max(risk, config.THRESH_SUSPICIOUS)

    return {
        "verdict": verdict,
        "risk_score": int(min(100, max(0, risk))),
        "ml": {**ml, "risk": round(mlr, 1)},
        "heuristic": {
            "score": round(heuristic, 1),
            "components": {k: {"score": v["score"], "provided": v.get("provided", True)} for k, v in components.items()},
            "auth": headers.get("auth", {}),
            "urls": urls["urls"],
        },
        "findings": findings,
        "recommendations": RECOMMENDATIONS[verdict],
        "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
    }

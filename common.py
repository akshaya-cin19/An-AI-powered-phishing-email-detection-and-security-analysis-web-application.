"""Shared helpers for the analyzers."""

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def make_finding(category: str, title: str, detail: str, points: int = 0) -> dict:
    """Severity is derived from the risk points the finding contributes."""
    if points >= 30:
        severity = "high"
    elif points >= 15:
        severity = "medium"
    elif points > 0:
        severity = "low"
    else:
        severity = "info"
    return {"category": category, "severity": severity, "title": title, "detail": detail, "points": points}

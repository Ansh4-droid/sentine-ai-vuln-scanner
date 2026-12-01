def assess_risk(severity: str, confidence: str) -> float:
    severity_score = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "informational": 0.0}
    confidence_factor = {"high": 1.0, "medium": 0.8, "low": 0.6}
    score = severity_score.get(severity.lower(), 0.0) * confidence_factor.get(confidence.lower(), 0.8)
    return round(score, 1)

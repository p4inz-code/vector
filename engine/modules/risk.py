"""
Risk score calculator — Vector v1.1.0
Aggregates finding severities into a 0-100 risk score.
Module-level weights ensure pro findings contribute appropriately.
"""

# Per-severity base weights
WEIGHTS = {
    "critical": 25,
    "high":     12,
    "medium":    5,
    "low":       2,
    "info":      0,
}

# Modules where findings carry higher weight (directly exploitable)
HIGH_IMPACT_MODULES = {"breach", "dirbrute", "cors", "redirect", "ports"}
HIGH_IMPACT_MULTIPLIER = 1.3   # 30% extra weight for high-impact module findings

MAX_SCORE = 100


def calculate_risk(findings: list[dict]) -> int:
    score = 0.0
    for f in findings:
        sev    = f.get("severity", "info").lower()
        module = f.get("module",   "").lower()
        base   = WEIGHTS.get(sev, 0)
        if module in HIGH_IMPACT_MODULES and base > 0:
            base *= HIGH_IMPACT_MULTIPLIER
        score += base
    return min(int(score), MAX_SCORE)

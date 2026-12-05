"""Explainable heuristic risk scoring.

Formula (all constants live in the policy config):

    For each policy p, sort its findings by severity weight descending: w_1 >= w_2 >= ...
        contribution_p = criticality_p * sum_i  w_i * decay^(i-1)
    raw   = sum_p contribution_p
    score = min(score_cap, raw)
    floor: if the worst severity is `high` the score is at least the `medium`
           threshold; if `critical`, at least the `high` threshold
           (a single critical finding can never be diluted into a low score).
    level = critical/high/medium by thresholds, `low` for 0 < score < medium, `none` for 0.

needs_review = any finding whose severity is in review_severities OR level in {high, critical}.

IMPORTANT: this is an ordinal triage heuristic, NOT a calibrated probability of
harm. Thresholds are policy decisions, not fitted to data.
"""
from __future__ import annotations

from collections import defaultdict

from ..config.policy_models import PolicyConfig
from ..models.results import RiskResult, Violation, SEVERITY_ORDER


class RiskScorer:
    def __init__(self, config: PolicyConfig):
        self.cfg = config.risk
        self.criticality = {p.policy_id: p.criticality for p in config.policies}

    def score(self, violations: list[Violation]) -> RiskResult:
        if not violations:
            return RiskResult(0.0, "none", False, {"policies": {}, "raw": 0.0, "floor": None})
        w = self.cfg.severity_weights
        by_policy: dict[str, list[float]] = defaultdict(list)
        for v in violations:
            by_policy[v.policy_id].append(w[v.severity])
        policies, raw = {}, 0.0
        for pid, weights in sorted(by_policy.items()):
            weights.sort(reverse=True)
            contrib = self.criticality.get(pid, 1.0) * sum(x * (self.cfg.repeat_decay ** i) for i, x in enumerate(weights))
            policies[pid] = {"findings": len(weights), "contribution": round(contrib, 3)}
            raw += contrib
        score = min(self.cfg.score_cap, raw)
        worst = max(violations, key=lambda v: SEVERITY_ORDER[v.severity]).severity
        floor_name = self.cfg.severity_floors.get(worst)
        floor_applied = None
        if floor_name is not None:
            floor_val = self.cfg.thresholds[floor_name]
            if score < floor_val:
                score, floor_applied = floor_val, f"{worst}->{floor_name}"
        score = round(score, 2)
        t = self.cfg.thresholds
        level = "critical" if score >= t["critical"] else "high" if score >= t["high"] else "medium" if score >= t["medium"] else "low"
        needs_review = level in ("high", "critical") or any(v.severity in self.cfg.review_severities for v in violations)
        return RiskResult(score, level, needs_review, {"policies": policies, "raw": round(raw, 3), "floor": floor_applied, "worst": worst})

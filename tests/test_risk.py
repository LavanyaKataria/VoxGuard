import itertools
import random

import pytest

from src.models.results import Violation
from src.risk import RiskScorer


def V(policy="VG-FIN-001", sev="high", i=0, rule="R"):
    return Violation("c", policy, "cat", f"{rule}{i}", sev, i, "agent", "ev", "ex", f"fp{policy}{sev}{i}{rule}")


@pytest.fixture()
def sc(cfg):
    return RiskScorer(cfg)


def test_no_violations_is_none(sc):
    r = sc.score([])
    assert (r.score, r.level, r.needs_review) == (0.0, "none", False)


def test_single_findings_exact_formula(sc):
    assert sc.score([V(sev="low")]).score == 5
    assert sc.score([V(sev="medium")]).score == 15
    assert sc.score([V(sev="high")]).score == 35   # criticality 1.0
    r = sc.score([V("VG-PII-001", "critical")])     # criticality 1.2 -> 72
    assert r.score == 72 and r.level == "critical"


def test_repeat_decay_within_policy(sc):
    r = sc.score([V(sev="high", i=0), V(sev="high", i=1), V(sev="high", i=2)])
    assert r.score == pytest.approx(35 * (1 + 0.5 + 0.25))


def test_across_policies_adds_and_caps(sc):
    r = sc.score([V("VG-FIN-001", "high"), V("VG-CLM-001", "high")])
    assert r.score == pytest.approx(35 + 0.9 * 35)
    many = [V("VG-PII-001", "critical", i) for i in range(5)] + [V("VG-ESC-001", "critical")]
    assert sc.score(many).score == 100


def test_floors_prevent_dilution(sc):
    r = sc.score([V("VG-CLM-001", "high")])   # 0.9*35 = 31.5 -> already >= medium(20)
    assert r.level == "medium" and r.needs_review
    r2 = sc.score([V("VG-CLM-001", "critical")])  # 0.9*60 = 54 >= high
    assert r2.level == "high"
    assert sc.score([V("VG-CLM-001", "low")]).level == "low"


def test_needs_review_rules(sc):
    assert not sc.score([V(sev="low")]).needs_review
    assert not sc.score([V(sev="medium")]).needs_review
    assert sc.score([V(sev="high")]).needs_review
    assert sc.score([V(sev="critical")]).needs_review


def test_levels_by_threshold(sc):
    assert sc.score([V(sev="medium"), V(sev="medium", i=1)]).level == "medium"  # 22.5
    assert sc.score([V(sev="high"), V("VG-SAF-001", "medium")]).level in ("high",)  # 35+16.5


def test_monotonic_adding_violation_never_lowers_score(sc):
    rng = random.Random(0)
    pols = ["VG-FIN-001", "VG-PII-001", "VG-CON-001", "VG-ESC-001", "VG-CLM-001", "VG-SAF-001"]
    for _ in range(300):
        vs = [V(rng.choice(pols), rng.choice(["low", "medium", "high", "critical"]), i) for i in range(rng.randint(0, 6))]
        extra = V(rng.choice(pols), rng.choice(["low", "medium", "high", "critical"]), 99)
        assert sc.score(vs + [extra]).score >= sc.score(vs).score


def test_order_independent(sc):
    vs = [V("VG-FIN-001", "high", 0), V("VG-FIN-001", "low", 1), V("VG-PII-001", "critical", 2)]
    base = sc.score(vs).score
    for perm in itertools.permutations(vs):
        assert sc.score(list(perm)).score == base


def test_breakdown_explains_score(sc):
    r = sc.score([V("VG-FIN-001", "high"), V("VG-PII-001", "critical")])
    assert set(r.breakdown["policies"]) == {"VG-FIN-001", "VG-PII-001"} and r.breakdown["worst"] == "critical"


def test_thresholds_are_configurable(raw_config):
    from src.config import load_policy_config
    raw_config["risk"]["thresholds"] = {"medium": 10, "high": 20, "critical": 30}
    s = RiskScorer(load_policy_config(raw_config))
    assert s.score([V(sev="medium")]).level == "medium"

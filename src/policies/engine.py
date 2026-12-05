"""Policy engine: turns a validated CallRecord into a deterministic list of Violations.

Determinism: rules run in config order; findings are sorted by
(turn_index, policy_id, rule_id, key) and de-duplicated by fingerprint.
Nothing here reads the clock, randomness, the network, or `record.labels`.
"""
from __future__ import annotations

import hashlib
import re
from typing import Optional

from ..config.policy_models import PolicyConfig, RuleSpec, PolicySpec
from ..models.records import CallRecord
from ..models.results import Violation
from .detectors import DETECTORS, CallContext, Finding, rx
from .textutils import redact_pii


class PolicyEngine:
    def __init__(self, config: PolicyConfig):
        self.config = config
        self.max_sentence = config.limits.max_sentence_chars
        self._rules: list[tuple[PolicySpec, RuleSpec, Optional[re.Pattern], Optional[re.Pattern]]] = []
        self._consent_params: Optional[dict] = None
        for pol in config.policies:
            if not pol.enabled:
                continue
            for rule in pol.rules:
                if not rule.enabled:
                    continue
                if "consent_request_patterns" in rule.params:
                    self._consent_params = rule.params
                pat = rx(rule.patterns) if rule.kind == "lexical" else None
                exc = rx(rule.exclusions) if rule.exclusions else None
                self._rules.append((pol, rule, pat, exc))

    def evaluate(self, record: CallRecord) -> list[Violation]:
        ctx = CallContext(record, self.max_sentence)
        if self._consent_params is not None:
            ctx.cache["_consent_params"] = self._consent_params
        found: dict[str, Violation] = {}
        for pol, rule, pat, exc in self._rules:
            if rule.kind == "lexical":
                findings = self._lexical(ctx, rule, pat, exc)
            else:
                if rule.detector in ("consent_missing", "consent_violation") and self._consent_params is None:
                    continue
                findings = DETECTORS[rule.detector](ctx, rule)  # type: ignore[index]
            for f in findings:
                v = self._to_violation(record.call_id, ctx, pol, rule, f)
                found.setdefault(v.fingerprint, v)
        return sorted(found.values(), key=lambda v: (v.turn_index, v.policy_id, v.rule_id, v.fingerprint))

    @staticmethod
    def _lexical(ctx: CallContext, rule: RuleSpec, pat: re.Pattern, exc: Optional[re.Pattern]) -> list[Finding]:
        out: list[Finding] = []
        for i, spk, _ in ctx.turns:
            if rule.speaker != "any" and spk != rule.speaker:
                continue
            for s in ctx.sentences(i):
                m = pat.search(s)
                if m and not (exc and exc.search(s)):
                    out.append(Finding(i, s.strip()[:300], m.group(0)[:80]))
                    break  # one finding per rule per turn
        return out

    @staticmethod
    def _to_violation(call_id: str, ctx: CallContext, pol: PolicySpec, rule: RuleSpec, f: Finding) -> Violation:
        fp = hashlib.sha256(f"{call_id}|{pol.policy_id}|{rule.rule_id}|{f.turn_index}|{f.key_suffix}".encode()).hexdigest()[:20]
        evidence = redact_pii(f.evidence) if f.redact else f.evidence
        expl = rule.explanation + (f" [{f.detail}]" if f.detail and not f.redact else (f" [{f.detail}]" if f.detail else ""))
        return Violation(
            call_id=call_id, policy_id=pol.policy_id, category=pol.category, rule_id=rule.rule_id,
            severity=f.severity or rule.severity, turn_index=f.turn_index, speaker=ctx.turns[f.turn_index][1],
            evidence=evidence, explanation=expl, fingerprint=fp, evidence_redacted=f.redact,
        )

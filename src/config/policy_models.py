"""Policy configuration schema (validated) + loader.

Invalid configuration fails fast with ConfigError: a safety auditor that runs
with a half-valid policy would silently under-detect.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]
SEVERITIES = ("low", "medium", "high", "critical")

KNOWN_DETECTORS = (
    "luhn_card", "aadhaar", "pan", "ssn", "credential_disclosure", "account_number",
    "consent_missing", "consent_violation", "escalation_missing",
)


class ConfigError(ValueError):
    """Raised when a policy configuration is invalid."""


class RuleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(min_length=2, max_length=48)
    kind: Literal["lexical", "detector"] = "lexical"
    detector: Optional[str] = None
    severity: Severity
    speaker: Literal["agent", "customer", "any"] = "agent"
    enabled: bool = True
    patterns: list[str] = Field(default_factory=list)
    exclusions: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=5)
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> "RuleSpec":
        if self.kind == "lexical":
            if not self.patterns:
                raise ValueError(f"lexical rule {self.rule_id} needs at least one pattern")
        else:
            if self.detector not in KNOWN_DETECTORS:
                raise ValueError(f"rule {self.rule_id}: unknown detector {self.detector!r}")
        regexes = list(self.patterns) + list(self.exclusions)
        for key, val in self.params.items():
            if key.endswith("_patterns") and isinstance(val, list):
                regexes += [p for p in val if isinstance(p, str)]
            if key == "triggers" and isinstance(val, list):
                for trig in val:
                    regexes += list(trig.get("patterns", [])) + list(trig.get("exclusions", []))
                    if trig.get("severity") not in SEVERITIES:
                        raise ValueError(f"rule {self.rule_id}: trigger severity invalid")
        for rx in regexes:
            try:
                re.compile(rx)
            except re.error as exc:
                raise ValueError(f"rule {self.rule_id}: invalid regex {rx!r}: {exc}") from exc
        return self


class PolicySpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_id: str = Field(min_length=3, max_length=32)
    category: str
    description: str
    criticality: float = Field(gt=0, le=5)
    enabled: bool = True
    rules: list[RuleSpec] = Field(min_length=1)


class RiskConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    severity_weights: dict[str, float]
    repeat_decay: float = Field(ge=0, lt=1)
    score_cap: float = Field(gt=0, le=100)
    thresholds: dict[str, float]  # medium / high / critical lower bounds
    review_severities: list[Severity] = ["high", "critical"]
    severity_floors: dict[str, str] = {"high": "medium", "critical": "high"}

    @field_validator("severity_weights")
    @classmethod
    def _weights(cls, v: dict[str, float]) -> dict[str, float]:
        if set(v) != set(SEVERITIES):
            raise ValueError(f"severity_weights must define exactly {SEVERITIES}")
        if any(w < 0 for w in v.values()):
            raise ValueError("severity weights must be >= 0")
        if not (v["low"] <= v["medium"] <= v["high"] <= v["critical"]):
            raise ValueError("severity weights must be non-decreasing with severity")
        return v

    @model_validator(mode="after")
    def _thresholds(self) -> "RiskConfig":
        t = self.thresholds
        if set(t) != {"medium", "high", "critical"}:
            raise ValueError("thresholds must define medium, high, critical")
        if not (0 < t["medium"] < t["high"] < t["critical"] <= self.score_cap):
            raise ValueError("thresholds must satisfy 0 < medium < high < critical <= score_cap")
        for sev, floor in self.severity_floors.items():
            if sev not in SEVERITIES or floor not in t:
                raise ValueError("severity_floors maps a severity to a threshold name")
        return self


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_record_chars: int = Field(default=2_000_000, gt=0)
    max_turns: int = Field(default=5000, gt=0)
    max_total_chars: int = Field(default=1_000_000, gt=0)
    max_sentence_chars: int = Field(default=1500, ge=200)


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str = Field(min_length=1, max_length=32)
    limits: Limits = Limits()
    risk: RiskConfig
    policies: list[PolicySpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> "PolicyConfig":
        pids = [p.policy_id for p in self.policies]
        if len(set(pids)) != len(pids):
            raise ValueError("duplicate policy_id")
        rids = [r.rule_id for p in self.policies for r in p.rules]
        if len(set(rids)) != len(rids):
            raise ValueError("duplicate rule_id")
        return self

    def fingerprint(self) -> str:
        blob = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()[:10]

    @property
    def policy_version(self) -> str:
        """Version label stored with every audit row: '<semver>+<content hash>'."""
        return f"{self.version}+{self.fingerprint()}"


def load_policy_config(source: Union[None, str, Path, dict[str, Any]] = None) -> PolicyConfig:
    """Load and validate a policy config (default built-in, JSON path, or dict)."""
    try:
        if source is None:
            from .default_policy import DEFAULT_POLICY_CONFIG
            data: Any = DEFAULT_POLICY_CONFIG
        elif isinstance(source, dict):
            data = source
        else:
            data = json.loads(Path(source).read_text(encoding="utf-8"))
        return PolicyConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid policy configuration: {exc}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read policy configuration: {exc}") from exc

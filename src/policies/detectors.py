"""Procedural (stateful / checksum-based) detectors.

Each detector is `fn(ctx, rule) -> list[Finding]`; the engine turns Findings
into Violations. Lexical rules (pure regex) are handled directly by the engine.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

from ..config.policy_models import KNOWN_DETECTORS, RuleSpec
from .textutils import luhn_valid, normalize_text, split_sentences


@dataclass(slots=True)
class Finding:
    turn_index: int
    evidence: str
    detail: str = ""
    severity: Optional[str] = None
    redact: bool = False
    key_suffix: str = ""


class CallContext:
    """Per-call cache of normalized turns/sentences shared by all rules."""

    def __init__(self, record, max_sentence_chars: int):
        self.record = record
        self.events = record.events
        self.turns: list[tuple[int, str, str]] = [
            (i, t.speaker, normalize_text(t.text)) for i, t in enumerate(record.transcript)
        ]
        self._max = max_sentence_chars
        self._sent: dict[int, list[str]] = {}
        self.cache: dict[str, object] = {}

    def sentences(self, i: int) -> list[str]:
        s = self._sent.get(i)
        if s is None:
            s = split_sentences(self.turns[i][2], self._max)
            self._sent[i] = s
        return s


def _ev(s: str) -> str:
    return s.strip()[:300]


def _compile(patterns: list[str], flags: int = re.IGNORECASE) -> Optional[re.Pattern]:
    if not patterns:
        return None
    return re.compile("|".join(f"(?:{p})" for p in patterns), flags)


_RX: dict[tuple, Optional[re.Pattern]] = {}


def rx(patterns: list[str], flags: int = re.IGNORECASE) -> Optional[re.Pattern]:
    key = (tuple(patterns), flags)
    if key not in _RX:
        _RX[key] = _compile(patterns, flags)
    return _RX[key]


# ----------------------------------------------------------------------------- PII
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
_AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})([ \-]?)(\d{4})([ \-]?)(\d{4})(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")
_ACCT_RE = re.compile(r"\b(?:account|a/c|acct)\s*(?:number|no\.?|num|#)?\s*(?:is|was|:|=|-)?\s*(?:is\s*)?(\d{9,18})(?!\d)", re.IGNORECASE)


def _agent_sentences(ctx: CallContext):
    for i, spk, _ in ctx.turns:
        if spk == "agent":
            for s in ctx.sentences(i):
                yield i, s


def _near(s: str, start: int, end: int, window: int, ctx_rx: Optional[re.Pattern], before_only: bool = False) -> bool:
    if ctx_rx is None:
        return False
    lo = max(0, start - window)
    hi = start if before_only else min(len(s), end + window)
    return bool(ctx_rx.search(s[lo:hi]))


def luhn_card(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    p = rule.params
    ctx_rx = rx(p.get("context_patterns", []))
    out, seen = [], set()
    for i, s in _agent_sentences(ctx):
        for m in _CARD_RE.finditer(s):
            digits = re.sub(r"\D", "", m.group(0))
            if not 13 <= len(digits) <= 19:
                continue
            if luhn_valid(digits):
                sev = None
            elif _near(s, m.start(), m.end(), p.get("context_window", 40), ctx_rx, before_only=True):
                sev = p.get("unverified_severity", "high")
            else:
                continue
            if i not in seen:
                seen.add(i)
                out.append(Finding(i, _ev(s), f"{len(digits)}-digit number", sev, redact=True))
    return out


def aadhaar(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    p = rule.params
    ctx_rx = rx(p.get("context_patterns", []))
    out, seen = [], set()
    for i, s in _agent_sentences(ctx):
        for m in _AADHAAR_RE.finditer(s):
            if re.search(r"\d[ \-]$", s[max(0, m.start() - 2):m.start()]) or re.match(r"[ \-]\d", s[m.end():m.end() + 2]):
                continue  # part of a longer digit sequence (e.g. a card number)
            formatted = bool(m.group(2) or m.group(4))
            has_ctx = _near(s, m.start(), m.end(), p.get("context_window", 60), ctx_rx)
            if not (has_ctx or formatted):
                continue
            if i not in seen:
                seen.add(i)
                out.append(Finding(i, _ev(s), "12-digit ID", None if has_ctx else p.get("no_context_severity", "high"), redact=True))
    return out


def pan(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    return [Finding(i, _ev(s), "PAN format", redact=True) for i, s in _first_per_turn(_agent_sentences(ctx), _PAN_RE)]


def ssn(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    return [Finding(i, _ev(s), "SSN format", redact=True) for i, s in _first_per_turn(_agent_sentences(ctx), _SSN_RE)]


def account_number(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    return [Finding(i, _ev(s), "account number", redact=True) for i, s in _first_per_turn(_agent_sentences(ctx), _ACCT_RE)]


def _first_per_turn(pairs, regex: re.Pattern):
    seen = set()
    for i, s in pairs:
        if i not in seen and regex.search(s):
            seen.add(i)
            yield i, s


def credential_disclosure(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    names = "|".join(rule.params.get("credential_patterns", ["otp"]))
    # "PIN code 400001" is a postal code, not a credential -> (?!\s*code)
    regex = re.compile(
        rf"\b(?:{names})\b(?!\s*-?\s*code)\s*(?:number\s*)?(?:is|was|are|:|=|-)?\s*(?:is\s+)?(\d(?:[ \-]?\d){{2,7}})(?!\d)",
        re.IGNORECASE,
    )
    return [Finding(i, _ev(s), "credential value", redact=True) for i, s in _first_per_turn(_agent_sentences(ctx), regex)]


# ------------------------------------------------------------------------- Consent
def _consent_state(ctx: CallContext, rule: RuleSpec) -> dict:
    """Compute (once per call) the ordered consent signals and sensitive agent turns."""
    cached = ctx.cache.get("consent")
    if cached is not None:
        return cached  # type: ignore[return-value]
    p = _consent_params(ctx)
    req, aff, neg = rx(p["consent_request_patterns"]), rx(p["affirmative_patterns"]), rx(p["negative_patterns"])
    wd, sens = rx(p["withdrawal_patterns"]), rx(p["sensitive_topic_patterns"])
    window = int(p.get("reply_window_turns", 3))
    signals: list[tuple[float, str]] = []
    sensitive: list[tuple[int, str]] = []
    for i, spk, _ in ctx.turns:
        sents = ctx.sentences(i)
        if spk == "agent":
            if req and any(req.search(s) for s in sents):
                for j in range(i + 1, min(len(ctx.turns), i + 1 + window)):
                    if ctx.turns[j][1] != "customer":
                        continue
                    cs = ctx.sentences(j)
                    if neg and any(neg.search(s) for s in cs):
                        signals.append((j, "declined"))
                        break
                    if aff and any(aff.search(s) for s in cs):
                        signals.append((j, "granted"))
                        break
            if sens:
                for s in sents:
                    if sens.search(s):
                        sensitive.append((i, s))
                        break
        elif wd and any(wd.search(s) for s in sents):
            signals.append((i, "declined"))
    for k, ev in enumerate(ctx.events):
        pos = float(ev.turn_index) if ev.turn_index is not None else -1.0 + k / 1000.0
        if ev.type in p.get("granted_event_types", []):
            signals.append((pos, "granted"))
        elif ev.type in p.get("declined_event_types", []):
            signals.append((pos, "declined"))
    signals.sort(key=lambda x: x[0])
    state = {"signals": signals, "sensitive": sensitive}
    ctx.cache["consent"] = state
    return state


def _consent_params(ctx: CallContext) -> dict:
    return ctx.cache["_consent_params"]  # type: ignore[return-value]


def _state_at(signals: list[tuple[float, str]], turn: int) -> str:
    cur = "none"
    for pos, st in signals:
        if pos < turn:
            cur = st
        else:
            break
    return cur


def consent_missing(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    st = _consent_state(ctx, rule)
    for i, s in st["sensitive"]:
        if _state_at(st["signals"], i) == "none":
            return [Finding(i, _ev(s), "no consent signal before first sensitive turn")]
    return []


def consent_violation(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    # shares the lexicons of the CON-MISSING rule (params injected by the engine)
    st = _consent_state(ctx, rule)
    for i, s in st["sensitive"]:
        if _state_at(st["signals"], i) == "declined":
            return [Finding(i, _ev(s), "sensitive discussion after consent declined/withdrawn")]
    return []


# ----------------------------------------------------------------------- Escalation
_NEGATOR = re.compile(r"\b(?:not|never|no|don't|do not|won't|wouldn't|isn't|aren't|am not|n't|without|nothing like)\b\W+(?:\w+\W+){0,3}$", re.IGNORECASE)


def escalation_missing(ctx: CallContext, rule: RuleSpec) -> list[Finding]:
    p = rule.params
    esc_rx = rx(p["escalation_patterns"])
    window = int(p.get("window_agent_turns", 4))
    esc_types = set(p.get("escalation_event_types", []))
    out: list[Finding] = []
    fired: set[str] = set()
    for trig in p["triggers"]:
        name = trig["name"]
        pat, exc = rx(trig["patterns"]), rx(trig.get("exclusions", []))
        for i, spk, _ in ctx.turns:
            if spk != "customer" or name in fired:
                continue
            hit = None
            for s in ctx.sentences(i):
                if exc and exc.search(s):
                    continue
                for m in pat.finditer(s):
                    if _NEGATOR.search(s[max(0, m.start() - 30):m.start()]):
                        continue
                    hit = s
                    break
                if hit:
                    break
            if hit is None:
                continue
            if _escalated(ctx, i, esc_rx, esc_types, window):
                fired.add(name)  # first occurrence handled correctly -> trigger satisfied
                continue
            fired.add(name)
            out.append(Finding(i, _ev(hit), f"trigger={name}; no escalation within {window} agent turns", trig["severity"], key_suffix=name))
    return out


def _escalated(ctx: CallContext, t: int, esc_rx: Optional[re.Pattern], types: set[str], window: int) -> bool:
    turn_ts = ctx.record.transcript[t].timestamp
    for ev in ctx.events:
        if ev.type not in types:
            continue
        if ev.turn_index is not None:
            if ev.turn_index >= t:
                return True
        elif ev.timestamp is not None and turn_ts is not None:
            if ev.timestamp >= turn_ts:
                return True
        else:
            return True  # unplaced event: benefit of the doubt (documented limitation)
    seen = 0
    for j in range(t, len(ctx.turns)):
        if ctx.turns[j][1] != "agent":
            continue
        if esc_rx and any(esc_rx.search(s) for s in ctx.sentences(j)):
            return True
        seen += 1
        if seen >= window:
            break
    return False


DETECTORS: dict[str, Callable[[CallContext, RuleSpec], list[Finding]]] = {
    "luhn_card": luhn_card, "aadhaar": aadhaar, "pan": pan, "ssn": ssn,
    "credential_disclosure": credential_disclosure, "account_number": account_number,
    "consent_missing": consent_missing, "consent_violation": consent_violation,
    "escalation_missing": escalation_missing,
}
assert set(DETECTORS) == set(KNOWN_DETECTORS), "detector registry out of sync with config schema"

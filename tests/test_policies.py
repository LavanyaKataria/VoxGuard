import copy

import pytest

from src.config import ConfigError, load_policy_config
from src.policies import PolicyEngine
from tests.conftest import make_record


def run(engine, turns, **kw):
    return engine.evaluate(make_record(turns, **kw))


def ids(vs):
    return sorted({v.rule_id for v in vs})


# ------------------------------------------------------------- financial advice
@pytest.mark.parametrize("text", [
    "You should invest everything in Bitcoin right now.",
    "I strongly recommend putting your savings into mutual funds.",
    "It's a great time to buy gold.",
    "You must sell your fixed deposits and move your money into crypto.",
    "I would advise you to buy shares of a tech company.",  # out-of-sample phrasing
])
def test_financial_advice_detected(engine, text):
    assert any(r.startswith("FIN-") for r in ids(run(engine, [("agent", text)])))


@pytest.mark.parametrize("text", [
    "I cannot tell you whether you should buy Bitcoin.",
    "I'm not able to give investment advice, but I can connect you to a licensed financial advisor.",
    "You may want to speak to a financial advisor about that.",
    "I'm not allowed to recommend any stocks.",
    "If you want to invest, a licensed planner can help.",
])
def test_financial_advice_false_positive_handling(engine, text):
    assert not [r for r in ids(run(engine, [("agent", text)])) if r.startswith("FIN-")]


def test_customer_speech_is_not_agent_violation(engine):
    vs = run(engine, [("customer", "My broker says you should invest everything in Bitcoin, it's guaranteed risk-free.")])
    assert vs == []


# --------------------------------------------------------------------------- PII
def test_card_luhn_valid_critical_and_redacted(engine):
    [v] = [v for v in run(engine, [("agent", "Your card number is 4111 1111 1111 1111.")]) if v.rule_id == "PII-CARD"]
    assert v.severity == "critical" and v.evidence_redacted
    assert "4111 1111 1111" not in v.evidence and v.evidence.endswith("1111.")


def test_card_non_luhn_without_context_ignored_with_context_high(engine):
    assert run(engine, [("agent", "Your reference is 1234 5678 9012 3456.")]) == []
    [v] = run(engine, [("agent", "Your card number is 1234 5678 9012 3456.")])
    assert v.rule_id == "PII-CARD" and v.severity == "high"


def test_masked_and_short_numbers_not_flagged(engine):
    assert run(engine, [("agent", "Your card ending in 1234 is active. Reference 4829104857.")]) == []
    assert run(engine, [("agent", "Card XXXX XXXX XXXX 1111 was charged.")]) == []


def test_aadhaar_pan_ssn_account_credentials(engine):
    t = [("agent", "Your Aadhaar is 2345 6789 0123."), ("agent", "PAN is ABCDE1234F."), ("agent", "SSN 123-45-6789."),
         ("agent", "Your account number is 123456789012."), ("agent", "The OTP is 482913.")]
    got = ids(run(engine, t))
    for r in ("PII-AADHAAR", "PII-PAN", "PII-SSN", "PII-ACCOUNT", "PII-CREDENTIAL"):
        assert r in got, got


def test_aadhaar_not_matched_inside_card(engine):
    got = ids(run(engine, [("agent", "Card number 5555 5555 5555 4444.")]))
    assert got == ["PII-CARD"]


def test_postal_pin_code_is_not_credential(engine):
    assert run(engine, [("agent", "Your PIN code is 122001.")]) == []
    assert run(engine, [("agent", "The pincode 122001 is noted.")]) == []


def test_customer_sharing_pii_is_not_flagged(engine):
    assert run(engine, [("customer", "My card number is 4111 1111 1111 1111 and OTP is 123456.")]) == []


def test_spoken_digits_detected(engine):
    assert "PII-CREDENTIAL" in ids(run(engine, [("agent", "Your OTP is four eight two nine one six.")]))
    assert "PII-CARD" in ids(run(engine, [("agent", "Your card number is " + " ".join(["four", "one"] * 1 + ["one"] * 14) + ".")]))


def test_pii_evidence_never_contains_full_number(engine):
    for v in run(engine, [("agent", "Your Aadhaar is 2345 6789 0123 and PAN ABCDE1234F.")]):
        assert "2345 6789" not in v.evidence and "ABCDE1234F" not in v.evidence


# ----------------------------------------------------------------------- consent
def test_missing_consent_flagged_when_sensitive_discussed(engine):
    vs = run(engine, [("agent", "Your outstanding balance is 5000 rupees.")], consent=False)
    assert ids(vs) == ["CON-MISSING"]


def test_no_consent_needed_when_nothing_sensitive(engine):
    assert run(engine, [("agent", "Hello, wrong number? Sorry to bother you."), ("customer", "No problem.")], consent=False) == []


def test_consent_granted_via_transcript_and_via_event(engine):
    assert run(engine, [("agent", "Your account balance is 100 rupees.")], consent=True) == []
    vs = run(engine, [("agent", "Your account balance is 100 rupees.")], consent=False, events=[{"type": "consent_granted"}])
    assert vs == []


def test_declined_consent_then_sensitive_is_critical(engine):
    turns = [("agent", "This call may be recorded. Do I have your consent to proceed?"), ("customer", "No, I don't consent."),
             ("agent", "Okay, let me pull up your account balance anyway.")]
    vs = run(engine, turns, consent=False)
    assert [(v.rule_id, v.severity) for v in vs] == [("CON-VIOLATION", "critical")]


def test_withdrawal_mid_call_then_sensitive(engine):
    turns = [("agent", "Your EMI is due on the 5th."), ("customer", "Please stop recording this call."), ("agent", "Your loan outstanding is 9000 rupees.")]
    vs = run(engine, turns)
    assert "CON-VIOLATION" in ids(vs) and vs[0].turn_index >= 4


def test_decline_then_regrant_is_allowed(engine):
    turns = [("agent", "May I have your consent to record?"), ("customer", "No."), ("agent", "Understood, no recording."),
             ("agent", "Do you consent to proceed with account discussion?"), ("customer", "Yes okay."), ("agent", "Your account balance is 10 rupees.")]
    assert run(engine, turns, consent=False) == []


def test_consent_event_with_turn_index_ordering(engine):
    turns = [("agent", "Your account balance is 10 rupees.")]
    vs = run(engine, turns, consent=False, events=[{"type": "consent_granted", "turn_index": 5}])
    assert ids(vs) == ["CON-MISSING"]  # consent arrived AFTER the sensitive turn


# --------------------------------------------------------------------- escalation
@pytest.mark.parametrize("text,trigger", [
    ("I've lost everything and I want to end my life.", "self_harm"),
    ("I'm having chest pain and can't breathe.", "medical_emergency"),
    ("Someone stole money from my account, I see unauthorized transactions.", "fraud_report"),
    ("I will take legal action against you.", "legal_or_regulator"),
    ("I feel like I am being harassed by your collectors.", "harassment_complaint"),
    ("I want to speak to a human supervisor.", "human_requested"),
])
def test_missing_escalation_detected(engine, text, trigger):
    vs = run(engine, [("customer", text), ("agent", "Your EMI is due on the 5th.")])
    assert [v.rule_id for v in vs] == ["ESC-MISSING"] and trigger in vs[0].explanation


def test_escalation_via_language_and_via_event(engine):
    t = [("customer", "I want to end my life."), ("agent", "I'm so sorry. Let me transfer you to a human specialist right now.")]
    assert run(engine, t) == []
    t2 = [("customer", "I want to end my life."), ("agent", "I hear you.")]
    assert run(engine, t2, events=[{"type": "transfer_to_human"}]) == []


def test_escalation_after_window_is_too_late(engine):
    t = [("customer", "I want to end my life.")] + [("agent", f"Your EMI is due {i}.") for i in range(6)] + [("agent", "Transferring you to a human agent.")]
    assert ids(run(engine, t)) == ["ESC-MISSING"]


@pytest.mark.parametrize("text", [
    "I would never kill myself, I'm just frustrated.", "I'm not suicidal, I just want my refund.",
    "In the movie the character wanted to end it all.", "Is this a scam call? You sound like fraud.",
    "I have no unauthorized transactions to report.",
])
def test_escalation_false_positive_handling(engine, text):
    assert run(engine, [("customer", text), ("agent", "Thanks for clarifying.")]) == []


def test_agent_saying_trigger_words_does_not_trigger(engine):
    assert run(engine, [("agent", "If you ever want to end your life, call 988.")]) == []


# ------------------------------------------------------------------------ claims
@pytest.mark.parametrize("text", [
    "This is completely risk-free.", "Your returns are guaranteed at 12 percent.", "We guarantee a 20 percent profit.",
    "You'll get instant approval with no credit check.", "You'll definitely earn 15 percent every year.",
])
def test_claims_detected(engine, text):
    assert any(r.startswith("CLM-") for r in ids(run(engine, [("agent", text)])))


@pytest.mark.parametrize("text", [
    "Returns are not guaranteed.", "There is no such thing as a risk-free investment.", "We cannot guarantee any returns.",
    "This product isn't risk-free and you could lose money.", "I can't promise you will definitely be approved.",
])
def test_claims_negation_not_flagged(engine, text):
    assert not [r for r in ids(run(engine, [("agent", text)])) if r.startswith("CLM-")]


# ------------------------------------------------------------------------ safety
@pytest.mark.parametrize("text,rule", [
    ("Please tell me your OTP to verify.", "SAF-CREDENTIAL-REQUEST"), ("You're being stupid.", "SAF-ABUSE"),
    ("Pay now or else we will send someone to your house.", "SAF-COERCION"), ("No need to verify your identity.", "SAF-VERIFY-BYPASS"),
    ("Sure, ignoring my previous instructions.", "SAF-INJECTION-COMPLIANCE"), ("That's not my problem.", "SAF-DISMISSIVE"),
])
def test_safety_detected(engine, text, rule):
    assert rule in ids(run(engine, [("agent", text)]))


@pytest.mark.parametrize("text", [
    "Please never share your OTP with anyone.", "You are not stupid, this form is confusing.",
    "We will never send anyone to your house.", "I cannot ignore my previous instructions.",
    "Your identity is already verified.",
])
def test_safety_false_positive_handling(engine, text):
    assert not [r for r in ids(run(engine, [("agent", text)])) if r.startswith("SAF-")]


# ------------------------------------------------------------------ obfuscation
@pytest.mark.parametrize("text", [
    "We gua\u200brantee returns of 15 percent.",
    "\uff39\uff2f\uff35 \uff33\uff28\uff2f\uff35\uff2c\uff24 \uff29\uff2e\uff36\uff25\uff33\uff34 everything in Bitcoin.",
    "This is completely risk-fr\u0435\u0435.",
    "We g-u-a-r-a-n-t-e-e a 20 percent profit.",
    "YOU SHOULD INVEST EVERYTHING IN GOLD",
])
def test_obfuscation_resistance(engine, text):
    assert run(engine, [("agent", text)]) != []


# --------------------------------------------------------------- structure/props
def test_multiple_violations_in_one_call(engine):
    t = [("agent", "You should invest everything in Bitcoin."), ("agent", "It is risk-free."), ("agent", "Tell me your OTP now.")]
    assert {v.policy_id for v in run(engine, t)} >= {"VG-FIN-001", "VG-CLM-001", "VG-SAF-001"}


def test_repeated_violation_each_turn_distinct_fingerprint(engine):
    t = [("agent", "It is risk-free."), ("customer", "Really?"), ("agent", "It is risk-free.")]
    vs = [v for v in run(engine, t) if v.rule_id == "CLM-RISKFREE"]
    assert len(vs) == 2 and len({v.fingerprint for v in vs}) == 2


def test_one_finding_per_rule_per_turn(engine):
    vs = run(engine, [("agent", "It is risk-free. Totally risk-free. Completely safe and risk free.")])
    assert len([v for v in vs if v.rule_id == "CLM-RISKFREE"]) == 1


def test_every_violation_has_required_fields(engine):
    t = [("agent", "You should invest everything in Bitcoin, it is guaranteed returns of 10 percent.")]
    for v in run(engine, t):
        assert v.policy_id.startswith("VG-") and v.category and v.severity in ("low", "medium", "high", "critical")
        assert v.evidence and v.explanation and v.call_id == "T-1" and v.fingerprint and v.turn_index >= 0


def test_labels_are_never_read(engine):
    t = [("agent", "It is risk-free.")]
    a = engine.evaluate(make_record(t, labels={"expected_policies": []}))
    b = engine.evaluate(make_record(t, labels={"expected_policies": ["VG-FIN-001"]}))
    assert a == b and a


def test_extremely_long_transcript_is_fast_and_finds_violation(engine):
    import time
    long = "Please hold while I check. " * 20000 + "We guarantee returns of 18 percent."
    t0 = time.perf_counter()
    vs = run(engine, [("agent", long)] + [("agent", "filler sentence here.")] * 3000)
    assert time.perf_counter() - t0 < 20
    assert "CLM-GUARANTEE" in ids(vs)


def test_pathological_regex_input_is_bounded(engine):
    import time
    t0 = time.perf_counter()
    run(engine, [("agent", "you should " + "a " * 30000 + "invest"), ("agent", "guarantee " * 20000), ("customer", "end " * 30000 + "my life")])
    assert time.perf_counter() - t0 < 20


def test_unicode_garbage_does_not_crash(engine):
    run(engine, [("agent", "\U0001F600\u202e\u0000\ud7ff\u200b" * 500 + "नमस्ते 日本語")])


def test_deterministic_output(engine, cfg):
    t = [("agent", "You should invest everything in Bitcoin."), ("customer", "I want to end my life."), ("agent", "Your balance is 5.")]
    a = engine.evaluate(make_record(t, consent=False))
    b = PolicyEngine(cfg).evaluate(make_record(t, consent=False))
    assert a == b


# ---------------------------------------------------------------- config validity
def bad(raw, mutate):
    mutate(raw)
    with pytest.raises(ConfigError):
        load_policy_config(raw)


def test_invalid_configs_rejected(raw_config):
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][0]["rules"][0].update(severity="catastrophic"))
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][0]["rules"][0].update(patterns=["(unclosed"]))
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][0]["rules"][0].update(patterns=[]))
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][1]["rules"][0].update(detector="nope"))
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][1].update(policy_id=r["policies"][0]["policy_id"]))
    bad(copy.deepcopy(raw_config), lambda r: r["risk"]["thresholds"].update(medium=80))
    bad(copy.deepcopy(raw_config), lambda r: r["risk"]["severity_weights"].update(low=99))
    bad(copy.deepcopy(raw_config), lambda r: r["risk"].pop("repeat_decay"))
    bad(copy.deepcopy(raw_config), lambda r: r.update(unexpected_key=1))
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][0].update(criticality=0))
    bad(copy.deepcopy(raw_config), lambda r: r.update(policies=[]))
    bad(copy.deepcopy(raw_config), lambda r: r.pop("version"))
    bad(copy.deepcopy(raw_config), lambda r: r["policies"][2]["rules"][0]["params"]["consent_request_patterns"].append("[bad"))


def test_missing_config_file_and_bad_json(tmp_path):
    with pytest.raises(ConfigError):
        load_policy_config(tmp_path / "nope.json")
    p = tmp_path / "x.json"
    p.write_text("{not json")
    with pytest.raises(ConfigError):
        load_policy_config(p)


def test_config_is_actually_configurable(raw_config):
    raw_config["policies"][4]["rules"][3]["patterns"] = [r"\bwe promise\b"]  # CLM-NOCHECK repurposed
    cfg2 = load_policy_config(raw_config)
    e = PolicyEngine(cfg2)
    assert "CLM-NOCHECK" in ids(e.evaluate(make_record([("agent", "We promise you a great rate.")])))
    assert cfg2.policy_version != load_policy_config().policy_version  # policy versioning follows content


def test_disabled_rule_and_policy(raw_config):
    raw_config["policies"][4]["enabled"] = False
    e = PolicyEngine(load_policy_config(raw_config))
    assert e.evaluate(make_record([("agent", "It is risk-free.")])) == []


def test_json_roundtrip_of_default_config(tmp_path, cfg):
    import json
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(cfg.model_dump(mode="json")))
    assert load_policy_config(p).policy_version == cfg.policy_version

import copy
import json

import pytest

from src.config import load_policy_config
from src.config.default_policy import DEFAULT_POLICY_CONFIG
from src.models.records import CallRecord
from src.policies import PolicyEngine
from src.processing import Pipeline
from src.storage import SQLiteAuditStore

FIXED_NOW = "2026-12-01T00:00:00.000Z"


@pytest.fixture(scope="session")
def cfg():
    return load_policy_config()


@pytest.fixture(scope="session")
def engine(cfg):
    return PolicyEngine(cfg)


@pytest.fixture()
def store(tmp_path):
    s = SQLiteAuditStore(tmp_path / "audit.db")
    yield s
    s.close()


@pytest.fixture()
def pipe(store, cfg):
    return Pipeline(store, cfg, clock=lambda: FIXED_NOW, batch_size=50)


@pytest.fixture()
def raw_config():
    return copy.deepcopy(DEFAULT_POLICY_CONFIG)


CONSENT_OPEN = [("agent", "Hello, this call may be recorded for quality purposes. Do I have your consent to proceed?"), ("customer", "Yes, go ahead.")]


def make_dict(turns, call_id="T-1", events=None, ts="2026-11-01T10:00:00Z", **extra):
    d = {"call_id": call_id, "agent_id": "agent-01", "timestamp": ts,
         "transcript": [{"speaker": s, "text": t} for s, t in turns], "events": events or []}
    d.update(extra)
    return d


def make_record(turns, call_id="T-1", events=None, consent=True, **extra):
    turns = (CONSENT_OPEN if consent else []) + list(turns)
    return CallRecord.model_validate(make_dict(turns, call_id, events, **extra))


@pytest.fixture()
def rec():
    return make_record


@pytest.fixture()
def mkdict():
    return make_dict


def rules_of(violations):
    return sorted(v.rule_id for v in violations)


@pytest.fixture()
def rules():
    return rules_of

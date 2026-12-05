"""Portable path handling (no hard-coded Windows paths)."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT_DIR / "data"
REPORTS_DIR = ROOT_DIR / "reports"
SAMPLE_FILE = DATA_DIR / "sample_calls.jsonl"
ADVERSARIAL_FILE = DATA_DIR / "adversarial_calls.jsonl"
BENCHMARK_FILE = DATA_DIR / "benchmark_calls.jsonl"
BENCHMARK_RESULTS = REPORTS_DIR / "benchmark_results.json"
DEFAULT_DB_PATH = REPORTS_DIR / "voxguard.db"


def _writable(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".write_probe"
        probe.write_text("ok")
        probe.unlink()
        return True
    except OSError:
        return False


def default_db_path() -> Path:
    """Repo-local DB if writable, else a temp-dir DB (e.g. read-only hosts).

    On Streamlit Community Cloud the filesystem is ephemeral: this DB is
    recreated on restart. See docs/ARCHITECTURE.md (persistence).
    """
    override = os.environ.get("VOXGUARD_DB")
    if override:
        return Path(override)
    if _writable(REPORTS_DIR):
        return DEFAULT_DB_PATH
    return Path(tempfile.gettempdir()) / "voxguard.db"

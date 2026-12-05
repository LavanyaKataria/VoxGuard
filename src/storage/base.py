"""Storage abstraction. The pipeline only depends on this interface, so a
persistent backend (Postgres, cloud SQL, ...) can replace SQLite without
touching detection, scoring or invariant logic."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from ..models.results import Analyzed, Quarantined


@dataclass(slots=True)
class SaveResult:
    call_id: str
    status: str  # processed | duplicate | conflict | failed
    message: str = ""


class AuditStore(ABC):
    @abstractmethod
    def existing_hashes(self, call_ids: Sequence[str]) -> dict[str, str]: ...
    @abstractmethod
    def save_batch(self, items: Sequence[Analyzed], run_id: str, now: str) -> list[SaveResult]: ...
    @abstractmethod
    def record_quarantine(self, items: Sequence[Quarantined], run_id: str, now: str) -> None: ...
    @abstractmethod
    def record_error(self, *, run_id: str, call_id: Optional[str], content_hash: str, stage: str,
                     error_type: str, message: str, raw: str, recoverable: bool, now: str) -> bool: ...
    @abstractmethod
    def resolve_error(self, error_id: int, now: str, note: str) -> None: ...
    @abstractmethod
    def log_audit(self, event: str, call_id: Optional[str], detail: str, run_id: Optional[str], now: str) -> None: ...
    @abstractmethod
    def start_run(self, run_id: str, source: str, policy_version: str, now: str) -> None: ...
    @abstractmethod
    def finish_run(self, run_id: str, summary: dict[str, Any], now: str) -> None: ...
    @abstractmethod
    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]: ...
    @abstractmethod
    def close(self) -> None: ...

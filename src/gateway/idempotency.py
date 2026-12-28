"""Idempotency state machine with TTL expiry archiving for outcome_unknown records."""

from __future__ import annotations

import copy
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

IdempotencyKey = tuple[str, str, str, str, str]

STATE_IN_FLIGHT = "in_flight"
STATE_COMPLETED = "completed"
STATE_FAILED_BEFORE_PROVIDER = "failed_before_provider"
STATE_OUTCOME_UNKNOWN = "outcome_unknown"
STATE_FROZEN_EXPIRED_UNRECONCILED = "frozen_expired_unreconciled"


class IdempotencyConflictError(Exception):
    """Raised when the same idempotency key is reused with a different payload hash."""

    status_code: int = 409
    code: str = "idempotency_conflict"


class IdempotencyInFlightError(Exception):
    """Raised when a duplicate request arrives while the original is still in flight."""

    status_code: int = 409
    code: str = "idempotency_in_flight"


@dataclass
class IdempotencyRecord:
    key: IdempotencyKey
    payload_hash: str
    state: str
    status_code: int | None
    response_body: dict[str, Any] | None
    created_at: float
    expires_at: float
    reservation_id: str | None = None
    expired_unreconciled: bool = False


def _clone_record(record: IdempotencyRecord) -> IdempotencyRecord:
    return IdempotencyRecord(
        key=record.key,
        payload_hash=record.payload_hash,
        state=record.state,
        status_code=record.status_code,
        response_body=copy.deepcopy(record.response_body) if record.response_body is not None else None,
        created_at=record.created_at,
        expires_at=record.expires_at,
        reservation_id=record.reservation_id,
        expired_unreconciled=record.expired_unreconciled,
    )


class IdempotencyStore:
    """In-memory composite-key idempotency store with 24h default TTL."""

    def __init__(
        self,
        ttl_seconds: float = 86400.0,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._ttl_seconds = float(ttl_seconds)
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._records: dict[IdempotencyKey, IdempotencyRecord] = {}
        self._expired_archive: list[IdempotencyRecord] = []

    def begin(self, key: IdempotencyKey, payload_hash: str) -> tuple[str, IdempotencyRecord]:
        with self._lock:
            now = float(self._now_fn())
            existing = self._records.get(key)
            if existing is not None:
                if now >= existing.expires_at:
                    if existing.state == STATE_OUTCOME_UNKNOWN:
                        archived = _clone_record(existing)
                        archived.state = STATE_FROZEN_EXPIRED_UNRECONCILED
                        archived.expired_unreconciled = True
                        self._expired_archive.append(archived)
                    del self._records[key]
                else:
                    if existing.payload_hash != payload_hash:
                        raise IdempotencyConflictError(
                            "Idempotency key reused with a different payload hash"
                        )
                    if existing.state == STATE_IN_FLIGHT:
                        raise IdempotencyInFlightError(
                            "A request with this idempotency key is already in flight"
                        )
                    if existing.state == STATE_OUTCOME_UNKNOWN:
                        return ("outcome_unknown", _clone_record(existing))
                    return ("replay", _clone_record(existing))

            record = IdempotencyRecord(
                key=key,
                payload_hash=payload_hash,
                state=STATE_IN_FLIGHT,
                status_code=None,
                response_body=None,
                created_at=now,
                expires_at=now + self._ttl_seconds,
                reservation_id=None,
                expired_unreconciled=False,
            )
            self._records[key] = record
            return ("new", _clone_record(record))

    def complete(
        self,
        key: IdempotencyKey,
        status_code: int,
        response_body: dict[str, Any],
    ) -> IdempotencyRecord:
        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise KeyError(f"Unknown idempotency key: {key!r}")
            record.state = STATE_COMPLETED
            record.status_code = status_code
            record.response_body = copy.deepcopy(response_body)
            return _clone_record(record)

    def fail_before_provider(
        self,
        key: IdempotencyKey,
        status_code: int,
        response_body: dict[str, Any],
    ) -> IdempotencyRecord:
        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise KeyError(f"Unknown idempotency key: {key!r}")
            record.state = STATE_FAILED_BEFORE_PROVIDER
            record.status_code = status_code
            record.response_body = copy.deepcopy(response_body)
            return _clone_record(record)

    def mark_outcome_unknown(
        self,
        key: IdempotencyKey,
        status_code: int,
        response_body: dict[str, Any],
        reservation_id: str | None,
    ) -> IdempotencyRecord:
        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise KeyError(f"Unknown idempotency key: {key!r}")
            record.state = STATE_OUTCOME_UNKNOWN
            record.status_code = status_code
            record.response_body = copy.deepcopy(response_body)
            record.reservation_id = reservation_id
            return _clone_record(record)

    def get(self, key: IdempotencyKey) -> IdempotencyRecord | None:
        with self._lock:
            record = self._records.get(key)
            return _clone_record(record) if record is not None else None

    def get_expired_archive(self) -> list[IdempotencyRecord]:
        with self._lock:
            return [_clone_record(rec) for rec in self._expired_archive]

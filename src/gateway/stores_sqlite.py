"""SQLite WAL-backed durable stores for idempotency and UTC-windowed budget reservations."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Literal

from gateway.budget import (
    BudgetExceededError,
    BudgetReservation,
    BudgetStoreUnavailableError,
    RECONCILABLE_STATES,
    utc_window_starts,
    validate_actual_cost_usd,
)
from gateway.idempotency import (
    IdempotencyConflictError,
    IdempotencyInFlightError,
    IdempotencyKey,
    IdempotencyRecord,
    STATE_COMPLETED,
    STATE_FAILED_BEFORE_PROVIDER,
    STATE_FROZEN_EXPIRED_UNRECONCILED,
    STATE_IN_FLIGHT,
    STATE_OUTCOME_UNKNOWN,
)


def _open_sqlite(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(path),
        timeout=5.0,
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def _key_to_cols(key: IdempotencyKey) -> tuple[str, str, str, str, str]:
    tenant_id, agent_id, env, endpoint, idem_key = key
    return (tenant_id, agent_id, env, endpoint, idem_key)


def _row_to_idem_record(row: sqlite3.Row) -> IdempotencyRecord:
    body_raw = row["response_body_json"]
    return IdempotencyRecord(
        key=(
            row["tenant_id"],
            row["agent_id"],
            row["env"],
            row["endpoint"],
            row["idempotency_key"],
        ),
        payload_hash=row["payload_hash"],
        state=row["state"],
        status_code=row["status_code"],
        response_body=json.loads(body_raw) if body_raw is not None else None,
        created_at=float(row["created_at"]),
        expires_at=float(row["expires_at"]),
        reservation_id=row["reservation_id"],
        expired_unreconciled=bool(row["expired_unreconciled"]),
    )


def _row_to_reservation(row: sqlite3.Row) -> BudgetReservation:
    return BudgetReservation(
        reservation_id=row["reservation_id"],
        budget_account_id=row["budget_account_id"],
        amount_usd=float(row["amount_usd"]),
        state=row["state"],
        reserved_at=float(row["reserved_at"]),
        actual_cost_usd=float(row["actual_cost_usd"]) if row["actual_cost_usd"] is not None else None,
    )


class SQLiteIdempotencyStore:
    """Durable SQLite WAL idempotency store matching IdempotencyStore's interface."""

    def __init__(
        self,
        db_path: str | Path,
        ttl_seconds: float = 86400.0,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._ttl_seconds = float(ttl_seconds)
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._conn = _open_sqlite(self._db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_records (
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    env TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    status_code INTEGER,
                    response_body_json TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    reservation_id TEXT,
                    expired_unreconciled INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, agent_id, env, endpoint, idempotency_key)
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS expired_archive (
                    archive_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    env TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    status_code INTEGER,
                    response_body_json TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    reservation_id TEXT,
                    expired_unreconciled INTEGER NOT NULL DEFAULT 1,
                    archived_at REAL NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def begin(self, key: IdempotencyKey, payload_hash: str) -> tuple[str, IdempotencyRecord]:
        tenant_id, agent_id, env, endpoint, idem_key = _key_to_cols(key)
        with self._lock:
            now = float(self._now_fn())
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT * FROM idempotency_records
                    WHERE tenant_id = ? AND agent_id = ? AND env = ? AND endpoint = ? AND idempotency_key = ?
                    """,
                    (tenant_id, agent_id, env, endpoint, idem_key),
                ).fetchone()
                if row is not None:
                    existing = _row_to_idem_record(row)
                    if now >= existing.expires_at:
                        if existing.state == STATE_OUTCOME_UNKNOWN:
                            self._conn.execute(
                                """
                                INSERT INTO expired_archive (
                                    tenant_id, agent_id, env, endpoint, idempotency_key,
                                    payload_hash, state, status_code, response_body_json,
                                    created_at, expires_at, reservation_id, expired_unreconciled, archived_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                                """,
                                (
                                    tenant_id,
                                    agent_id,
                                    env,
                                    endpoint,
                                    idem_key,
                                    existing.payload_hash,
                                    STATE_FROZEN_EXPIRED_UNRECONCILED,
                                    existing.status_code,
                                    json.dumps(existing.response_body)
                                    if existing.response_body is not None
                                    else None,
                                    existing.created_at,
                                    existing.expires_at,
                                    existing.reservation_id,
                                    now,
                                ),
                            )
                        self._conn.execute(
                            """
                            DELETE FROM idempotency_records
                            WHERE tenant_id = ? AND agent_id = ? AND env = ? AND endpoint = ? AND idempotency_key = ?
                            """,
                            (tenant_id, agent_id, env, endpoint, idem_key),
                        )
                    else:
                        if existing.payload_hash != payload_hash:
                            self._conn.execute("ROLLBACK")
                            raise IdempotencyConflictError(
                                "Idempotency key reused with a different payload hash"
                            )
                        if existing.state == STATE_IN_FLIGHT:
                            self._conn.execute("ROLLBACK")
                            raise IdempotencyInFlightError(
                                "A request with this idempotency key is already in flight"
                            )
                        self._conn.execute("COMMIT")
                        if existing.state == STATE_OUTCOME_UNKNOWN:
                            return ("outcome_unknown", existing)
                        return ("replay", existing)

                expires_at = now + self._ttl_seconds
                self._conn.execute(
                    """
                    INSERT INTO idempotency_records (
                        tenant_id, agent_id, env, endpoint, idempotency_key,
                        payload_hash, state, status_code, response_body_json,
                        created_at, expires_at, reservation_id, expired_unreconciled
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, NULL, 0)
                    """,
                    (
                        tenant_id,
                        agent_id,
                        env,
                        endpoint,
                        idem_key,
                        payload_hash,
                        STATE_IN_FLIGHT,
                        now,
                        expires_at,
                    ),
                )
                self._conn.execute("COMMIT")
                return (
                    "new",
                    IdempotencyRecord(
                        key=key,
                        payload_hash=payload_hash,
                        state=STATE_IN_FLIGHT,
                        status_code=None,
                        response_body=None,
                        created_at=now,
                        expires_at=expires_at,
                        reservation_id=None,
                        expired_unreconciled=False,
                    ),
                )
            except (IdempotencyConflictError, IdempotencyInFlightError):
                raise
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def _update_state(
        self,
        key: IdempotencyKey,
        state: str,
        status_code: int,
        response_body: dict[str, Any],
        reservation_id: str | None = None,
    ) -> IdempotencyRecord:
        tenant_id, agent_id, env, endpoint, idem_key = _key_to_cols(key)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE idempotency_records
                    SET state = ?, status_code = ?, response_body_json = ?,
                        reservation_id = COALESCE(?, reservation_id)
                    WHERE tenant_id = ? AND agent_id = ? AND env = ? AND endpoint = ? AND idempotency_key = ?
                    """,
                    (
                        state,
                        status_code,
                        json.dumps(response_body),
                        reservation_id,
                        tenant_id,
                        agent_id,
                        env,
                        endpoint,
                        idem_key,
                    ),
                )
                if cur.rowcount == 0:
                    self._conn.execute("ROLLBACK")
                    raise KeyError(f"Unknown idempotency key: {key!r}")
                row = self._conn.execute(
                    """
                    SELECT * FROM idempotency_records
                    WHERE tenant_id = ? AND agent_id = ? AND env = ? AND endpoint = ? AND idempotency_key = ?
                    """,
                    (tenant_id, agent_id, env, endpoint, idem_key),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_idem_record(row)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def complete(
        self,
        key: IdempotencyKey,
        status_code: int,
        response_body: dict[str, Any],
    ) -> IdempotencyRecord:
        return self._update_state(key, STATE_COMPLETED, status_code, response_body)

    def fail_before_provider(
        self,
        key: IdempotencyKey,
        status_code: int,
        response_body: dict[str, Any],
    ) -> IdempotencyRecord:
        return self._update_state(key, STATE_FAILED_BEFORE_PROVIDER, status_code, response_body)

    def mark_outcome_unknown(
        self,
        key: IdempotencyKey,
        status_code: int,
        response_body: dict[str, Any],
        reservation_id: str | None,
    ) -> IdempotencyRecord:
        return self._update_state(
            key, STATE_OUTCOME_UNKNOWN, status_code, response_body, reservation_id=reservation_id
        )

    def get(self, key: IdempotencyKey) -> IdempotencyRecord | None:
        tenant_id, agent_id, env, endpoint, idem_key = _key_to_cols(key)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM idempotency_records
                WHERE tenant_id = ? AND agent_id = ? AND env = ? AND endpoint = ? AND idempotency_key = ?
                """,
                (tenant_id, agent_id, env, endpoint, idem_key),
            ).fetchone()
            return _row_to_idem_record(row) if row is not None else None

    def get_expired_archive(self) -> list[IdempotencyRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM expired_archive ORDER BY archive_id ASC"
            ).fetchall()
            return [_row_to_idem_record(r) for r in rows]


class SQLiteBudgetStore:
    """Durable SQLite WAL budget store enforcing UTC_DAY/UTC_MONTH windows and strict reconciliation."""

    def __init__(
        self,
        db_path: str | Path,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._unavailable = False
        self._conn = _open_sqlite(self._db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS budget_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    budget_account_id TEXT NOT NULL,
                    amount_usd REAL NOT NULL,
                    actual_cost_usd REAL,
                    state TEXT NOT NULL,
                    reserved_at REAL NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )
            # Lightweight migration if an older table lacked reserved_at.
            cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(budget_reservations)").fetchall()
            }
            if "reserved_at" not in cols:
                self._conn.execute(
                    "ALTER TABLE budget_reservations ADD COLUMN reserved_at REAL NOT NULL DEFAULT 0.0"
                )
                self._conn.execute("UPDATE budget_reservations SET reserved_at = created_at")

            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_budget_account_state_reserved
                ON budget_reservations (budget_account_id, state, reserved_at);
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reconciliation_audit (
                    reconciliation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    reservation_id TEXT NOT NULL,
                    budget_account_id TEXT NOT NULL,
                    previous_state TEXT NOT NULL,
                    new_state TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actual_cost_usd REAL NOT NULL,
                    operator TEXT NOT NULL,
                    note TEXT NOT NULL,
                    reconciled_at REAL NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def set_unavailable(self, unavailable: bool) -> None:
        with self._lock:
            self._unavailable = bool(unavailable)

    def _ensure_available(self) -> None:
        if self._unavailable:
            raise BudgetStoreUnavailableError("Budget store is currently unavailable")

    def _committed_since_locked(self, account_id: str, window_start: float) -> float:
        spent_row = self._conn.execute(
            """
            SELECT COALESCE(SUM(actual_cost_usd), 0.0) AS total
            FROM budget_reservations
            WHERE budget_account_id = ?
              AND reserved_at >= ?
              AND state IN ('settled', 'reconciled_settled')
            """,
            (account_id, window_start),
        ).fetchone()
        held_row = self._conn.execute(
            """
            SELECT COALESCE(SUM(amount_usd), 0.0) AS total
            FROM budget_reservations
            WHERE budget_account_id = ?
              AND reserved_at >= ?
              AND state IN ('reserved', 'frozen', 'frozen_expired_unreconciled')
            """,
            (account_id, window_start),
        ).fetchone()
        return float(spent_row["total"]) + float(held_row["total"])

    def reserve(
        self,
        account_id: str,
        amount_usd: float,
        daily_limit_usd: float,
        monthly_limit_usd: float,
        max_per_request_usd: float,
    ) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            amount = float(amount_usd)
            if amount > float(max_per_request_usd) + 1e-12:
                raise BudgetExceededError(
                    f"Requested amount {amount:.6f} exceeds max_per_request {max_per_request_usd:.6f}"
                )
            now = float(self._now_fn())
            day_start, month_start = utc_window_starts(now)
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                daily_committed = self._committed_since_locked(account_id, day_start)
                if daily_committed + amount > float(daily_limit_usd) + 1e-12:
                    self._conn.execute("ROLLBACK")
                    raise BudgetExceededError(f"Daily budget limit exceeded for {account_id}")
                monthly_committed = self._committed_since_locked(account_id, month_start)
                if monthly_committed + amount > float(monthly_limit_usd) + 1e-12:
                    self._conn.execute("ROLLBACK")
                    raise BudgetExceededError(f"Monthly budget limit exceeded for {account_id}")
                reservation_id = f"res-{uuid.uuid4().hex}"
                self._conn.execute(
                    """
                    INSERT INTO budget_reservations (
                        reservation_id, budget_account_id, amount_usd, actual_cost_usd,
                        state, reserved_at, created_at
                    ) VALUES (?, ?, ?, NULL, 'reserved', ?, ?)
                    """,
                    (reservation_id, account_id, amount, now, now),
                )
                self._conn.execute("COMMIT")
                return BudgetReservation(
                    reservation_id=reservation_id,
                    budget_account_id=account_id,
                    amount_usd=amount,
                    state="reserved",
                    reserved_at=now,
                    actual_cost_usd=None,
                )
            except BudgetExceededError:
                raise
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def settle(self, reservation_id: str, actual_cost_usd: float) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
                if row["state"] != "reserved":
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Cannot settle reservation {reservation_id!r} in state {row['state']!r}"
                    )
                self._conn.execute(
                    """
                    UPDATE budget_reservations
                    SET state = 'settled', actual_cost_usd = ?
                    WHERE reservation_id = ?
                    """,
                    (float(actual_cost_usd), reservation_id),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_reservation(updated)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def release(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
                if row["state"] in RECONCILABLE_STATES:
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Cannot auto-release frozen reservation {reservation_id!r}; manual reconciliation required"
                    )
                if row["state"] != "reserved":
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Cannot release reservation {reservation_id!r} in state {row['state']!r}"
                    )
                self._conn.execute(
                    "UPDATE budget_reservations SET state = 'released' WHERE reservation_id = ?",
                    (reservation_id,),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_reservation(updated)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def freeze(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
                if row["state"] == "frozen":
                    self._conn.execute("COMMIT")
                    return _row_to_reservation(row)
                if row["state"] != "reserved":
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Cannot freeze reservation {reservation_id!r} in state {row['state']!r}"
                    )
                self._conn.execute(
                    "UPDATE budget_reservations SET state = 'frozen' WHERE reservation_id = ?",
                    (reservation_id,),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_reservation(updated)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def mark_expired_unreconciled(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
                if row["state"] == "frozen_expired_unreconciled":
                    self._conn.execute("COMMIT")
                    return _row_to_reservation(row)
                if row["state"] != "frozen":
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Cannot mark reservation {reservation_id!r} as frozen_expired_unreconciled from state {row['state']!r}"
                    )
                self._conn.execute(
                    "UPDATE budget_reservations SET state = 'frozen_expired_unreconciled' WHERE reservation_id = ?",
                    (reservation_id,),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_reservation(updated)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def reconcile(
        self,
        reservation_id: str,
        action: Literal["settle", "release"],
        actual_cost_usd: float | int | str | Decimal = 0.0,
        operator: str = "",
        note: str = "",
    ) -> BudgetReservation:
        if action not in ("settle", "release"):
            raise ValueError(f"Invalid reconcile action: {action!r}; expected 'settle' or 'release'")
        settled_cost = validate_actual_cost_usd(actual_cost_usd) if action == "settle" else 0.0
        with self._lock:
            self._ensure_available()
            now = float(self._now_fn())
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
                prev_state = row["state"]
                if prev_state not in RECONCILABLE_STATES:
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Cannot reconcile reservation {reservation_id!r} in state {prev_state!r}; "
                        "only 'frozen' or 'frozen_expired_unreconciled' are allowed"
                    )
                new_state = "reconciled_settled" if action == "settle" else "reconciled_released"
                self._conn.execute(
                    """
                    UPDATE budget_reservations
                    SET state = ?, actual_cost_usd = ?
                    WHERE reservation_id = ?
                    """,
                    (new_state, settled_cost, reservation_id),
                )
                self._conn.execute(
                    """
                    INSERT INTO reconciliation_audit (
                        reservation_id, budget_account_id, previous_state, new_state,
                        action, actual_cost_usd, operator, note, reconciled_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        reservation_id,
                        row["budget_account_id"],
                        prev_state,
                        new_state,
                        action,
                        settled_cost,
                        operator,
                        note,
                        now,
                    ),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_reservations WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_reservation(updated)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def get_spent_usd(self, account_id: str) -> float:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COALESCE(SUM(actual_cost_usd), 0.0) AS total
                FROM budget_reservations
                WHERE budget_account_id = ? AND state IN ('settled', 'reconciled_settled')
                """,
                (account_id,),
            ).fetchone()
            return float(row["total"])

    def get_frozen_usd(self, account_id: str) -> float:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COALESCE(SUM(amount_usd), 0.0) AS total
                FROM budget_reservations
                WHERE budget_account_id = ? AND state IN ('frozen', 'frozen_expired_unreconciled')
                """,
                (account_id,),
            ).fetchone()
            return float(row["total"])

    def get_frozen_reservations_count(self, budget_account_id: str | None = None) -> int:
        with self._lock:
            if budget_account_id is None:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM budget_reservations WHERE state IN ('frozen', 'frozen_expired_unreconciled')"
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM budget_reservations
                    WHERE budget_account_id = ? AND state IN ('frozen', 'frozen_expired_unreconciled')
                    """,
                    (budget_account_id,),
                ).fetchone()
            return int(row["cnt"])

    def list_frozen_reservations(self) -> list[BudgetReservation]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM budget_reservations
                WHERE state IN ('frozen', 'frozen_expired_unreconciled')
                ORDER BY reserved_at ASC
                """
            ).fetchall()
            return [_row_to_reservation(r) for r in rows]

    def get_reconciliation_audit(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM reconciliation_audit ORDER BY reconciliation_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

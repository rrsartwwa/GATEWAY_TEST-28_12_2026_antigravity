"""Budget reservation store with UTC_DAY/UTC_MONTH windows, fail-closed errors, and strict reconciliation."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Literal, Protocol

RECONCILABLE_STATES = frozenset({"frozen", "frozen_expired_unreconciled"})
COMMITTED_SPENT_STATES = frozenset({"settled", "reconciled_settled"})
COMMITTED_HELD_STATES = frozenset({"reserved", "frozen", "frozen_expired_unreconciled"})


class BudgetStoreUnavailableError(Exception):
    """Raised when the budget store is unavailable (HTTP 503, zero spend)."""

    status_code: int = 503
    code: str = "budget_store_unavailable"


class BudgetExceededError(Exception):
    """Raised when a request would exceed per-request, daily, or monthly budget (HTTP 429)."""

    status_code: int = 429
    code: str = "budget_exceeded"


@dataclass
class BudgetReservation:
    reservation_id: str
    budget_account_id: str
    amount_usd: float
    state: str  # "reserved" | "settled" | "released" | "frozen" | "frozen_expired_unreconciled" | "reconciled_settled" | "reconciled_released"
    reserved_at: float = 0.0
    actual_cost_usd: float | None = None


def validate_actual_cost_usd(value: float | int | str | Decimal) -> float:
    """Validate reconciliation settlement amount using Decimal (finite, non-negative)."""
    if isinstance(value, bool):
        raise ValueError(f"Invalid actual_cost_usd: boolean {value!r} is not allowed")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid actual_cost_usd: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"actual_cost_usd must be finite, got {value!r}")
    if dec < Decimal("0"):
        raise ValueError(f"actual_cost_usd cannot be negative, got {value!r}")
    return float(dec)


def utc_window_starts(now_epoch: float) -> tuple[float, float]:
    """Return (utc_day_start_epoch, utc_month_start_epoch) for a UTC epoch timestamp."""
    dt = datetime.fromtimestamp(float(now_epoch), tz=timezone.utc)
    day_start = datetime(dt.year, dt.month, dt.day, tzinfo=timezone.utc).timestamp()
    month_start = datetime(dt.year, dt.month, 1, tzinfo=timezone.utc).timestamp()
    return (day_start, month_start)


class BudgetStore(Protocol):
    def reserve(
        self,
        account_id: str,
        amount_usd: float,
        daily_limit_usd: float,
        monthly_limit_usd: float,
        max_per_request_usd: float,
    ) -> BudgetReservation: ...

    def settle(self, reservation_id: str, actual_cost_usd: float) -> BudgetReservation: ...

    def release(self, reservation_id: str) -> BudgetReservation: ...

    def freeze(self, reservation_id: str) -> BudgetReservation: ...

    def reconcile(
        self,
        reservation_id: str,
        action: Literal["settle", "release"],
        actual_cost_usd: float = 0.0,
        operator: str = "",
        note: str = "",
    ) -> BudgetReservation: ...

    def mark_expired_unreconciled(self, reservation_id: str) -> BudgetReservation: ...

    def get_spent_usd(self, account_id: str) -> float: ...

    def get_frozen_usd(self, account_id: str) -> float: ...

    def get_frozen_reservations_count(self, budget_account_id: str | None = None) -> int: ...


def _clone(res: BudgetReservation) -> BudgetReservation:
    return BudgetReservation(
        reservation_id=res.reservation_id,
        budget_account_id=res.budget_account_id,
        amount_usd=res.amount_usd,
        state=res.state,
        reserved_at=res.reserved_at,
        actual_cost_usd=res.actual_cost_usd,
    )


class InMemoryBudgetStore:
    """Thread-safe in-memory budget store enforcing UTC_DAY/UTC_MONTH windows and strict reconciliation."""

    def __init__(self, now_fn: Callable[[], float] | None = None) -> None:
        self._lock = threading.RLock()
        self._now_fn = now_fn or time.time
        self._unavailable = False
        self._reservations: dict[str, BudgetReservation] = {}
        self.reconciliation_audit: list[dict[str, Any]] = []

    def set_unavailable(self, unavailable: bool) -> None:
        with self._lock:
            self._unavailable = bool(unavailable)

    def _ensure_available(self) -> None:
        if self._unavailable:
            raise BudgetStoreUnavailableError("Budget store is currently unavailable")

    def _committed_since_locked(self, account_id: str, window_start: float) -> float:
        total = 0.0
        for r in self._reservations.values():
            if r.budget_account_id != account_id or r.reserved_at < window_start:
                continue
            if r.state in COMMITTED_SPENT_STATES:
                total += float(r.actual_cost_usd or 0.0)
            elif r.state in COMMITTED_HELD_STATES:
                total += float(r.amount_usd)
        return total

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
            daily_committed = self._committed_since_locked(account_id, day_start)
            if daily_committed + amount > float(daily_limit_usd) + 1e-12:
                raise BudgetExceededError(
                    f"Daily budget limit exceeded for {account_id}"
                )
            monthly_committed = self._committed_since_locked(account_id, month_start)
            if monthly_committed + amount > float(monthly_limit_usd) + 1e-12:
                raise BudgetExceededError(
                    f"Monthly budget limit exceeded for {account_id}"
                )
            reservation = BudgetReservation(
                reservation_id=f"res-{uuid.uuid4().hex}",
                budget_account_id=account_id,
                amount_usd=amount,
                state="reserved",
                reserved_at=now,
                actual_cost_usd=None,
            )
            self._reservations[reservation.reservation_id] = reservation
            return _clone(reservation)

    def settle(self, reservation_id: str, actual_cost_usd: float) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state != "reserved":
                raise ValueError(
                    f"Cannot settle reservation {reservation_id!r} in state {reservation.state!r}"
                )
            reservation.state = "settled"
            reservation.actual_cost_usd = float(actual_cost_usd)
            return _clone(reservation)

    def release(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state in RECONCILABLE_STATES:
                raise ValueError(
                    f"Cannot auto-release frozen reservation {reservation_id!r}; manual reconciliation required"
                )
            if reservation.state != "reserved":
                raise ValueError(
                    f"Cannot release reservation {reservation_id!r} in state {reservation.state!r}"
                )
            reservation.state = "released"
            return _clone(reservation)

    def freeze(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state == "frozen":
                return _clone(reservation)
            if reservation.state != "reserved":
                raise ValueError(
                    f"Cannot freeze reservation {reservation_id!r} in state {reservation.state!r}"
                )
            reservation.state = "frozen"
            return _clone(reservation)

    def mark_expired_unreconciled(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state == "frozen_expired_unreconciled":
                return _clone(reservation)
            if reservation.state != "frozen":
                raise ValueError(
                    f"Cannot mark reservation {reservation_id!r} as frozen_expired_unreconciled from state {reservation.state!r}"
                )
            reservation.state = "frozen_expired_unreconciled"
            return _clone(reservation)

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
        validated_cost = validate_actual_cost_usd(actual_cost_usd) if action == "settle" else 0.0
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state not in RECONCILABLE_STATES:
                raise ValueError(
                    f"Cannot reconcile reservation {reservation_id!r} in state {reservation.state!r}; "
                    "only 'frozen' or 'frozen_expired_unreconciled' are allowed"
                )
            prev_state = reservation.state
            if action == "settle":
                reservation.state = "reconciled_settled"
                reservation.actual_cost_usd = validated_cost
            else:
                reservation.state = "reconciled_released"
                reservation.actual_cost_usd = 0.0
            self.reconciliation_audit.append(
                {
                    "reservation_id": reservation_id,
                    "budget_account_id": reservation.budget_account_id,
                    "previous_state": prev_state,
                    "new_state": reservation.state,
                    "action": action,
                    "actual_cost_usd": validated_cost,
                    "operator": operator,
                    "note": note,
                    "reconciled_at": float(self._now_fn()),
                }
            )
            return _clone(reservation)

    def get_spent_usd(self, account_id: str) -> float:
        with self._lock:
            return float(
                sum(
                    float(r.actual_cost_usd or 0.0)
                    for r in self._reservations.values()
                    if r.budget_account_id == account_id and r.state in COMMITTED_SPENT_STATES
                )
            )

    def get_frozen_usd(self, account_id: str) -> float:
        with self._lock:
            return float(
                sum(
                    r.amount_usd
                    for r in self._reservations.values()
                    if r.budget_account_id == account_id and r.state in RECONCILABLE_STATES
                )
            )

    def get_frozen_reservations_count(self, budget_account_id: str | None = None) -> int:
        with self._lock:
            return sum(
                1
                for r in self._reservations.values()
                if r.state in RECONCILABLE_STATES
                and (budget_account_id is None or r.budget_account_id == budget_account_id)
            )

    def get_reservation(self, reservation_id: str) -> BudgetReservation | None:
        with self._lock:
            res = self._reservations.get(reservation_id)
            return _clone(res) if res is not None else None

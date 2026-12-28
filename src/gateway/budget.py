"""Budget reservation store with fail-closed unavailability and frozen reservations."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from typing import Protocol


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
    state: str  # "reserved" | "settled" | "released" | "frozen"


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

    def get_spent_usd(self, account_id: str) -> float: ...

    def get_frozen_usd(self, account_id: str) -> float: ...


class InMemoryBudgetStore:
    """Thread-safe in-memory budget store enforcing reserve/settle/release/freeze."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._unavailable = False
        self._reservations: dict[str, BudgetReservation] = {}
        self._spent_by_account: dict[str, float] = {}

    def set_unavailable(self, unavailable: bool) -> None:
        with self._lock:
            self._unavailable = bool(unavailable)

    def _ensure_available(self) -> None:
        if self._unavailable:
            raise BudgetStoreUnavailableError("Budget store is currently unavailable")

    def _committed_locked(self, account_id: str) -> float:
        spent = self._spent_by_account.get(account_id, 0.0)
        held = sum(
            r.amount_usd
            for r in self._reservations.values()
            if r.budget_account_id == account_id and r.state in ("reserved", "frozen")
        )
        return spent + held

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
            committed = self._committed_locked(account_id)
            if committed + amount > float(daily_limit_usd) + 1e-12:
                raise BudgetExceededError(
                    f"Daily budget limit exceeded for {account_id}"
                )
            if committed + amount > float(monthly_limit_usd) + 1e-12:
                raise BudgetExceededError(
                    f"Monthly budget limit exceeded for {account_id}"
                )
            reservation = BudgetReservation(
                reservation_id=f"res-{uuid.uuid4().hex}",
                budget_account_id=account_id,
                amount_usd=amount,
                state="reserved",
            )
            self._reservations[reservation.reservation_id] = reservation
            return BudgetReservation(
                reservation_id=reservation.reservation_id,
                budget_account_id=reservation.budget_account_id,
                amount_usd=reservation.amount_usd,
                state=reservation.state,
            )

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
            cost = float(actual_cost_usd)
            reservation.state = "settled"
            self._spent_by_account[reservation.budget_account_id] = (
                self._spent_by_account.get(reservation.budget_account_id, 0.0) + cost
            )
            return BudgetReservation(
                reservation_id=reservation.reservation_id,
                budget_account_id=reservation.budget_account_id,
                amount_usd=reservation.amount_usd,
                state=reservation.state,
            )

    def release(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state == "frozen":
                raise ValueError(
                    f"Cannot auto-release frozen reservation {reservation_id!r}; manual reconciliation required"
                )
            if reservation.state != "reserved":
                raise ValueError(
                    f"Cannot release reservation {reservation_id!r} in state {reservation.state!r}"
                )
            reservation.state = "released"
            return BudgetReservation(
                reservation_id=reservation.reservation_id,
                budget_account_id=reservation.budget_account_id,
                amount_usd=reservation.amount_usd,
                state=reservation.state,
            )

    def freeze(self, reservation_id: str) -> BudgetReservation:
        with self._lock:
            self._ensure_available()
            reservation = self._reservations.get(reservation_id)
            if reservation is None:
                raise KeyError(f"Unknown reservation_id: {reservation_id!r}")
            if reservation.state == "frozen":
                return BudgetReservation(
                    reservation_id=reservation.reservation_id,
                    budget_account_id=reservation.budget_account_id,
                    amount_usd=reservation.amount_usd,
                    state=reservation.state,
                )
            if reservation.state != "reserved":
                raise ValueError(
                    f"Cannot freeze reservation {reservation_id!r} in state {reservation.state!r}"
                )
            reservation.state = "frozen"
            return BudgetReservation(
                reservation_id=reservation.reservation_id,
                budget_account_id=reservation.budget_account_id,
                amount_usd=reservation.amount_usd,
                state=reservation.state,
            )

    def get_spent_usd(self, account_id: str) -> float:
        with self._lock:
            return float(self._spent_by_account.get(account_id, 0.0))

    def get_frozen_usd(self, account_id: str) -> float:
        with self._lock:
            return float(
                sum(
                    r.amount_usd
                    for r in self._reservations.values()
                    if r.budget_account_id == account_id and r.state == "frozen"
                )
            )

"""Controllable wrapper around InMemoryBudgetStore for Gate 14B negative tests."""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from gateway.budget import BudgetReservation, InMemoryBudgetStore


class MockBudgetStore:
    """Wrapper adding inspection helpers and tight limit overrides to InMemoryBudgetStore."""

    def __init__(self, inner: InMemoryBudgetStore | None = None) -> None:
        self._inner = inner if inner is not None else InMemoryBudgetStore()
        self._tracked: dict[str, BudgetReservation] = {}
        self.last_reservation_id: str | None = None
        self._daily_limit_override: float | None = None
        self._monthly_limit_override: float | None = None
        self._max_per_request_override: float | None = None

    def set_unavailable(self, unavailable: bool) -> None:
        self._inner.set_unavailable(unavailable)

    def set_limits(
        self,
        *,
        daily_limit_usd: float | None = None,
        monthly_limit_usd: float | None = None,
        max_per_request_usd: float | None = None,
    ) -> None:
        self._daily_limit_override = daily_limit_usd
        self._monthly_limit_override = monthly_limit_usd
        self._max_per_request_override = max_per_request_usd

    def clear_limits(self) -> None:
        self._daily_limit_override = None
        self._monthly_limit_override = None
        self._max_per_request_override = None

    def reserve(
        self,
        account_id: str,
        amount_usd: float,
        daily_limit_usd: float,
        monthly_limit_usd: float,
        max_per_request_usd: float,
    ) -> BudgetReservation:
        effective_daily = (
            self._daily_limit_override
            if self._daily_limit_override is not None
            else daily_limit_usd
        )
        effective_monthly = (
            self._monthly_limit_override
            if self._monthly_limit_override is not None
            else monthly_limit_usd
        )
        effective_max_per_req = (
            self._max_per_request_override
            if self._max_per_request_override is not None
            else max_per_request_usd
        )
        reservation = self._inner.reserve(
            account_id=account_id,
            amount_usd=amount_usd,
            daily_limit_usd=effective_daily,
            monthly_limit_usd=effective_monthly,
            max_per_request_usd=effective_max_per_req,
        )
        self._tracked[reservation.reservation_id] = reservation
        self.last_reservation_id = reservation.reservation_id
        return reservation

    def settle(self, reservation_id: str, actual_cost_usd: float) -> BudgetReservation:
        reservation = self._inner.settle(reservation_id, actual_cost_usd)
        self._tracked[reservation.reservation_id] = reservation
        return reservation

    def release(self, reservation_id: str) -> BudgetReservation:
        reservation = self._inner.release(reservation_id)
        self._tracked[reservation.reservation_id] = reservation
        return reservation

    def freeze(self, reservation_id: str) -> BudgetReservation:
        reservation = self._inner.freeze(reservation_id)
        self._tracked[reservation.reservation_id] = reservation
        return reservation

    def mark_expired_unreconciled(self, reservation_id: str) -> BudgetReservation:
        reservation = self._inner.mark_expired_unreconciled(reservation_id)
        self._tracked[reservation.reservation_id] = reservation
        return reservation

    def reconcile(
        self,
        reservation_id: str,
        action: Literal["settle", "release"],
        actual_cost_usd: float | int | str | Decimal = 0.0,
        operator: str = "",
        note: str = "",
    ) -> BudgetReservation:
        reservation = self._inner.reconcile(
            reservation_id,
            action=action,
            actual_cost_usd=actual_cost_usd,
            operator=operator,
            note=note,
        )
        self._tracked[reservation.reservation_id] = reservation
        return reservation

    def get_frozen_reservations_count(self, budget_account_id: str | None = None) -> int:
        return self._inner.get_frozen_reservations_count(budget_account_id)

    def get_spent_usd(self, account_id: str) -> float:
        return self._inner.get_spent_usd(account_id)

    def get_frozen_usd(self, account_id: str) -> float:
        return self._inner.get_frozen_usd(account_id)

    def spent(self, account_id: str) -> float:
        return self.get_spent_usd(account_id)

    def frozen(self, account_id: str) -> float:
        return self.get_frozen_usd(account_id)

    def reserved(self, account_id: str) -> float:
        return float(
            sum(
                r.amount_usd
                for r in self._tracked.values()
                if r.budget_account_id == account_id and r.state == "reserved"
            )
        )

    def released(self, account_id: str) -> float:
        return float(
            sum(
                r.amount_usd
                for r in self._tracked.values()
                if r.budget_account_id == account_id and r.state == "released"
            )
        )

    def released_count(self, account_id: str | None = None) -> int:
        return sum(
            1
            for r in self._tracked.values()
            if r.state == "released"
            and (account_id is None or r.budget_account_id == account_id)
        )

    def available(self, account_id: str, daily_limit_usd: float) -> float:
        return float(
            daily_limit_usd
            - self.spent(account_id)
            - self.frozen(account_id)
            - self.reserved(account_id)
        )

    def get_reservation(self, reservation_id: str) -> BudgetReservation | None:
        return self._tracked.get(reservation_id)

    def reservations(self, account_id: str | None = None) -> list[BudgetReservation]:
        if account_id is None:
            return list(self._tracked.values())
        return [r for r in self._tracked.values() if r.budget_account_id == account_id]

"""Operator CLI for reconciling frozen outcome_unknown budget reservations."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from gateway.budget import validate_actual_cost_usd
from gateway.stores_sqlite import SQLiteBudgetStore, SQLiteIdempotencyStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="List or reconcile frozen outcome_unknown reservations in SQLite WAL store."
    )
    parser.add_argument("--db", default="data/gateway.db", help="Path to SQLite gateway database.")
    parser.add_argument("--list", action="store_true", help="List frozen and expired-unreconciled reservations.")
    parser.add_argument("--reservation-id", help="Reservation ID to reconcile.")
    parser.add_argument("--action", choices=("settle", "release"), help="Reconciliation action.")
    parser.add_argument("--actual-cost", default="0", help="Actual cost USD (Decimal-validated, finite >= 0) when --action settle.")
    parser.add_argument("--operator", default="", help="Operator identity recorded in reconciliation_audit.")
    parser.add_argument("--note", default="", help="Reason/ticket note recorded in reconciliation_audit.")
    args = parser.parse_args(argv)

    budget_store = SQLiteBudgetStore(args.db)
    idem_store = SQLiteIdempotencyStore(args.db)
    try:
        if args.list:
            frozen = [
                {
                    "reservation_id": r.reservation_id,
                    "budget_account_id": r.budget_account_id,
                    "amount_usd": r.amount_usd,
                    "state": r.state,
                    "reserved_at": r.reserved_at,
                }
                for r in budget_store.list_frozen_reservations()
            ]
            archived = [
                {
                    "key": list(a.key),
                    "state": a.state,
                    "reservation_id": a.reservation_id,
                    "expired_unreconciled": a.expired_unreconciled,
                }
                for a in idem_store.get_expired_archive()
            ]
            print(json.dumps({"frozen_reservations": frozen, "expired_archive": archived}, indent=2))
            return 0

        if not args.reservation_id or not args.action:
            parser.error("Provide --list or both --reservation-id and --action")
        if not args.operator.strip():
            parser.error("--operator is required for reconciliation audit")

        if args.action == "settle":
            try:
                actual_cost = validate_actual_cost_usd(args.actual_cost)
            except ValueError as exc:
                parser.error(str(exc))
        else:
            actual_cost = 0.0

        updated = budget_store.reconcile(
            reservation_id=args.reservation_id,
            action=args.action,
            actual_cost_usd=actual_cost,
            operator=args.operator.strip(),
            note=args.note.strip(),
        )
        print(
            json.dumps(
                {
                    "reservation_id": updated.reservation_id,
                    "budget_account_id": updated.budget_account_id,
                    "state": updated.state,
                    "actual_cost_usd": updated.actual_cost_usd,
                    "remaining_frozen_count": budget_store.get_frozen_reservations_count(
                        updated.budget_account_id
                    ),
                },
                indent=2,
            )
        )
        return 0
    finally:
        budget_store.close()
        idem_store.close()


if __name__ == "__main__":
    raise SystemExit(main())

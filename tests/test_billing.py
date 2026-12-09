"""Unit tests for micro-USD PPE BillingLedger."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_SITE_FINGERPRINTED,
    EVENT_TECH_SIGNAL_EMITTED,
    BillingLedger,
    normalize_budget_micro_usd,
)


class TestBillingLedger(unittest.TestCase):
    def test_unlimited_and_non_finite_budgets(self) -> None:
        for raw in (None, "", float("inf"), float("-inf"), float("nan"), "inf"):
            self.assertIsNone(normalize_budget_micro_usd(raw))
            ledger = BillingLedger(max_budget_usd=raw)
            self.assertTrue(ledger.is_unlimited)
            self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))

    def test_finite_budget_accounting_and_soft_stop(self) -> None:
        # $0.015 = 15,000 micro-USD
        ledger = BillingLedger(max_budget_usd=0.015)
        self.assertFalse(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))       # 5,000
        self.assertTrue(ledger.charge(EVENT_SITE_FINGERPRINTED, 1)) # +4,000 = 9,000
        self.assertEqual(ledger.max_affordable_units(EVENT_TECH_SIGNAL_EMITTED), 3) # 6,000 left
        self.assertTrue(ledger.charge(EVENT_TECH_SIGNAL_EMITTED, 3))
        self.assertEqual(ledger.total_micro_usd, 15_000)
        self.assertAlmostEqual(ledger.total_usd, 0.015, places=6)
        self.assertFalse(ledger.charge(EVENT_TECH_SIGNAL_EMITTED, 1))
        self.assertTrue(ledger.budget_stopped)


if __name__ == "__main__":
    unittest.main()

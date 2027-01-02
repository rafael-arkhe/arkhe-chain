import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from custodia.src.domain_state_machine import (
    CustodyLedgerEngine,
    CustodyStateError,
    OrderStatus,
    VoucherStatus,
)


class CustodyDomainStateMachineTests(unittest.TestCase):
    def test_idempotent_activation_and_chargeback_clawback(self) -> None:
        engine = CustodyLedgerEngine()
        self.assertFalse(engine.authority)
        engine.register_voucher("VOUCHER-01")
        engine.create_order(
            order_id="ORD-100",
            user_id="USR-1",
            expected_amount_cents=15_000,
            voucher_id="VOUCHER-01",
        )
        self.assertEqual(engine.voucher_status("VOUCHER-01"), VoucherStatus.RESERVED)

        order = engine.confirm_payment(
            order_id="ORD-100",
            payment_id="MP-PAY-999",
            paid_amount_cents=15_000,
            currency="BRL",
        )
        self.assertEqual(order.status, OrderStatus.ACTIVE)
        self.assertEqual(engine.voucher_status("VOUCHER-01"), VoucherStatus.REDEEMED)

        # Replay exato é idempotente; reutilização em outra ordem falha fechado.
        engine.confirm_payment(
            order_id="ORD-100",
            payment_id="MP-PAY-999",
            paid_amount_cents=15_000,
            currency="BRL",
        )
        engine.create_order(order_id="ORD-101", user_id="USR-2", expected_amount_cents=15_000)
        with self.assertRaises(CustodyStateError):
            engine.confirm_payment(
                order_id="ORD-101",
                payment_id="MP-PAY-999",
                paid_amount_cents=15_000,
                currency="BRL",
            )

        # Chargeback suspende custódia e executa clawback automático do voucher.
        engine.record_chargeback_or_refund(order_id="ORD-100", is_chargeback=True)
        self.assertEqual(order.status, OrderStatus.SUSPENDED_CHARGEBACK)
        self.assertEqual(engine.voucher_status("VOUCHER-01"), VoucherStatus.CLAWED_BACK)


if __name__ == "__main__":
    unittest.main()

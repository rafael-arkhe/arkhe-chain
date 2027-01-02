"""Modelo de domínio fail-closed derivado de `custodia/docs/REVISAO-CRITICA-ESCOPO.md`.

Resolve em código puro (biblioteca padrão Python, sem autoridade externa) as invariantes:
- Idempotência estrita por `(order_id, payment_id)` e validação exata de moeda/valor em centavos;
- Reserva atômica e precedência de 1 voucher ativo por ordem;
- Suspensão automática e *clawback* de voucher em caso de reembolso ou *chargeback*.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class CustodyStateError(ValueError):
    """Violação fail-closed de invariante do domínio de custódia."""


class OrderStatus(str, Enum):
    CREATED = "CREATED"
    ACTIVE = "ACTIVE"
    SUSPENDED_CHARGEBACK = "SUSPENDED_CHARGEBACK"
    REFUNDED = "REFUNDED"


class VoucherStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    RESERVED = "RESERVED"
    REDEEMED = "REDEEMED"
    CLAWED_BACK = "CLAWED_BACK"


@dataclass
class CustodyOrder:
    order_id: str
    user_id: str
    expected_amount_cents: int
    currency: str = "BRL"
    status: OrderStatus = OrderStatus.CREATED
    settled_payment_id: str | None = None
    attached_voucher_id: str | None = None


class CustodyLedgerEngine:
    """Motor determinístico em memória para validação das transições de custódia."""

    authority: bool = False

    def __init__(self) -> None:
        self._orders: dict[str, CustodyOrder] = {}
        self._seen_payments: dict[str, str] = {}
        self._vouchers: dict[str, VoucherStatus] = {}

    def register_voucher(self, voucher_id: str) -> None:
        if not voucher_id.strip():
            raise CustodyStateError("voucher_id vazio")
        if voucher_id in self._vouchers:
            raise CustodyStateError(f"voucher duplicado: {voucher_id}")
        self._vouchers[voucher_id] = VoucherStatus.AVAILABLE

    def create_order(
        self,
        *,
        order_id: str,
        user_id: str,
        expected_amount_cents: int,
        currency: str = "BRL",
        voucher_id: str | None = None,
    ) -> CustodyOrder:
        if not order_id.strip() or not user_id.strip():
            raise CustodyStateError("order_id e user_id são obrigatórios")
        if order_id in self._orders:
            raise CustodyStateError(f"order_id duplicado: {order_id}")
        if expected_amount_cents <= 0 or currency != "BRL":
            raise CustodyStateError("valor em centavos deve ser > 0 em moeda BRL")
        if voucher_id is not None:
            if self._vouchers.get(voucher_id) != VoucherStatus.AVAILABLE:
                raise CustodyStateError(f"voucher indisponível para reserva: {voucher_id}")
            self._vouchers[voucher_id] = VoucherStatus.RESERVED

        order = CustodyOrder(
            order_id=order_id,
            user_id=user_id,
            expected_amount_cents=expected_amount_cents,
            currency=currency,
            attached_voucher_id=voucher_id,
        )
        self._orders[order_id] = order
        return order

    def confirm_payment(
        self,
        *,
        order_id: str,
        payment_id: str,
        paid_amount_cents: int,
        currency: str,
    ) -> CustodyOrder:
        order = self._orders.get(order_id)
        if order is None:
            raise CustodyStateError(f"ordem inexistente: {order_id}")
        if not payment_id.strip():
            raise CustodyStateError("payment_id vazio")
        prev_order = self._seen_payments.get(payment_id)
        if prev_order is not None:
            if prev_order == order_id and order.settled_payment_id == payment_id:
                return order
            raise CustodyStateError(f"payment_id já vinculado a outra ordem: {payment_id}")
        if order.status != OrderStatus.CREATED:
            raise CustodyStateError(f"transição inválida a partir de {order.status}")
        if paid_amount_cents != order.expected_amount_cents or currency != order.currency:
            raise CustodyStateError("divergência fail-closed de valor ou moeda no pagamento")

        order.status = OrderStatus.ACTIVE
        order.settled_payment_id = payment_id
        self._seen_payments[payment_id] = order_id
        if order.attached_voucher_id is not None:
            self._vouchers[order.attached_voucher_id] = VoucherStatus.REDEEMED
        return order

    def record_chargeback_or_refund(self, *, order_id: str, is_chargeback: bool) -> CustodyOrder:
        order = self._orders.get(order_id)
        if order is None:
            raise CustodyStateError(f"ordem inexistente: {order_id}")
        if order.status != OrderStatus.ACTIVE:
            raise CustodyStateError("apenas ordens ativas podem sofrer estorno ou chargeback")
        order.status = (
            OrderStatus.SUSPENDED_CHARGEBACK if is_chargeback else OrderStatus.REFUNDED
        )
        if order.attached_voucher_id is not None:
            self._vouchers[order.attached_voucher_id] = VoucherStatus.CLAWED_BACK
        return order

    def voucher_status(self, voucher_id: str) -> VoucherStatus:
        if voucher_id not in self._vouchers:
            raise CustodyStateError(f"voucher inexistente: {voucher_id}")
        return self._vouchers[voucher_id]

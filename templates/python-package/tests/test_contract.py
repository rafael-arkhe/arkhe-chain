"""Testes consumidores de contrato para o template de pacote Python."""

from __future__ import annotations

import pytest
from arkhe_service_template import ServiceContractError, validate_request_id


def test_validate_request_id_accepts_non_empty_value() -> None:
    assert validate_request_id("  req-001  ") == "req-001"


def test_validate_request_id_rejects_blank_value_fail_closed() -> None:
    with pytest.raises(ServiceContractError, match="vazio"):
        validate_request_id("   ")

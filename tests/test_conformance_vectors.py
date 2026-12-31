"""Official Paymos SDK conformance contract tests (20/20 pinned vectors)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from paymos_debug_toolbar.catalog import (
    API_BASE_URL,
    HTTP_ERROR_CATEGORIES,
    validate_checkout_url,
)
from paymos_debug_toolbar.problem_details import parse_problem_details
from paymos_debug_toolbar.signer import sha256_body_hash, sign_request
from paymos_debug_toolbar.webhook import (
    parse_webhook_event,
    sign_webhook_payload,
    verify_webhook_signature_detailed,
)

CONTRACT_PATH = Path(__file__).parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"
CONTRACT: dict[str, Any] = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def test_contract_fixture_sha256_matches_canonical_source() -> None:
    actual = hashlib.sha256(CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert actual == EXPECTED_CONTRACT_SHA256
    assert CONTRACT["base_url"] == API_BASE_URL
    for status_str, category in CONTRACT["errors"].items():
        assert HTTP_ERROR_CATEGORIES[int(status_str)] == category


def test_signing_vector_post_with_body() -> None:
    vec = CONTRACT["vectors"]["post_signing"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == vec["signature"] == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_signing_vector_post_empty_body() -> None:
    vec = CONTRACT["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""

    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"] == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]


def test_signing_vector_get_query_sorting() -> None:
    vec = CONTRACT["vectors"]["get_query_signing"]
    signed_from_str = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed_from_str.signature == vec["signature"] == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    signed_from_dict = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        {"status": ["paid_over", "paid"], "project_id": "prj/a", "limit": 50},
        "",
    )
    assert signed_from_dict.signature == vec["signature"]


def test_canonical_webhook_dual_v1_vector() -> None:
    vec = CONTRACT["vectors"]["webhook"]
    computed = sign_webhook_payload(vec["secret"], vec["timestamp"], vec["raw_body"])
    assert computed == vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

    result = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert result.valid is True
    assert result.matched_index == 1
    assert result.matched_secret_slot == "primary"
    assert result.signature_count == 2

    event = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.version == 1
    assert event.data["invoice_id"] == "inv_123"


@pytest.mark.parametrize(
    "vector",
    CONTRACT["vectors"]["ton_webhooks"]["vectors"],
    ids=lambda v: v["name"],
)
def test_ton_webhook_vectors_all_16(vector: dict[str, Any]) -> None:
    ton_group = CONTRACT["vectors"]["ton_webhooks"]
    event = parse_webhook_event(
        vector["raw_body"],
        vector["header"],
        ton_group["secret"],
        now_seconds=ton_group["now"],
        require_known_event_type=True,
    )
    assert event.event_id == vector["event_id"]
    assert event.event_type == vector["event_type"]
    assert event.version == vector["version"]
    for expectation in vector["expect"]:
        node: Any = event.data
        for segment in expectation["path"]:
            node = node[segment]
        assert node == expectation["value"]


def test_contract_problem_details_and_invoice_checkout_urls() -> None:
    flat_raw = json.dumps(CONTRACT["vectors"]["problem_details"]["flat"])
    flat = parse_problem_details(flat_raw, expected_status=409)
    assert flat is not None
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi_raw = json.dumps(CONTRACT["vectors"]["problem_details"]["multi"])
    multi = parse_problem_details(multi_raw, expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (first_field_err,) = multi.errors
    assert first_field_err.code == "field_required"
    assert first_field_err.field == "address"
    assert first_field_err.message == "Required."

    invoices = CONTRACT["vectors"]["invoices"]
    for key in (
        "create_single_product",
        "create_multi_product",
        "legacy_without_products",
        "null_products",
    ):
        payment_url = invoices[key]["response"]["payment_url"]
        assert validate_checkout_url(payment_url) == payment_url

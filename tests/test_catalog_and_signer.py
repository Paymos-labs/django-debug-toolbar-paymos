"""Catalog, Hosted Checkout allowlist, strict API origin lock, and HMAC-SHA256 signer tests."""

from __future__ import annotations

import pytest

from paymos_debug_toolbar.catalog import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    asset_kind,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    currency_minor_units,
    is_deposit_network,
    is_gold_backed_asset,
    is_payment_channel_network,
    is_stablecoin,
    is_valid_checkout_url,
    is_webhook_event,
    is_withdrawal_network,
    validate_api_base_url,
    validate_checkout_url,
)
from paymos_debug_toolbar.signer import is_unsigned_route, sign_request


def test_canonical_assets_networks_fiats_statuses_and_events() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_CURRENCIES) == 5

    for coin in STABLECOINS:
        assert is_stablecoin(coin) is True
        assert is_gold_backed_asset(coin) is False
        assert asset_kind(coin) == "stablecoin"
        assert currency_minor_units(coin) == 2

    gold_asset = "XAUT"
    assert gold_asset not in STABLECOINS
    assert is_stablecoin(gold_asset) is False
    assert is_gold_backed_asset(gold_asset) is True
    assert asset_kind(gold_asset) == "gold_backed"
    assert currency_minor_units(gold_asset) == 6

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in ("NEAR", "SUI"):
        assert is_deposit_network(net) is True
        assert is_withdrawal_network(net) is False
        assert is_payment_channel_network(net) is False

    assert len(FIAT_CURRENCIES) == 45
    for z in ("JPY", "KRW", "VND", "CLP"):
        assert currency_minor_units(z) == 0
    for t in ("BHD", "KWD"):
        assert currency_minor_units(t) == 3
    assert currency_minor_units("USD") == 2
    assert currency_minor_units("EUR") == 2

    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18
    for ev in WEBHOOK_EVENTS:
        assert is_webhook_event(ev) is True
    assert is_webhook_event("invoice.unknown") is False


def test_monotonic_invoice_status_transitions() -> None:
    assert can_transition_invoice_status(InvoiceStatus.AWAITING_CLIENT, InvoiceStatus.AWAITING_PAYMENT) is True
    assert can_transition_invoice_status("awaiting_payment", "confirming") is True
    assert can_transition_invoice_status("confirming", "underpaid_waiting") is True
    assert can_transition_invoice_status("confirming", "paid") is True
    assert can_transition_invoice_status("paid", "paid") is True
    # Regressions must be rejected
    assert can_transition_invoice_status("confirming", "awaiting_payment") is False
    assert can_transition_invoice_status("paid", "confirming") is False
    assert can_transition_invoice_status("paid_over", "paid") is False
    assert can_transition_invoice_status("expired", "awaiting_payment") is False
    assert can_transition_invoice_status("cancelled", "paid") is False


def test_hosted_checkout_allowlist_and_benign_ids() -> None:
    for benign in ("inv_orders_live_1", "orders_live_1", "task_live_1", "inv_74BPZFhr9qy9Uz2fbRkdJX"):
        long_url = build_hosted_checkout_url(benign)
        short_url = build_hosted_checkout_url(benign, short=True)
        assert long_url == f"https://checkout.paymos.io/invoice/{benign}"
        assert short_url == f"https://pay.paymos.io/i/{benign}"
        assert validate_checkout_url(long_url) == long_url
        assert validate_checkout_url(short_url) == short_url

    rejected = [
        "https://checkout.paymos.io/invoice/pk_",
        "https://checkout.paymos.io/invoice/rk_",
        "https://checkout.paymos.io/invoice/sk_",
        "https://checkout.paymos.io/invoice/rs_",
        "https://checkout.paymos.io/invoice/whsec_",
        "https://checkout.paymos.io/invoice/wgt_",
        "https://checkout.paymos.io/invoice/pk_test_leak",
        "https://pay.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/i/inv_1",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://checkout.paymos.io./invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?foo=bar",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/inv_1%2Fadmin",
        "https://checkout.paymos.io/invoice/../admin",
        "http://checkout.paymos.io/invoice/inv_1",
        "javascript:alert(1)",
        "https://evil.example.com/invoice/inv_1",
    ]
    for bad in rejected:
        assert is_valid_checkout_url(bad) is False, f"Must reject {bad}"


def test_api_base_url_origin_lock_and_strict_loopback() -> None:
    assert validate_api_base_url("https://api.paymos.io") == API_BASE_URL
    assert validate_api_base_url("https://api.paymos.io/") == API_BASE_URL

    # Loopback rejected unless explicit bool allow_loopback_http is True
    for non_bool in (1, "true", ["yes"]):
        with pytest.raises(ValueError):
            validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=non_bool)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080")

    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:8000/", allow_loopback_http=True) == "http://localhost:8000"
    assert validate_api_base_url("http://[::1]:9000", allow_loopback_http=True) == "http://[::1]:9000"

    bad_loopbacks = [
        "http://0177.0.0.1:8080",          # octal IPv4
        "http://0x7f.0.0.1:8080",          # hex IPv4
        "http://2130706433:8080",          # integer IPv4
        "http://127.1:8080",               # shorthand IPv4
        "http://127.00.0.1:8080",          # leading zero octet
        "http://[::ffff:127.0.0.1]:8080",  # IPv4-mapped IPv6
        "http://[0:0:0:0:0:0:0:1]:8080",   # expanded IPv6
        "http://user:pass@127.0.0.1:8080", # userinfo
        "http://127.0.0.1:0",              # port 0
        "http://127.0.0.1:65536",          # port > 65535
        "http://127.0.0.1:080",            # leading zero port
        "http://127.0.0.1:8080/v1",        # non-root path
        "https://api.paymos.io:443",       # explicit port on prod host
        "https://api.paymos.io./",         # trailing dot
        "https://api.paymos.io/v1",        # path prefix
    ]
    for bad in bad_loopbacks:
        with pytest.raises(ValueError, match="."):
            validate_api_base_url(bad, allow_loopback_http=True)


def test_signer_route_role_env_and_6pass_smuggling_guards() -> None:
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/sandbox/time") is True
    assert is_unsigned_route("/v1/%252525252574ime") is True

    # Unsigned routes must never be signed
    for route in ("/v1/time", "/v1/sandbox/time", "/v1/%74ime", "/v1/%252525252574ime"):
        with pytest.raises(ValueError):
            sign_request("pk_test_k1", "sk_test_s1", 1700000000, "GET", route)

    # /v1/sandbox/balances requires rk_test_* (rejects pk_test_* and rk_live_*)
    signed_sb_bal = sign_request("rk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/sandbox/balances")
    assert signed_sb_bal.headers["Authorization"].startswith("HMAC-SHA256 rk_test_k1:")
    assert "[REDACTED]" in repr(signed_sb_bal)
    assert "sk_test_s1" not in repr(signed_sb_bal)

    with pytest.raises(ValueError):
        sign_request("pk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/sandbox/balances")
    with pytest.raises(ValueError):
        sign_request("rk_live_k1", "sk_live_s1", 1700000000, "GET", "/v1/sandbox/balances")

    # Matrix params, double slashes, widget key, live/test mismatch, foreign anchored prefixes
    bad_calls = [
        ("pk_test_k1", "sk_test_s1", "/v1/invoices;admin=1"),
        ("pk_test_k1", "sk_test_s1", "/v1//invoices"),
        ("wgt_test_k1", "sk_test_s1", "/v1/invoices"),
        ("pk_live_k1", "sk_test_s1", "/v1/invoices"),
        ("pk_test_k1", "sk_live_s1", "/v1/invoices"),
        ("pk_test_k1", "rs_test_s1", "/v1/invoices"),
        ("pk_test_k1", "sk_test_s1", "/v1/invoices/pk_"),
        ("pk_test_k1", "sk_test_s1", "/v1/invoices/sk_test_leak"),
        ("pk_test_k1", "sk_test_s1", "/v1/%2525252525252574ime"),  # >6-pass
    ]
    for k, s, p in bad_calls:
        with pytest.raises(ValueError):
            sign_request(k, s, 1700000000, "GET", p)

"""End-to-end integration tests against REAL Django + REAL django-debug-toolbar."""

from __future__ import annotations

import asyncio
import contextvars
import json
import re
import threading
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from django.test import AsyncClient, Client, override_settings

from paymos_debug_toolbar import (
    PaymosInstrumentedHTTPAdapter,
    PaymosUrllibHandler,
    get_active_recorder,
    make_async_httpx_event_hooks,
    make_httpx_event_hooks,
    record_api_call,
    record_webhook_delivery,
    reset_active_recorder,
    set_active_recorder,
    trace_paymos_request,
)
from paymos_debug_toolbar.panels import PaymosPanel, inspect_django_paymos_environment
from paymos_debug_toolbar.recorder import PaymosTraceRecorder
from paymos_debug_toolbar.webhook import build_webhook_signature_header

TEMPLATE_PATH = (
    Path(__file__).resolve().parent.parent
    / "paymos_debug_toolbar"
    / "templates"
    / "paymos_debug_toolbar"
    / "panels"
    / "paymos.html"
)


def _get_stored_panel_snapshot(req_id: str) -> Any:
    """[MEDIUM-5] Support BOTH DJDT 6.x (debug_toolbar.store.get_store) AND DJDT 4.3/5.x (DebugToolbar.fetch/_store)."""
    try:
        from debug_toolbar.store import get_store
    except ImportError:
        from debug_toolbar.toolbar import DebugToolbar

        toolbar = DebugToolbar.fetch(req_id) if hasattr(DebugToolbar, "fetch") else None
        if toolbar is not None:
            for panel in toolbar.panels:
                if panel.panel_id == "PaymosPanel":
                    return panel.get_stats()
        legacy_store = getattr(DebugToolbar, "_store", {})
        entry = legacy_store.get(req_id)
        if entry is not None and hasattr(entry, "panels"):
            for panel in entry.panels:
                if panel.panel_id == "PaymosPanel":
                    return panel.get_stats()
        return entry
    else:
        return get_store().panel(req_id, "PaymosPanel")


def _extract_request_id(html: str) -> str:
    match = re.search(r'data-request-id="([^"]+)"', html)
    if match is None:
        match = re.search(r'data-store-id="([^"]+)"', html)
    assert match is not None, f"Could not find toolbar store/request id in HTML: {html[:500]}"
    return match.group(1)


def test_real_djdt_middleware_renders_paymos_panel_and_history_store_is_secret_free() -> None:
    client = Client()
    response = client.get("/checkout/")
    assert response.status_code == 200
    body = response.content.decode("utf-8")

    # Toolbar injected with PaymosPanel button & dynamic nav_subtitle
    assert "PaymosPanel" in body
    assert "Paymos" in body
    assert "1 API call (18.5 ms) · 1 webhook" in body

    # Server-Timing header generated without leaking credentials
    server_timing = response.headers.get("Server-Timing", "")
    assert "PaymosPanel_paymos_api_time" in server_timing
    assert "pk_test_viewkey" not in server_timing
    assert "sk_test_viewsecret" not in server_timing

    # Render the panel body through django-debug-toolbar's real render_panel endpoint!
    req_id = _extract_request_id(body)
    panel_resp = client.get(
        "/__debug__/render_panel/",
        {"request_id": req_id, "store_id": req_id, "panel_id": "PaymosPanel"},
    )
    assert panel_resp.status_code == 200
    panel_json = json.loads(panel_resp.content.decode("utf-8"))
    panel_html = panel_json["content"]

    assert "/v1/invoices" in panel_html
    assert "https://api.paymos.io" in panel_html
    assert "HMAC-SHA256 (pk_test_****)" in panel_html
    assert "evt_toolbar_demo_1" in panel_html
    assert "invoice.paid" in panel_html
    assert "USDT, USDC, USD1, DAI" in panel_html
    assert "XAUT" in panel_html
    assert "NEAR, SUI" in panel_html

    # ZERO raw secret leakage in rendered panel HTML OR stored HistoryPanel snapshot!
    for forbidden in (
        "pk_test_viewkey",
        "sk_test_viewsecret",
        "pk_test_django_panel_demo",
        "sk_test_django_panel_secret",
        "whsec_endpoint_primary_1",
    ):
        assert forbidden not in body
        assert forbidden not in panel_html

    stored_panel = _get_stored_panel_snapshot(req_id)
    serialized_snapshot = json.dumps(stored_panel)
    assert "pk_test_****" in serialized_snapshot
    for forbidden in (
        "pk_test_viewkey",
        "sk_test_viewsecret",
        "pk_test_django_panel_demo",
        "sk_test_django_panel_secret",
        "whsec_endpoint_primary_1",
    ):
        assert forbidden not in serialized_snapshot


def test_template_has_zero_safe_filters_and_escapes_untrusted_xss() -> None:
    template_source = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert "|safe" not in template_source
    assert "| safe" not in template_source
    assert "autoescape off" not in template_source.lower()
    assert "<script" not in template_source.lower()

    client = Client()
    response = client.get("/xss-demo/")
    assert response.status_code == 200
    req_id = _extract_request_id(response.content.decode("utf-8"))

    panel_resp = client.get(
        "/__debug__/render_panel/",
        {"request_id": req_id, "store_id": req_id, "panel_id": "PaymosPanel"},
    )
    assert panel_resp.status_code == 200
    panel_html = json.loads(panel_resp.content.decode("utf-8"))["content"]

    # Untrusted HTML/script tags must be escaped, never rendered raw
    assert "<script>" not in panel_html
    assert "<img " not in panel_html
    assert "<svg " not in panel_html
    assert "&lt;script&gt;" in panel_html
    assert "&lt;svg onload=alert(3)&gt;" in panel_html

    # Secrets inside untrusted error/auth fields must be redacted
    assert "pk_test_rawsecret999" not in panel_html
    assert "SUPERSECRETSIG888" not in panel_html
    assert "sk_test_LEAKED99" not in panel_html


def test_real_djdt_async_asgi_views_isolate_concurrent_traces() -> None:
    async def _run_concurrent() -> tuple[str, str]:
        client_a = AsyncClient()
        client_b = AsyncClient()
        resp_a, resp_b = await asyncio.gather(
            client_a.get("/async-checkout/?tag=alpha"),
            client_b.get("/async-checkout/?tag=beta"),
        )
        assert resp_a.status_code == 200
        assert resp_b.status_code == 200
        id_a = _extract_request_id(resp_a.content.decode("utf-8"))
        id_b = _extract_request_id(resp_b.content.decode("utf-8"))
        assert id_a != id_b

        panel_a = await client_a.get(
            "/__debug__/render_panel/",
            {"request_id": id_a, "store_id": id_a, "panel_id": "PaymosPanel"},
        )
        panel_b = await client_b.get(
            "/__debug__/render_panel/",
            {"request_id": id_b, "store_id": id_b, "panel_id": "PaymosPanel"},
        )
        html_a = json.loads(panel_a.content.decode("utf-8"))["content"]
        html_b = json.loads(panel_b.content.decode("utf-8"))["content"]
        return html_a, html_b

    html_a, html_b = asyncio.run(_run_concurrent())
    assert "inv_async_alpha" in html_a
    assert "inv_async_beta" not in html_a
    assert "inv_async_beta" in html_b
    assert "inv_async_alpha" not in html_b


def test_concurrent_wsgi_threads_and_per_request_entry_cap() -> None:
    results: dict[str, list[str]] = {}

    def _worker(tag: str) -> None:
        with trace_paymos_request(max_entries=3) as rec:
            for idx in range(5):
                record_api_call(
                    method="GET",
                    path=f"/v1/invoices/inv_{tag}_{idx}",
                    status_code=200,
                    duration_ms=1.0,
                )
                record_webhook_delivery(
                    event_id=f"evt_{tag}_{idx}",
                    event_type="invoice.paid",
                    verification_status="valid",
                    secret_slot="primary",
                )
            stats = rec.to_stats()
            assert stats["summary"]["api_call_count"] == 3
            assert stats["dropped_api_calls"] == 2
            assert stats["summary"]["webhook_count"] == 3
            assert stats["dropped_webhook_deliveries"] == 2
            results[tag] = [c["path"] for c in stats["api_calls"]]

    t1 = threading.Thread(target=_worker, args=("t1",))
    t2 = threading.Thread(target=_worker, args=("t2",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert all("t1" in p and "t2" not in p for p in results["t1"])
    assert all("t2" in p and "t1" not in p for p in results["t2"])


def test_real_webhook_endpoint_populates_panel_and_handles_rotation() -> None:
    client = Client()
    payload = (
        '{"event_id":"evt_live_view_1","event_type":"payment_channel.deposit.confirmed",'
        '"version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","is_test":true}}'
    )
    sig = build_webhook_signature_header("whsec_endpoint_primary_1", 1700000000, payload)
    resp = client.post(
        "/webhooks/paymos/",
        data=payload,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    assert resp.status_code == 200
    assert json.loads(resp.content.decode("utf-8"))["slot"] == "primary"

    # Invalid signature produces RFC 9457 401
    bad_resp = client.post(
        "/webhooks/paymos/",
        data=payload,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE="t=1700000000,v1=" + ("0" * 64),
    )
    assert bad_resp.status_code == 401
    assert bad_resp["Content-Type"] == "application/problem+json; charset=utf-8"
    assert bad_resp["X-Content-Type-Options"] == "nosniff"
    assert bad_resp["Cache-Control"] == "no-store"


def test_opt_in_http_hooks_adapter_urllib_and_httpx() -> None:
    class _FakeAdapter:
        def send(self, request: Any, **kwargs: Any) -> Any:
            return SimpleNamespace(
                status_code=400,
                text='{"type":"about:blank","title":"Bad Request","status":400,"detail":"Invalid currency.","code":"validation"}',
            )

    with trace_paymos_request() as rec:
        adapter = PaymosInstrumentedHTTPAdapter(_FakeAdapter())
        req = SimpleNamespace(
            method="POST",
            url="https://api.paymos.io/v1/invoices?currency=USD",
            headers={
                "Authorization": "HMAC-SHA256 pk_test_adapter:RAWBASE64SIG",
                "X-Request-Timestamp": "1700000000",
            },
        )
        resp = adapter.send(req)
        assert resp.status_code == 400

        # urllib handler direct lifecycle test
        handler = PaymosUrllibHandler()
        ureq = urllib.request.Request(
            "https://api.paymos.io/v1/time",
            method="GET",
        )
        handler.https_request(ureq)
        handler.https_response(ureq, SimpleNamespace(status=200))

        # Sync httpx hooks
        hooks = make_httpx_event_hooks()
        hreq = SimpleNamespace(
            method="GET",
            url="https://api.paymos.io/v1/balances",
            headers={
                "Authorization": "HMAC-SHA256 rk_test_httpx:RAWBASE64SIG2",
                "X-Request-Timestamp": "1700000000",
            },
            extensions={},
        )
        hooks["request"][0](hreq)
        hooks["response"][0](SimpleNamespace(request=hreq, status_code=200, text="{}"))

        # Async httpx hooks
        async_hooks = make_async_httpx_event_hooks()
        areq = SimpleNamespace(
            method="POST",
            url="https://api.paymos.io/v1/refunds",
            headers={
                "Authorization": "HMAC-SHA256 pk_test_ahttpx:RAWBASE64SIG3",
                "X-Request-Timestamp": "1700000000",
            },
            extensions={},
        )

        async def _run_async_hook() -> None:
            await async_hooks["request"][0](areq)
            await async_hooks["response"][0](SimpleNamespace(request=areq, status_code=201, text="{}"))

        asyncio.run(_run_async_hook())

        stats = rec.to_stats()
        assert stats["summary"]["api_call_count"] == 4
        serialized = json.dumps(stats)
        assert "RAWBASE64SIG" not in serialized
        assert "pk_test_adapter" not in serialized
        assert "rk_test_httpx" not in serialized
        assert "pk_test_ahttpx" not in serialized
        assert "HMAC-SHA256 (pk_test_****)" in serialized
        assert "HMAC-SHA256 (rk_test_****)" in serialized


def test_environment_sanity_and_django_system_checks() -> None:
    clean_env = inspect_django_paymos_environment()
    assert clean_env["active_environment"] == "sandbox"
    assert clean_env["api_base_url"] == "https://api.paymos.io"
    assert clean_env["warnings"] == []
    assert PaymosPanel.run_checks() == []

    with override_settings(
        PAYMOS_API_KEY="wgt_test_wrong_key",
        PAYMOS_API_SECRET="sk_live_mism1",
        PAYMOS_PAYOUT_API_KEY="rk_test_mism_k1",
        PAYMOS_PAYOUT_API_SECRET="sk_live_mism2",
        PAYMOS_WEBHOOK_SECRET="",
        PAYMOS_PREVIOUS_WEBHOOK_SECRET="whsec_prev_only_1",
        PAYMOS_API_BASE_URL="https://evil.example.com",
    ):
        bad_env = inspect_django_paymos_environment()
        assert len(bad_env["warnings"]) >= 5
        serialized = json.dumps(bad_env)
        assert "wgt_test_wrong_key" not in serialized
        assert "sk_live_mism1" not in serialized
        assert "rk_test_mism_k1" not in serialized
        assert "sk_live_mism2" not in serialized
        assert "whsec_prev_only_1" not in serialized

        checks = PaymosPanel.run_checks()
        assert len(checks) == len(bad_env["warnings"])
        assert all(c.id.startswith("paymos_debug_toolbar.W") for c in checks)

    # [LOW-3] Stable fixed check IDs per warning category (never positional W001..W00N)
    with override_settings(PAYMOS_API_BASE_URL="https://evil.example.com"):
        base_only_checks = PaymosPanel.run_checks()
        assert [c.id for c in base_only_checks] == ["paymos_debug_toolbar.W012"]

    with override_settings(
        PAYMOS_API_KEY="wgt_test_wrong_key",
        PAYMOS_API_BASE_URL="https://evil.example.com",
    ):
        multi_checks = PaymosPanel.run_checks()
        ids = [c.id for c in multi_checks]
        assert "paymos_debug_toolbar.W002" in ids
        assert "paymos_debug_toolbar.W012" in ids


def test_url_userinfo_sensitive_query_params_mask_key_and_time_route_boundaries() -> None:
    """[HIGH-2], [MEDIUM-1], and [LOW-2] regression checks."""
    with trace_paymos_request() as rec:
        # URL userinfo + sensitive query params (including percent-encoded key)
        record_api_call(
            method="GET",
            host="https://admin:SuperSecretPass99@evil.example.com",
            path="/v1/timestamps",
            query=(
                "?api_key=RAW_API_KEY_1&secret=RAW_SEC_2&token=RAW_TOK_3"
                "&signature=RAW_SIG_4&password=RAW_PWD_5&%73%65%63%72%65%74=RAW_PCT_6"
                "&status=paid&design=dark"
            ),
            status_code=200,
            duration_ms=5.0,
        )
        # Unrecognized Authorization API key must NOT leak 4 leading raw chars
        record_api_call(
            method="POST",
            path="/v1/invoices",
            status_code=401,
            duration_ms=3.0,
            authorization_header="HMAC-SHA256 MYSECRETRAWKEY:RAWSIG123",
        )
        # Exact unsigned time routes vs non-time routes
        for p in ("/v1/time", "/v1/time/", "/v1/sandbox/time", "/v1/sandbox/time/"):
            record_api_call(method="GET", path=p, status_code=200, duration_ms=1.0)

        stats = rec.to_stats()
        first = stats["api_calls"][0]
        assert first["origin_trusted"] is False
        assert first["host"] == "https://[REDACTED]@evil.example.com"
        assert "status=paid" in first["query"]
        assert "design=dark" in first["query"]
        # /v1/timestamps must NOT be misclassified as unsigned
        assert first["auth_scheme_status"] == "missing"
        assert first["environment"] == "unknown"

        second = stats["api_calls"][1]
        assert second["auth_scheme_status"] == "HMAC-SHA256 (invalid_key)"
        assert "MYSE" not in second["auth_scheme_status"]

        for time_entry in stats["api_calls"][2:]:
            assert time_entry["auth_scheme_status"] == "unsigned"
            assert time_entry["environment"] == "unsigned"

        serialized = json.dumps(stats)
        for leaked in (
            "admin",
            "SuperSecretPass99",
            "RAW_API_KEY_1",
            "RAW_SEC_2",
            "RAW_TOK_3",
            "RAW_SIG_4",
            "RAW_PWD_5",
            "RAW_PCT_6",
            "MYSECRETRAWKEY",
            "MYSE",
            "RAWSIG123",
        ):
            assert leaked not in serialized, f"Leaked sensitive value {leaked!r} in stats!"

    # [HIGH-2] & [MEDIUM-1] in inspect_django_paymos_environment
    with override_settings(
        PAYMOS_API_KEY="MYSECRETRAWKEY_INVALID",
        PAYMOS_API_BASE_URL="https://admin:SuperSecretPass99@evil.example.com/v1?api_key=RAW_BASE_KEY",
    ):
        env = inspect_django_paymos_environment()
        assert env["api_base_url_trusted"] is False
        assert env["credentials"][0]["masked_key"] == "(invalid)"
        env_json = json.dumps(env)
        for leaked in ("admin", "SuperSecretPass99", "RAW_BASE_KEY", "MYSECRETRAWKEY", "MYSE"):
            assert leaked not in env_json


def test_streaming_httpx_response_not_read_and_adapter_metadata_isolation() -> None:
    """[HIGH-3] Streaming unread responses must NEVER raise ResponseNotRead or turn into transport_error."""

    class _FakeResponseNotRead(RuntimeError):
        pass

    class _UnreadHttpxResponse:
        status_code = 502
        is_stream_consumed = False
        is_closed = False

        def __init__(self, request: Any) -> None:
            self.request = request

        @property
        def text(self) -> str:
            raise _FakeResponseNotRead("Attempted to access streaming response content without calling read().")

    class _UnreadRequestsResponse:
        status_code = 503
        _content = False
        _content_consumed = False

        @property
        def text(self) -> str:
            raise AssertionError("Must not consume unread requests stream=True response!")

    class _BufferedHttpxErrorResponse:
        status_code = 422
        is_stream_consumed = True
        is_closed = True
        _content = b'{"type":"about:blank","title":"Unprocessable","status":422,"detail":"Bad amount.","code":"validation"}'

        def __init__(self, request: Any) -> None:
            self.request = request

    with trace_paymos_request() as rec:
        # 1. Sync httpx hook with unread streaming 502 response
        hooks = make_httpx_event_hooks()
        hreq = SimpleNamespace(
            method="POST",
            url="https://api.paymos.io/v1/invoices?token=SECRET_Q_TOK",
            headers={"Authorization": "HMAC-SHA256 pk_test_stream:SIG", "X-Request-Timestamp": "1700000000"},
            extensions={},
        )
        hooks["request"][0](hreq)
        hooks["response"][0](_UnreadHttpxResponse(hreq))

        # 2. Async httpx hook with unread streaming 502 AND buffered 422 ProblemDetails
        ahooks = make_async_httpx_event_hooks()

        async def _run() -> None:
            await ahooks["request"][0](hreq)
            await ahooks["response"][0](_UnreadHttpxResponse(hreq))
            await ahooks["request"][0](hreq)
            await ahooks["response"][0](_BufferedHttpxErrorResponse(hreq))

        asyncio.run(_run())

        # 3. PaymosInstrumentedHTTPAdapter with unread requests stream=True response
        adapter = PaymosInstrumentedHTTPAdapter(lambda req, **kw: _UnreadRequestsResponse())
        resp = adapter.send(hreq)
        assert resp.status_code == 503

        stats = rec.to_stats()
        assert stats["summary"]["api_call_count"] == 4
        assert stats["api_calls"][0]["status_code"] == 502
        assert stats["api_calls"][0]["error_code"] is None
        assert stats["api_calls"][1]["status_code"] == 502
        assert stats["api_calls"][2]["status_code"] == 422
        assert stats["api_calls"][2]["error_code"] == "validation"
        assert stats["api_calls"][3]["status_code"] == 503
        assert stats["api_calls"][3]["error_code"] is None
        assert "SECRET_Q_TOK" not in json.dumps(stats)


def test_asgi_chaining_callable_async_context_hop_and_cross_context_reset() -> None:
    """[MEDIUM-4] ASGI sync-wrapper-returning-awaitable, callable async class, context hop, and safe reset."""

    def _make_fake_toolbar() -> Any:
        saved: dict[str, dict[str, Any]] = {}
        store = SimpleNamespace(
            save_panel=lambda req_id, pid, data: saved.__setitem__(pid, dict(data)),
            panel=lambda req_id, pid: saved.get(pid, {}),
        )
        return SimpleNamespace(config={}, stats={}, request_id="test-req", store=store)

    # 1. Chained sync wrapper returning an async coroutine (DJDT panel chain pattern)
    async def _async_leaf(request: Any) -> str:
        await asyncio.sleep(0)
        record_api_call(method="GET", path="/v1/invoices/inv_chained", status_code=200, duration_ms=2.0)
        return "ok-chained"

    def _sync_wrapper_returning_coro(request: Any) -> Any:
        return _async_leaf(request)

    panel_chain = PaymosPanel(_make_fake_toolbar(), _sync_wrapper_returning_coro)
    result = asyncio.run(panel_chain.process_request(SimpleNamespace()))
    assert result == "ok-chained"
    assert get_active_recorder() is None
    panel_chain.generate_stats(SimpleNamespace(), result)
    assert panel_chain.get_stats()["api_calls"][0]["path"] == "/v1/invoices/inv_chained"

    # 2. Callable object with async def __call__ (detected via asgiref.sync.iscoroutinefunction)
    class _AsyncCallableHandler:
        async def __call__(self, request: Any) -> str:
            await asyncio.sleep(0)
            record_api_call(method="POST", path="/v1/withdrawals", status_code=201, duration_ms=4.0)
            return "ok-callable"

    panel_callable = PaymosPanel(_make_fake_toolbar(), _AsyncCallableHandler())
    res_call = asyncio.run(panel_callable.process_request(SimpleNamespace()))
    assert res_call == "ok-callable"
    assert get_active_recorder() is None
    panel_callable.generate_stats(SimpleNamespace(), res_call)
    assert panel_callable.get_stats()["api_calls"][0]["path"] == "/v1/withdrawals"

    # 3. Context hop between enable_instrumentation() and process_request()
    panel_hop = PaymosPanel(_make_fake_toolbar(), _async_leaf)
    panel_hop.enable_instrumentation()
    try:
        hop_ctx = contextvars.Context()
        res_hop = hop_ctx.run(lambda: asyncio.run(panel_hop.process_request(SimpleNamespace())))
        assert res_hop == "ok-chained"
    finally:
        panel_hop.disable_instrumentation()
    assert get_active_recorder() is None
    panel_hop.generate_stats(SimpleNamespace(), "ok-chained")
    assert panel_hop.get_stats()["api_calls"][0]["path"] == "/v1/invoices/inv_chained"

    # 4. Cross-context inner reset MUST NOT clobber outer active recorder
    outer = PaymosTraceRecorder()
    outer_tok = set_active_recorder(outer)
    try:
        inner = PaymosTraceRecorder()
        other_ctx = contextvars.Context()
        inner_tok = other_ctx.run(lambda: set_active_recorder(inner))
        # Resetting inner_tok from the outer context raises ValueError internally;
        # passing expected=inner must preserve outer!
        reset_active_recorder(inner_tok, expected=inner)
        assert get_active_recorder() is outer
    finally:
        reset_active_recorder(outer_tok, expected=outer)
    assert get_active_recorder() is None

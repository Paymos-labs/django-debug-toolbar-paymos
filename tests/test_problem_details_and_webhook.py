"""RFC 9457 ProblemDetails, constant-time webhook verification, and strict HTTP framing tests."""

from __future__ import annotations

import json
from typing import Any

import pytest
from django.test import RequestFactory

from paymos_debug_toolbar.problem_details import (
    FieldError,
    build_problem_details,
    is_safe_problem_code,
    is_valid_type_uri,
    parse_problem_details,
    problem_http_response,
    problem_response_headers,
)
from paymos_debug_toolbar.webhook import (
    FORBIDDEN_SIGNATURE_ALIASES,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_webhook_signature_header,
    decode_and_validate_payload,
    has_comma_joined_duplicate_signature,
    strict_json_loads,
    verify_django_webhook_request,
    verify_webhook_signature_detailed,
    webhook_error_to_http_response,
)

PRIMARY_SECRET = "whsec_primary_valid_secret"
PREVIOUS_SECRET = "whsec_previous_valid_secret"
VALID_EVENT_BODY = (
    '{"event_id":"evt_frame_1","event_type":"invoice.paid","version":1,'
    '"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":null,"is_test":true}}'
)


def test_problem_details_codes_types_headers_and_django_response() -> None:
    assert is_safe_problem_code("invalid_signature") is True
    assert is_safe_problem_code("pk_test_123") is False
    assert is_safe_problem_code("sk_test_123") is False
    assert is_safe_problem_code("whsec_abc") is False
    assert is_safe_problem_code("my_secret_tok", ("my_secret_tok",)) is False

    # Type URI allowlist
    assert is_valid_type_uri("about:blank") is True
    assert is_valid_type_uri("https://paymos.io/docs/errors/codes#invalid_signature") is True
    assert is_valid_type_uri("https://example.com:8443/errors/conflict") is True
    for bad_uri in (
        "http://example.com/errors/codes",
        "javascript:alert(1)",
        "https://user@example.com/errors/codes",
        "https://example.com:0/errors/codes",
        "https://example.com:70000/errors/codes",
        "https://example.com/errors/<script>",
        'https://example.com/errors/"quoted"',
        "https://example.com/errors/pk_test_secret",
        "https://example.com/errors#frag1#frag2",
    ):
        assert is_valid_type_uri(bad_uri) is False, f"Must reject {bad_uri}"

    # Case-insensitive header collision prevention + protected security headers
    hdrs = problem_response_headers(
        {
            "content-type": "text/html",
            "X-Content-Type-Options": "unsafe",
            "Cache-Control": "public",
            "Allow": "POST",
            "allow": "GET",
            "X-Custom-Trace": "tr_123",
            "x-custom-trace": "tr_override",
            "Authorization": "HMAC-SHA256 pk_test_k:sig",
            "Set-Cookie": "session=1",
        }
    )
    assert hdrs["Content-Type"] == "application/problem+json; charset=utf-8"
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"
    assert hdrs["Allow"] == "POST"
    assert "allow" not in hdrs
    assert hdrs["X-Custom-Trace"] == "tr_123"
    assert "x-custom-trace" not in hdrs
    assert "Authorization" not in hdrs
    assert "Set-Cookie" not in hdrs

    # FieldError rejects secret-bearing code
    with pytest.raises(ValueError):
        FieldError(code="sk_test_leak", message="bad")

    problem = build_problem_details(
        400,
        "validation_failed",
        "Bad payload with sk_test_secret99",
        errors=(FieldError(code="invalid_field", field="amount", message="Must be positive."),),
    )
    assert "sk_test_secret99" not in problem.detail
    assert "[REDACTED]" in problem.detail
    (first_err,) = problem.errors
    assert first_err.code == "invalid_field"

    resp = problem_http_response(problem, extra_headers={"Allow": "POST"})
    assert resp.status_code == 400
    assert resp["Content-Type"] == "application/problem+json; charset=utf-8"
    assert resp["X-Content-Type-Options"] == "nosniff"
    assert resp["Cache-Control"] == "no-store"
    parsed_back = parse_problem_details(resp.content.decode("utf-8"), expected_status=400)
    assert parsed_back is not None
    assert parsed_back.code == "validation_failed"


def test_webhook_dual_secret_rotation_fail_closed_primary_and_zero_tolerance() -> None:
    sig_primary = build_webhook_signature_header(PRIMARY_SECRET, 1700000000, VALID_EVENT_BODY)
    sig_prev = build_webhook_signature_header(PREVIOUS_SECRET, 1700000000, VALID_EVENT_BODY)

    res_p = verify_webhook_signature_detailed(
        VALID_EVENT_BODY,
        sig_primary,
        PRIMARY_SECRET,
        previous_webhook_secret=PREVIOUS_SECRET,
        tolerance_seconds=0,
        now_seconds=1700000000,
    )
    assert res_p.valid is True
    assert res_p.matched_secret_slot == "primary"

    res_prev = verify_webhook_signature_detailed(
        VALID_EVENT_BODY,
        sig_prev,
        PRIMARY_SECRET,
        previous_webhook_secret=PREVIOUS_SECRET,
        tolerance_seconds=0,
        now_seconds=1700000000,
    )
    assert res_prev.valid is True
    assert res_prev.matched_secret_slot == "previous"

    # Tolerance 0 rejects 1-second skew; >86400 rejected
    res_skew = verify_webhook_signature_detailed(
        VALID_EVENT_BODY,
        sig_primary,
        PRIMARY_SECRET,
        tolerance_seconds=0,
        now_seconds=1700000001,
    )
    assert res_skew.valid is False
    assert res_skew.reason == "timestamp_skew"

    res_bad_tol = verify_webhook_signature_detailed(
        VALID_EVENT_BODY,
        sig_primary,
        PRIMARY_SECRET,
        tolerance_seconds=86401,
        now_seconds=1700000000,
    )
    assert res_bad_tol.valid is False
    assert res_bad_tol.reason == "invalid_tolerance"

    # Fail-closed uniform 401 when primary secret is empty/None/invalid even if previous_secret is valid!
    for bad_primary in ("", None, "bad_prefix_123", "whsec_", "pk_test_notwhsec"):
        res_fc = verify_webhook_signature_detailed(
            VALID_EVENT_BODY,
            sig_prev,
            bad_primary,
            previous_webhook_secret=PREVIOUS_SECRET,
            now_seconds=1700000000,
        )
        assert res_fc.valid is False
        assert res_fc.reason == "invalid_secret"


def test_strict_http_framing_order_on_django_requests() -> None:
    rf = RequestFactory()
    sig = build_webhook_signature_header(PRIMARY_SECRET, 1700000000, VALID_EVENT_BODY)

    # 1. Valid POST succeeds (including UTF-8 + %XX benign query param — zero false-positive 405!)
    req_ok = rf.post(
        "/webhooks/paymos/?caf%C3%A9=1&name=na%C3%AFve%20ok",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json; charset=utf-8",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    event, vr = verify_django_webhook_request(
        req_ok,
        PRIMARY_SECRET,
        now_seconds=1700000000,
        record_to_toolbar=False,
    )
    assert vr.valid is True
    assert event.event_id == "evt_frame_1"
    assert event.data["note"] is None  # JSON null preserved!

    # 1b. 405 + Allow: POST on non-POST, lowercase "post", method-override headers, and _method query param
    req_get = rf.get("/webhooks/paymos/")
    with pytest.raises(WebhookMethodNotAllowedError) as exc_get:
        verify_django_webhook_request(req_get, PRIMARY_SECRET, record_to_toolbar=False)
    resp_405 = webhook_error_to_http_response(exc_get.value)
    assert resp_405.status_code == 405
    assert resp_405["Allow"] == "POST"

    req_lower_post = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    req_lower_post.method = "post"
    with pytest.raises(WebhookMethodNotAllowedError):
        verify_django_webhook_request(req_lower_post, PRIMARY_SECRET, record_to_toolbar=False)

    for hdr in ("HTTP_X_HTTP_METHOD_OVERRIDE", "HTTP_X_METHOD_OVERRIDE", "HTTP_X_HTTP_METHOD"):
        req_ov = rf.post(
            "/webhooks/paymos/",
            data=VALID_EVENT_BODY.encode("utf-8"),
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
            **{hdr: "DELETE"},
        )
        with pytest.raises(WebhookMethodNotAllowedError):
            verify_django_webhook_request(req_ov, PRIMARY_SECRET, record_to_toolbar=False)

    for qs in ("_method=DELETE", "%5Fmethod=PUT", "%255fmethod=PATCH"):
        req_qs = rf.post(
            f"/webhooks/paymos/?{qs}",
            data=VALID_EVENT_BODY.encode("utf-8"),
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        with pytest.raises(WebhookMethodNotAllowedError):
            verify_django_webhook_request(req_qs, PRIMARY_SECRET, record_to_toolbar=False)

    # 2. 413 1 MiB cap BEFORE 415 Content-Encoding!
    oversized = b"x" * (1_048_576 + 1)
    req_413 = rf.post(
        "/webhooks/paymos/",
        data=oversized,
        content_type="application/json",
        HTTP_CONTENT_ENCODING="gzip",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    with pytest.raises(WebhookPayloadTooLargeError):
        verify_django_webhook_request(req_413, PRIMARY_SECRET, record_to_toolbar=False)

    # 3. 415 Content-Encoding (only single "identity" allowed)
    req_ce_ok = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json",
        HTTP_CONTENT_ENCODING=" identity ",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    _, vr_ce = verify_django_webhook_request(
        req_ce_ok, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False
    )
    assert vr_ce.valid is True

    for bad_ce in ("gzip", "identity, gzip", "identity, identity", ""):
        req_ce_bad = rf.post(
            "/webhooks/paymos/",
            data=VALID_EVENT_BODY.encode("utf-8"),
            content_type="application/json",
            HTTP_CONTENT_ENCODING=bad_ce,
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        with pytest.raises(WebhookUnsupportedMediaTypeError):
            verify_django_webhook_request(req_ce_bad, PRIMARY_SECRET, record_to_toolbar=False)

    # 4. 400 CL+TE, invalid TE, CL mismatch, forbidden aliases, O(N) comma-joined duplicates
    req_cl_te = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json",
        HTTP_TRANSFER_ENCODING="chunked",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    with pytest.raises(WebhookHeaderError):
        verify_django_webhook_request(req_cl_te, PRIMARY_SECRET, record_to_toolbar=False)

    req_cl_mismatch = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    req_cl_mismatch.META["CONTENT_LENGTH"] = "5"
    with pytest.raises(WebhookPayloadError):
        verify_django_webhook_request(req_cl_mismatch, PRIMARY_SECRET, record_to_toolbar=False)

    # 6+ forbidden signature aliases rejected with 400
    assert len(FORBIDDEN_SIGNATURE_ALIASES) >= 6
    for alias in FORBIDDEN_SIGNATURE_ALIASES[:6]:
        req_alias = rf.post(
            "/webhooks/paymos/",
            data=VALID_EVENT_BODY.encode("utf-8"),
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        req_alias.META["paymos.raw_headers"] = [
            ("Content-Type", "application/json"),
            ("X-Webhook-Signature", sig),
            (alias, sig),
        ]
        with pytest.raises(WebhookHeaderError):
            verify_django_webhook_request(req_alias, PRIMARY_SECRET, record_to_toolbar=False)

    # O(N) comma-joined duplicate X-Webhook-Signature
    dup_sig = f"{sig}, {sig}"
    assert has_comma_joined_duplicate_signature(dup_sig) is True
    req_dup = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=dup_sig,
    )
    with pytest.raises(WebhookHeaderError):
        verify_django_webhook_request(req_dup, PRIMARY_SECRET, record_to_toolbar=False)

    # 5. 415 Content-Type (non-JSON rejected AFTER 400 framing checks)
    req_ct_bad = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="text/plain",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        verify_django_webhook_request(req_ct_bad, PRIMARY_SECRET, record_to_toolbar=False)

    # 6. 401 when primary secret is empty even if previous secret is set
    req_401 = rf.post(
        "/webhooks/paymos/",
        data=VALID_EVENT_BODY.encode("utf-8"),
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(PREVIOUS_SECRET, 1700000000, VALID_EVENT_BODY),
    )
    with pytest.raises(WebhookVerificationError) as exc_401:
        verify_django_webhook_request(
            req_401,
            "",
            previous_webhook_secret=PREVIOUS_SECRET,
            now_seconds=1700000000,
            record_to_toolbar=False,
        )
    resp_401 = webhook_error_to_http_response(exc_401.value)
    assert resp_401.status_code == 401
    assert resp_401["WWW-Authenticate"] == 'HMAC-SHA256 realm="paymos-webhook"'


def test_non_seekable_wsgi_input_never_blocks_keepalive_socket() -> None:
    """[MEDIUM-3] Raw non-seekable PEP 3333 wsgi.input must never read past EOF on malformed/headerless POST."""

    class _KeepAliveSocketStream:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload
            self._offset = 0
            self.read_calls = 0

        def seekable(self) -> bool:
            return False

        def read(self, size: int = -1) -> bytes:
            self.read_calls += 1
            if size is None or size < 0:
                raise AssertionError("Unbounded read() would block keep-alive socket!")
            if self._offset >= len(self._payload):
                raise AssertionError("Read past declared body would block keep-alive socket!")
            end = min(len(self._payload), self._offset + size)
            chunk = self._payload[self._offset : end]
            self._offset = end
            return chunk

        def readline(self, size: int = -1) -> bytes:
            return self.read(size)

    def _make_raw_wsgi_req(stream: _KeepAliveSocketStream, meta_extra: dict[str, str]) -> Any:
        from django.core.handlers.wsgi import WSGIRequest

        environ: dict[str, Any] = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/webhooks/paymos/",
            "QUERY_STRING": "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "443",
            "wsgi.url_scheme": "https",
            "wsgi.input": stream,
            "CONTENT_TYPE": "application/json",
            **meta_extra,
        }
        return WSGIRequest(environ)

    body_bytes = VALID_EVENT_BODY.encode("utf-8")
    sig = build_webhook_signature_header(PRIMARY_SECRET, 1700000000, body_bytes)

    # 1. CL + TE with normal CL -> 400 with ZERO reads
    s1 = _KeepAliveSocketStream(body_bytes)
    req_cl_te = _make_raw_wsgi_req(
        s1,
        {
            "CONTENT_LENGTH": str(len(body_bytes)),
            "HTTP_TRANSFER_ENCODING": "chunked",
            "HTTP_X_WEBHOOK_SIGNATURE": sig,
        },
    )
    with pytest.raises(WebhookHeaderError):
        verify_django_webhook_request(req_cl_te, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False)
    assert s1.read_calls == 0

    # 1b. CL + TE with numeric CL > 1 MiB -> 413 with ZERO reads
    s1b = _KeepAliveSocketStream(b"")
    req_cl_te_big = _make_raw_wsgi_req(
        s1b,
        {
            "CONTENT_LENGTH": str(1_048_576 + 10),
            "HTTP_TRANSFER_ENCODING": "chunked",
            "HTTP_X_WEBHOOK_SIGNATURE": sig,
        },
    )
    with pytest.raises(WebhookPayloadTooLargeError):
        verify_django_webhook_request(req_cl_te_big, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False)
    assert s1b.read_calls == 0

    # 2. Leading-zero CL: 02 -> 400 with ZERO reads
    s2 = _KeepAliveSocketStream(b"{}")
    req_cl_zero = _make_raw_wsgi_req(s2, {"CONTENT_LENGTH": "02", "HTTP_X_WEBHOOK_SIGNATURE": sig})
    with pytest.raises(WebhookHeaderError):
        verify_django_webhook_request(req_cl_zero, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False)
    assert s2.read_calls == 0

    # 3. Non-numeric CL: abc -> 400 with ZERO reads
    s3 = _KeepAliveSocketStream(b"{}")
    req_cl_abc = _make_raw_wsgi_req(s3, {"CONTENT_LENGTH": "abc", "HTTP_X_WEBHOOK_SIGNATURE": sig})
    with pytest.raises(WebhookHeaderError):
        verify_django_webhook_request(req_cl_abc, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False)
    assert s3.read_calls == 0

    # 4. Headerless POST (no CL, no TE) -> 401 with ZERO reads
    s4 = _KeepAliveSocketStream(body_bytes)
    req_hdrless = _make_raw_wsgi_req(s4, {"HTTP_X_WEBHOOK_SIGNATURE": sig})
    with pytest.raises(WebhookVerificationError):
        verify_django_webhook_request(req_hdrless, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False)
    assert s4.read_calls == 0

    # 5. Valid POST with exact CL on non-seekable wsgi.input reads exact bytes and NEVER reads past EOF
    s5 = _KeepAliveSocketStream(body_bytes)
    req_valid = _make_raw_wsgi_req(
        s5,
        {"CONTENT_LENGTH": str(len(body_bytes)), "HTTP_X_WEBHOOK_SIGNATURE": sig},
    )
    event, vr = verify_django_webhook_request(
        req_valid, PRIMARY_SECRET, now_seconds=1700000000, record_to_toolbar=False
    )
    assert vr.valid is True
    assert event.event_id == "evt_frame_1"
    assert s5.read_calls == 1


def test_strict_rfc8259_json_and_envelope_format_char_guards() -> None:
    # Duplicate keys including \uXXXX escapes
    with pytest.raises(ValueError):
        strict_json_loads('{"a":1,"a":2}')
    with pytest.raises(ValueError):
        strict_json_loads('{"a":1,"\\u0061":2}')

    # Depth > 32
    deep = "[" * 33 + "1" + "]" * 33
    with pytest.raises(ValueError):
        strict_json_loads(deep)

    # Numeric > 64 chars, exponent DoS, non-finite constants, lone surrogates
    with pytest.raises(ValueError):
        strict_json_loads('{"n":' + "9" * 65 + "}")
    with pytest.raises(ValueError):
        strict_json_loads('{"n":1e99999}')
    with pytest.raises(ValueError):
        strict_json_loads('{"n":NaN}')
    with pytest.raises(ValueError):
        strict_json_loads('{"s":"\\ud800"}')

    # Preserves JSON null
    parsed = strict_json_loads('{"k":null}')
    assert "k" in parsed and parsed["k"] is None

    # event_id / event_type outer whitespace, controls, U+2028/U+2029, \p{Cf}, >256
    bad_ids = [
        " evt_1",
        "evt_1 ",
        "evt_\x001",
        "evt_\u20281",
        "evt_\u20291",
        "evt_\u200b1",  # ZWSP (\p{Cf})
        "evt_\u202e1",  # RLO bidi override (\p{Cf})
        "evt_\ufeff1",  # BOM (\p{Cf})
        "e" * 257,
    ]
    for bad_id in bad_ids:
        payload = json.dumps(
            {
                "event_id": bad_id,
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": 1700000000,
                "data": {},
            }
        ).encode("utf-8")
        with pytest.raises(WebhookPayloadError):
            decode_and_validate_payload(payload)

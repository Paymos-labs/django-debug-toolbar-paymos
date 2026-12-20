# django-debug-toolbar-paymos

A [Django Debug Toolbar](https://django-debug-toolbar.readthedocs.io/en/latest/panels.html) third-party panel (`paymos_debug_toolbar.panels.PaymosPanel`) for inspecting [Paymos](https://paymos.io/) Merchant API v1 calls, inbound webhook deliveries, RFC 9457 `ProblemDetails` errors, and Django Paymos configuration sanity in real time — with fail-closed secret redaction and full WSGI + ASGI isolation.

## What `PaymosPanel` Shows

- **Outbound Paymos Merchant API v1 Calls:** HTTP method, canonical `/v1/...` path and redacted query string, origin verification against `https://api.paymos.io` (or explicit loopback test server), HTTP status code, latency in ms, safe `Authorization` scheme status (e.g. `HMAC-SHA256 (pk_test_****)` — never raw keys, secrets, or signatures), and parsed RFC 9457 error code/detail.
- **Inbound Paymos Webhook Deliveries:** `event_id`, `event_type` checked against the 18 canonical Paymos webhook events, verification status (`valid`, `invalid`, or `replayed`), dual-secret rotation slot (`primary`, `previous`, or `none` without exposing secret bytes), tolerance and clock skew, and RFC 9457 `ProblemDetails` status/code when rejected.
- **Environment & Canonical Catalog Sanity:** Validates Django `PAYMOS_*` settings for live vs sandbox key prefix alignment, role separation (`pk_*` payment vs `rk_*` payout keys, rejecting `wgt_*` widget keys on server routes), `whsec_*` webhook secret formatting, and canonical `https://api.paymos.io` origin lock. Surfaces Paymos's canonical catalog: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) kept strictly separate from gold-backed `XAUT` (6 decimal places), 13 mainnet deposit networks and 11 withdrawal / Payment Channel networks (`NEAR` and `SUI` are deposit-only), and 45 ISO 4217 invoicing fiat currencies.
- **`HistoryPanel` & `Server-Timing` Ready:** All stats recorded via `Panel.record_stats()` are pre-sanitized, bounded (`MAX_ENTRIES = 100` by default), and plain JSON-serializable, so historical toolbar snapshots never persist secrets or unescaped HTML.
- **Sync WSGI & Async ASGI Isolation:** Uses `is_async = True` and per-request `contextvars.ContextVar` recorders so concurrent threads and coroutines never bleed traces across requests.

## Installation

```bash
pip install django-debug-toolbar-paymos
```

Requirements:
- Python `>= 3.10`
- `Django >= 4.2, < 6`
- `django-debug-toolbar >= 4.3, < 7`

## Django Configuration

Add `paymos_debug_toolbar` to `INSTALLED_APPS` (for template auto-discovery) and append `paymos_debug_toolbar.panels.PaymosPanel` to `DEBUG_TOOLBAR_PANELS`:

```python
# settings.py
INSTALLED_APPS = [
    # ...
    "debug_toolbar",
    "paymos_debug_toolbar",
]

MIDDLEWARE = [
    "debug_toolbar.middleware.DebugToolbarMiddleware",
    # ...
]

DEBUG_TOOLBAR_PANELS = [
    "debug_toolbar.panels.history.HistoryPanel",
    "debug_toolbar.panels.versions.VersionsPanel",
    "debug_toolbar.panels.timer.TimerPanel",
    "debug_toolbar.panels.settings.SettingsPanel",
    "debug_toolbar.panels.headers.HeadersPanel",
    "debug_toolbar.panels.request.RequestPanel",
    "debug_toolbar.panels.sql.SQLPanel",
    "debug_toolbar.panels.staticfiles.StaticFilesPanel",
    "debug_toolbar.panels.templates.TemplatesPanel",
    "debug_toolbar.panels.cache.CachePanel",
    "debug_toolbar.panels.signals.SignalsPanel",
    "paymos_debug_toolbar.panels.PaymosPanel",
]

# Optional panel tuning
PAYMOS_DEBUG_TOOLBAR = {
    "MAX_ENTRIES": 100,          # Strict per-request cap (1..500)
    "ALLOW_LOOPBACK_HTTP": False, # Set True only for local mock servers
}
```

## Recording Outbound API Calls (Opt-In, Zero Global Monkey-Patching)

`django-debug-toolbar-paymos` never globally monkey-patches `urllib`, `requests`, or `httpx` on import. Choose the opt-in hook that matches your HTTP client:

### 1. Direct Helper

```python
from paymos_debug_toolbar import record_api_call

record_api_call(
    method="POST",
    path="/v1/invoices",
    host="https://api.paymos.io",
    status_code=201,
    duration_ms=42.7,
    authorization_header=signed.authorization,
    timestamp_header_present=True,
)
```

### 2. `urllib.request` Opener Handler

```python
import urllib.request
from paymos_debug_toolbar import PaymosUrllibHandler

opener = urllib.request.build_opener(PaymosUrllibHandler())
```

### 3. `httpx` Event Hooks (Sync & Async)

```python
from paymos_debug_toolbar import make_async_httpx_event_hooks, make_httpx_event_hooks

# Sync httpx.Client(event_hooks=make_httpx_event_hooks())
# Async httpx.AsyncClient(event_hooks=make_async_httpx_event_hooks())
```

### 4. Generic Adapter Wrapper (`requests` / `django-paymos`)

```python
from paymos_debug_toolbar import PaymosInstrumentedHTTPAdapter

adapter = PaymosInstrumentedHTTPAdapter(existing_http_adapter)
```

## Verifying & Tracing Inbound Paymos Webhooks

Use `verify_django_webhook_request()` inside a Django webhook view to enforce Paymos's exact HTTP framing (`POST`-only, 1 MiB body cap, `Content-Encoding`, `Content-Type`, constant-time `X-Webhook-Signature` HMAC-SHA256 verification with dual-secret rotation, and strict RFC 8259 JSON parsing) while automatically populating the `PaymosPanel` webhook table:

```python
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

from paymos_debug_toolbar import (
    WebhookError,
    verify_django_webhook_request,
    webhook_error_to_http_response,
)


@csrf_exempt
def paymos_webhook(request):
    try:
        event, verification = verify_django_webhook_request(
            request,
            secret=settings.PAYMOS_WEBHOOK_SECRET,
            previous_webhook_secret=getattr(settings, "PAYMOS_PREVIOUS_WEBHOOK_SECRET", None),
        )
    except WebhookError as exc:
        return webhook_error_to_http_response(exc)

    return JsonResponse({"received": event.event_id, "slot": verification.matched_secret_slot})
```

## Canonical Paymos Protocol Helpers

The package also ships standalone, zero-drift Paymos Merchant API v1 helpers aligned with the official SDK conformance suite:

- `paymos_debug_toolbar.catalog` — 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) strictly separated from gold-backed `XAUT` (6dp), 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks (`NEAR` and `SUI` deposit-only), 45 ISO 4217 fiats, 9 wire `InvoiceStatus` values with monotonic transitions, 18 canonical webhook events, and Hosted Checkout allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
- `paymos_debug_toolbar.signer` — Canonical `HMAC-SHA256` request signing on `https://api.paymos.io` (`X-Request-Timestamp`, RFC 3986 encode-before-sort query strings, empty `body_hash` on bodyless requests, route-vs-role enforcement).
- `paymos_debug_toolbar.webhook` — Branchless `hmac.compare_digest` verification across primary + rotated `whsec_*` secrets with fail-closed uniform HTTP `401` errors.
- `paymos_debug_toolbar.problem_details` — Strict RFC 9457 `ProblemDetails` builder, parser, and Django `HttpResponse` helper emitting `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
- `paymos_debug_toolbar.redactor` — Guaranteed O(N) fail-closed secret redactor and ECMA-48 ANSI/C1 control scrubber.

## About Paymos

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. Incoming processing fees are 1.0% standard (down to 0.3% on request for high-volume merchants), with 0% Paymos withdrawal commission (disclosed subsidised network fee only).

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Testing & Sandbox Guide](https://paymos.io/docs/testing)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)

## License

MIT License — see [LICENSE](LICENSE).

# Security Policy

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Package version (`django-debug-toolbar-paymos`) and Python / Django / `django-debug-toolbar` versions.
- Minimal reproduction steps or test vector.
- Expected versus observed security behavior.

## Security Model & Hardening Guarantees

- **Zero Raw Secret Persistence:** `PaymosPanel` and `PaymosTraceRecorder` NEVER store raw API keys (`pk_*`, `rk_*`), API signing secrets (`sk_*`, `rs_*`), webhook signing secrets (`whsec_*`), base64 `Authorization` signatures, or hex `X-Webhook-Signature` digests in toolbar stats, HTML templates, or `HistoryPanel` snapshots.
- **Fail-Closed Linear Redaction:** Every string captured in toolbar records is scrubbed and truncated in guaranteed O(N) time before storage, defending against ANSI/C1 control splices, multi-pass escape evasion, and truncation-boundary secret synthesis.
- **Strict Template Autoescaping:** `paymos_debug_toolbar/templates/paymos_debug_toolbar/panels/paymos.html` uses Django's default HTML autoescaping exclusively with zero `|safe` filters and zero inline scripts.
- **Production Usage:** Like `django-debug-toolbar` itself, `django-debug-toolbar-paymos` is a **local development and testing diagnostic tool** and must not be enabled in production (`DEBUG = False`).
- **Canonical Origin & Constant-Time Webhooks:** API signing is strictly locked to `https://api.paymos.io` (with explicit `allow_loopback_http=True` opt-in for local test servers only), and webhook verification uses branchless `hmac.compare_digest` with uniform HTTP `401` RFC 9457 `ProblemDetails` errors.

See the [Paymos Webhook Verification Guide](https://paymos.io/docs/webhooks/verify) and [Paymos Testing Documentation](https://paymos.io/docs/testing).

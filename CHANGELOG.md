# Changelog

All notable changes to `django-debug-toolbar-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.1] - 2026-12-31

- fix(ecosystem): align mirror keys with repo names and fix conformance/version tests in 5 mirrors

## [1.0.0] - 2026-12-20

### Added

- Genuine Django Debug Toolbar third-party panel `paymos_debug_toolbar.panels.PaymosPanel` (`is_async = True`) supporting both synchronous WSGI and asynchronous ASGI Django views, `HistoryPanel` snapshots, `Server-Timing` headers, and Django system checks (`manage.py check`).
- Thread- and async-safe per-request `ContextVar` trace recorder (`PaymosTraceRecorder`, `trace_paymos_request`, `record_api_call`, `record_webhook_delivery`) with strict per-request entry caps and pre-storage fail-closed secret redaction.
- Opt-in, monkey-patch-free transport instrumentation helpers (`PaymosInstrumentedHTTPAdapter`, `PaymosUrllibHandler`, `make_httpx_event_hooks`, `make_async_httpx_event_hooks`).
- Django environment sanity inspection (`inspect_django_paymos_environment`) verifying live vs sandbox key/secret alignment, key role prefixes, webhook secret formatting, and canonical `https://api.paymos.io` origin lock without revealing raw credentials.
- Hardened Paymos Merchant API v1 core helpers: canonical `catalog`, HMAC-SHA256 `signer`, constant-time `webhook` verifier with strict HTTP framing and RFC 8259 JSON validation, RFC 9457 `problem_details`, and linear-time O(N) `redactor`.
- Packaged auto-escaped Django template `paymos_debug_toolbar/templates/paymos_debug_toolbar/panels/paymos.html` with zero `|safe` usage and zero raw secret persistence.

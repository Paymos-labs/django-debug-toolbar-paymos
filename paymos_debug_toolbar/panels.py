"""Genuine Django Debug Toolbar third-party panel: ``PaymosPanel``.

Configure in Django ``settings.py``::

    INSTALLED_APPS = [
        ...,
        "debug_toolbar",
        "paymos_debug_toolbar",
    ]

    DEBUG_TOOLBAR_PANELS = [
        ...,
        "paymos_debug_toolbar.panels.PaymosPanel",
    ]

Supports both synchronous WSGI and asynchronous ASGI Django views (``is_async = True``),
``HistoryPanel`` snapshots (pure JSON-safe pre-redacted stats with zero raw secrets),
``Server-Timing`` headers, and Django system checks (``manage.py check``).
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from contextvars import Token
from typing import Any

try:
    from asgiref.sync import iscoroutinefunction as _is_async_callable
except ImportError:  # pragma: no cover
    _is_async_callable = inspect.iscoroutinefunction

from debug_toolbar.panels import Panel
from django.conf import settings as django_settings
from django.core.checks import Warning as DjangoCheckWarning
from django.utils.translation import gettext_lazy as _

from .catalog import (
    API_BASE_URL,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FEE_ON_REQUEST_MIN_PERCENT,
    FEE_STANDARD_PERCENT,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    STABLECOINS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_COMMISSION_PERCENT,
    WITHDRAWAL_NETWORKS,
    validate_api_base_url,
)
from .recorder import (
    DEFAULT_MAX_RECORDED_ENTRIES,
    PaymosTraceRecorder,
    get_active_recorder,
    reset_active_recorder,
    sanitize_query_string,
    set_active_recorder,
    strip_url_userinfo,
)
from .redactor import (
    KeyEnvironment,
    KeyRole,
    classify_api_key,
    redact_and_truncate,
    validate_api_secret,
    validate_webhook_secret,
)

__all__ = (
    "PaymosPanel",
    "inspect_django_paymos_environment",
)


def _read_paymos_setting(name: str, dict_key: str) -> Any:
    """Read a Paymos Django setting from top-level ``PAYMOS_*`` or ``settings.PAYMOS`` dict."""
    val = getattr(django_settings, name, None)
    if val is not None:
        return val
    paymos_dict = getattr(django_settings, "PAYMOS", None)
    if isinstance(paymos_dict, Mapping):
        return paymos_dict.get(dict_key)
    return None


def _collect_configured_secrets() -> tuple[str, ...]:
    """Collect configured Paymos secrets solely for fail-closed redaction (never stored in stats)."""
    secrets: list[str] = []
    for setting_name, dict_key in (
        ("PAYMOS_API_KEY", "API_KEY"),
        ("PAYMOS_API_SECRET", "API_SECRET"),
        ("PAYMOS_PAYOUT_API_KEY", "PAYOUT_API_KEY"),
        ("PAYMOS_PAYOUT_API_SECRET", "PAYOUT_API_SECRET"),
        ("PAYMOS_WEBHOOK_SECRET", "WEBHOOK_SECRET"),
        ("PAYMOS_PREVIOUS_WEBHOOK_SECRET", "PREVIOUS_WEBHOOK_SECRET"),
    ):
        raw = _read_paymos_setting(setting_name, dict_key)
        if isinstance(raw, str) and raw.strip():
            secrets.append(raw.strip())
    return tuple(secrets)


def _read_panel_options() -> tuple[int, bool]:
    cfg = getattr(django_settings, "PAYMOS_DEBUG_TOOLBAR", None)
    max_entries = DEFAULT_MAX_RECORDED_ENTRIES
    allow_loopback = False
    if isinstance(cfg, Mapping):
        raw_max = cfg.get("MAX_ENTRIES")
        if isinstance(raw_max, int) and not isinstance(raw_max, bool):
            max_entries = raw_max
        allow_loopback = cfg.get("ALLOW_LOOPBACK_HTTP") is True
    return max_entries, allow_loopback


def _sanitize_untrusted_url_display(raw_url: str, secrets: tuple[str, ...]) -> str:
    stripped = strip_url_userinfo(raw_url.strip())
    if "?" in stripped:
        head, tail = stripped.split("?", 1)
        frag = ""
        if "#" in tail:
            tail, frag_rest = tail.split("#", 1)
            frag = "#" + frag_rest
        clean_q = sanitize_query_string(tail, secrets)
        rebuilt = f"{head}{clean_q}{frag}"
    else:
        rebuilt = stripped
    return redact_and_truncate(rebuilt, 128, secrets)


def _inspect_key_pair(
    *,
    label: str,
    expected_role: KeyRole,
    raw_key: Any,
    raw_secret: Any,
    warning_items: list[tuple[str, str]],
    observed_envs: set[str],
) -> dict[str, Any]:
    key_present = isinstance(raw_key, str) and bool(raw_key.strip())
    secret_present = isinstance(raw_secret, str) and bool(raw_secret.strip())
    is_payment = expected_role == KeyRole.PAYMENT
    code_role_mismatch = "paymos_debug_toolbar.W001" if is_payment else "paymos_debug_toolbar.W007"
    code_widget_key = "paymos_debug_toolbar.W002" if is_payment else "paymos_debug_toolbar.W007"
    code_invalid_key = "paymos_debug_toolbar.W003" if is_payment else "paymos_debug_toolbar.W007"
    code_incomplete_pair = "paymos_debug_toolbar.W004" if is_payment else "paymos_debug_toolbar.W008"
    code_invalid_secret = "paymos_debug_toolbar.W005" if is_payment else "paymos_debug_toolbar.W008"
    code_env_mismatch = "paymos_debug_toolbar.W006" if is_payment else "paymos_debug_toolbar.W008"

    if not key_present and not secret_present:
        return {
            "label": label,
            "configured": False,
            "masked_key": "(not configured)",
            "environment": "unconfigured",
            "role": expected_role.value,
            "status": "unconfigured",
        }

    key_env: KeyEnvironment | None = None
    key_role: KeyRole | None = None
    masked = "(invalid)" if key_present else "(missing)"
    status = "ok"

    if key_present:
        cleaned_key = raw_key.strip()
        try:
            meta = classify_api_key(cleaned_key)
            key_env = meta.environment
            key_role = meta.role
            masked = meta.masked_key
            observed_envs.add(key_env.value)
            if meta.role != expected_role:
                status = "warning"
                warning_items.append(
                    (
                        code_role_mismatch,
                        f"{label} key has role '{meta.role.value}' but '{expected_role.value}' was expected.",
                    )
                )
        except ValueError:
            status = "error"
            if cleaned_key.lower().startswith("wgt_"):
                masked = "wgt_****"
                warning_items.append(
                    (
                        code_widget_key,
                        f"{label} key uses a public widget prefix (wgt_*) instead of a Merchant API key.",
                    )
                )
            else:
                masked = "(invalid)"
                warning_items.append(
                    (
                        code_invalid_key,
                        f"{label} key prefix is invalid (expected pk_live_/pk_test_ or rk_live_/rk_test_).",
                    )
                )
    else:
        status = "warning"
        warning_items.append(
            (code_incomplete_pair, f"{label} secret is configured without a matching API key.")
        )

    secret_env: KeyEnvironment | None = None
    if secret_present:
        try:
            secret_env = validate_api_secret(raw_secret.strip())
            observed_envs.add(secret_env.value)
            if raw_secret.strip().startswith("rs_") and key_role == KeyRole.PAYMENT:
                status = "error"
                warning_items.append(
                    (
                        code_invalid_secret,
                        f"{label} pairs a payout signing secret (rs_*) with a payment API key (pk_*).",
                    )
                )
        except ValueError:
            status = "error"
            warning_items.append(
                (
                    code_invalid_secret,
                    f"{label} signing secret prefix is invalid (expected sk_live_/sk_test_/rs_live_/rs_test_).",
                )
            )
    elif key_present:
        status = "warning"
        warning_items.append(
            (code_incomplete_pair, f"{label} API key is configured without a matching signing secret.")
        )

    if key_env is not None and secret_env is not None and key_env != secret_env:
        status = "error"
        warning_items.append(
            (
                code_env_mismatch,
                f"{label} mixes '{key_env.value}' API key with '{secret_env.value}' signing secret.",
            )
        )

    resolved_env = (
        key_env.value
        if key_env is not None
        else (secret_env.value if secret_env is not None else "invalid")
    )
    return {
        "label": label,
        "configured": True,
        "masked_key": masked,
        "environment": resolved_env,
        "role": key_role.value if key_role is not None else expected_role.value,
        "status": status,
    }


def inspect_django_paymos_environment() -> dict[str, Any]:
    """Inspect Django Paymos settings safely without ever exposing raw credentials or secrets."""
    _, allow_loopback = _read_panel_options()
    warning_items: list[tuple[str, str]] = []
    observed_envs: set[str] = set()

    payment_info = _inspect_key_pair(
        label="Payment API",
        expected_role=KeyRole.PAYMENT,
        raw_key=_read_paymos_setting("PAYMOS_API_KEY", "API_KEY"),
        raw_secret=_read_paymos_setting("PAYMOS_API_SECRET", "API_SECRET"),
        warning_items=warning_items,
        observed_envs=observed_envs,
    )
    payout_info = _inspect_key_pair(
        label="Payout API",
        expected_role=KeyRole.PAYOUT,
        raw_key=_read_paymos_setting("PAYMOS_PAYOUT_API_KEY", "PAYOUT_API_KEY"),
        raw_secret=_read_paymos_setting("PAYMOS_PAYOUT_API_SECRET", "PAYOUT_API_SECRET"),
        warning_items=warning_items,
        observed_envs=observed_envs,
    )

    if len(observed_envs) > 1:
        warning_items.append(
            (
                "paymos_debug_toolbar.W009",
                "Mixed live and sandbox Paymos credentials detected in the same Django settings.",
            )
        )

    raw_wh_secret = _read_paymos_setting("PAYMOS_WEBHOOK_SECRET", "WEBHOOK_SECRET")
    raw_prev_wh_secret = _read_paymos_setting(
        "PAYMOS_PREVIOUS_WEBHOOK_SECRET", "PREVIOUS_WEBHOOK_SECRET"
    )
    wh_configured = isinstance(raw_wh_secret, str) and bool(raw_wh_secret.strip())
    prev_wh_configured = isinstance(raw_prev_wh_secret, str) and bool(raw_prev_wh_secret.strip())

    wh_status = "unconfigured"
    if wh_configured:
        try:
            validate_webhook_secret(raw_wh_secret.strip())
            wh_status = "ok"
        except ValueError:
            wh_status = "error"
            warning_items.append(
                (
                    "paymos_debug_toolbar.W010",
                    "PAYMOS_WEBHOOK_SECRET is invalid (must use whsec_<printable-ascii>).",
                )
            )
    elif prev_wh_configured:
        wh_status = "error"
        warning_items.append(
            (
                "paymos_debug_toolbar.W010",
                "PAYMOS_PREVIOUS_WEBHOOK_SECRET is set while primary PAYMOS_WEBHOOK_SECRET is missing (fails closed).",
            )
        )

    if prev_wh_configured:
        try:
            validate_webhook_secret(raw_prev_wh_secret.strip())
        except ValueError:
            wh_status = "error"
            warning_items.append(
                (
                    "paymos_debug_toolbar.W011",
                    "PAYMOS_PREVIOUS_WEBHOOK_SECRET is invalid (must use whsec_<printable-ascii>).",
                )
            )

    raw_base_url = _read_paymos_setting("PAYMOS_API_BASE_URL", "API_BASE_URL")
    base_url_trusted = True
    if raw_base_url is None or (isinstance(raw_base_url, str) and not raw_base_url.strip()):
        resolved_base_url = API_BASE_URL
    else:
        try:
            resolved_base_url = validate_api_base_url(
                str(raw_base_url).strip(),
                allow_loopback_http=allow_loopback,
            )
        except ValueError:
            base_url_trusted = False
            resolved_base_url = _sanitize_untrusted_url_display(
                str(raw_base_url), _collect_configured_secrets()
            )
            warning_items.append(
                (
                    "paymos_debug_toolbar.W012",
                    f"PAYMOS_API_BASE_URL is not canonical ({API_BASE_URL}). Production and Sandbox share {API_BASE_URL}.",
                )
            )

    if not observed_envs:
        active_env = "unconfigured"
    elif len(observed_envs) == 1:
        active_env = next(iter(observed_envs))
    else:
        active_env = "mixed"

    return {
        "active_environment": active_env,
        "api_base_url": resolved_base_url,
        "api_base_url_trusted": base_url_trusted,
        "credentials": [payment_info, payout_info],
        "webhook_secret_configured": wh_configured,
        "webhook_previous_secret_configured": prev_wh_configured,
        "webhook_secret_status": wh_status,
        "warnings": [msg for _, msg in warning_items],
        "warning_checks": [{"id": check_id, "message": msg} for check_id, msg in warning_items],
        "catalog": {
            "stablecoins": list(STABLECOINS),
            "stablecoin_decimals": 2,
            "gold_backed_assets": list(GOLD_BACKED_ASSETS),
            "gold_backed_decimals": 6,
            "deposit_network_count": len(DEPOSIT_NETWORKS),
            "withdrawal_network_count": len(WITHDRAWAL_NETWORKS),
            "deposit_only_networks": list(DEPOSIT_ONLY_NETWORKS),
            "fiat_currency_count": len(FIAT_CURRENCIES),
            "webhook_event_count": len(WEBHOOK_EVENTS),
            "fee_standard_percent": FEE_STANDARD_PERCENT,
            "fee_on_request_min_percent": FEE_ON_REQUEST_MIN_PERCENT,
            "withdrawal_commission_percent": WITHDRAWAL_COMMISSION_PERCENT,
        },
    }


class PaymosPanel(Panel):
    """Django Debug Toolbar panel tracing Paymos Merchant API v1 calls, webhooks, and config sanity."""

    is_async = True
    title = _("Paymos")
    nav_title = _("Paymos")
    template = "paymos_debug_toolbar/panels/paymos.html"

    def __init__(self, toolbar: Any, get_response: Any) -> None:
        super().__init__(toolbar, get_response)
        self._recorder: PaymosTraceRecorder | None = None
        self._recorder_token: Token[PaymosTraceRecorder | None] | None = None

    @property
    def nav_subtitle(self) -> str:
        stats = self.get_stats()
        summary = stats.get("summary")
        if not isinstance(summary, Mapping):
            return ""
        api_count = int(summary.get("api_call_count", 0))
        wh_count = int(summary.get("webhook_count", 0))
        total_ms = float(summary.get("total_api_ms", 0.0))

        parts: list[str] = []
        if api_count:
            noun = "call" if api_count == 1 else "calls"
            parts.append(f"{api_count} API {noun} ({total_ms:.1f} ms)")
        if wh_count:
            noun = "webhook" if wh_count == 1 else "webhooks"
            parts.append(f"{wh_count} {noun}")
        if not parts:
            env = stats.get("environment", {})
            warnings = env.get("warnings", ()) if isinstance(env, Mapping) else ()
            if warnings:
                return f"{len(warnings)} config warning(s)"
            return "No Paymos activity"
        return " · ".join(parts)

    def _create_recorder(self) -> PaymosTraceRecorder:
        max_entries, allow_loopback = _read_panel_options()
        return PaymosTraceRecorder(
            max_entries=max_entries,
            explicit_secrets=_collect_configured_secrets(),
            allow_loopback_http=allow_loopback,
        )

    def enable_instrumentation(self) -> None:
        if self._recorder_token is not None:
            return
        self._recorder = self._create_recorder()
        self._recorder_token = set_active_recorder(self._recorder)

    def disable_instrumentation(self) -> None:
        if self._recorder_token is not None:
            token = self._recorder_token
            rec = self._recorder
            self._recorder_token = None
            reset_active_recorder(token, expected=rec)

    def process_request(self, request: Any) -> Any:
        # Works seamlessly across WSGI, ASGI coroutine functions, callable async objects,
        # sync-wrapper-returning-awaitable panel chains, and context hops.
        if _is_async_callable(self.get_response):
            async def _aprocess() -> Any:
                local_token: Token[PaymosTraceRecorder | None] | None = None
                if self._recorder is None:
                    self._recorder = self._create_recorder()
                rec = self._recorder
                if get_active_recorder() is not rec:
                    local_token = set_active_recorder(rec)
                try:
                    return await self.get_response(request)
                finally:
                    if local_token is not None:
                        reset_active_recorder(local_token, expected=rec)

            return _aprocess()

        local_token: Token[PaymosTraceRecorder | None] | None = None
        if self._recorder is None:
            self._recorder = self._create_recorder()
        rec = self._recorder
        if get_active_recorder() is not rec:
            local_token = set_active_recorder(rec)
        try:
            response = self.get_response(request)
        finally:
            if local_token is not None:
                reset_active_recorder(local_token, expected=rec)

        if inspect.isawaitable(response):
            async def _await_chained(
                awaitable: Any,
                bound_rec: PaymosTraceRecorder,
            ) -> Any:
                inner_token: Token[PaymosTraceRecorder | None] | None = None
                if get_active_recorder() is not bound_rec:
                    inner_token = set_active_recorder(bound_rec)
                try:
                    return await awaitable
                finally:
                    if inner_token is not None:
                        reset_active_recorder(inner_token, expected=bound_rec)

            return _await_chained(response, rec)

        return response

    def generate_stats(self, request: Any, response: Any) -> None:
        recorder = self._recorder if self._recorder is not None else self._create_recorder()
        stats = recorder.to_stats()
        stats["environment"] = inspect_django_paymos_environment()
        self.record_stats(stats)

    def generate_server_timing(self, request: Any, response: Any) -> None:
        stats = self.get_stats()
        summary = stats.get("summary")
        if not isinstance(summary, Mapping):
            return
        api_count = int(summary.get("api_call_count", 0))
        if api_count > 0:
            total_ms = round(float(summary.get("total_api_ms", 0.0)), 2)
            noun = "call" if api_count == 1 else "calls"
            self.record_server_timing(
                "paymos_api_time",
                f"Paymos {api_count} API {noun}",
                total_ms,
            )

    @classmethod
    def run_checks(cls) -> list[DjangoCheckWarning]:
        env = inspect_django_paymos_environment()
        check_messages: list[DjangoCheckWarning] = []
        for item in env.get("warning_checks", ()):
            check_messages.append(
                DjangoCheckWarning(
                    item["message"],
                    id=item["id"],
                )
            )
        return check_messages

"""Thread- and async-safe per-request ``ContextVar`` trace recorder for ``PaymosPanel``.

Security invariants:
- Isolates traces per request via :class:`contextvars.ContextVar` so concurrent
  sync WSGI threads and concurrent async ASGI coroutines never bleed Paymos data
  across requests.
- Strictly caps recorded entries per request (default ``100``, bounded ``1..500``).
- Sanitizes and truncates EVERY recorded string through the Wave 52 redactor
  (:func:`redact_and_truncate` and :func:`sanitize_for_display`) BEFORE storing
  into records or Django Debug Toolbar ``record_stats()`` / ``HistoryPanel`` snapshots.
- NEVER stores raw API keys, raw API signing secrets, raw base64 HMAC signatures,
  raw ``X-Webhook-Signature`` digests, or raw webhook signing secrets.
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from .catalog import (
    API_BASE_URL,
    AUTHORIZATION_SCHEME,
    is_webhook_event,
    validate_api_base_url,
)
from .redactor import (
    MAX_DECODE_PASSES,
    REDACTED,
    KeyEnvironment,
    classify_api_key,
    contains_control_char,
    contains_lone_surrogate,
    redact_and_truncate,
    sanitize_for_display,
    scrub_control_chars,
)

__all__ = (
    "DEFAULT_MAX_RECORDED_ENTRIES",
    "MAX_RECORDED_ENTRIES_CAP",
    "VALID_SECRET_SLOTS",
    "VALID_VERIFICATION_STATUSES",
    "PaymosApiCallRecord",
    "PaymosTraceRecorder",
    "PaymosWebhookRecord",
    "get_active_recorder",
    "inspect_authorization_header",
    "record_api_call",
    "record_webhook_delivery",
    "reset_active_recorder",
    "sanitize_query_string",
    "set_active_recorder",
    "strip_url_userinfo",
    "trace_paymos_request",
)

DEFAULT_MAX_RECORDED_ENTRIES = 100
MAX_RECORDED_ENTRIES_CAP = 500
VALID_VERIFICATION_STATUSES: frozenset[str] = frozenset({"valid", "invalid", "replayed"})
VALID_SECRET_SLOTS: frozenset[str] = frozenset({"primary", "previous", "none"})

_QUERY_SPLIT_RE = re.compile(r"([&;])")
_KEY_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SENSITIVE_QUERY_SUBSTRINGS: tuple[str, ...] = (
    "secret",
    "token",
    "password",
    "passwd",
    "signature",
    "hmac",
    "credential",
    "session",
    "apikey",
    "apisecret",
    "accesskey",
    "privatekey",
    "passphrase",
    "bearer",
    "authorization",
)
_SENSITIVE_QUERY_TOKENS: frozenset[str] = frozenset(
    {"sig", "pwd", "key", "auth", "pass", "jwt", "otp", "pin"}
)

_ACTIVE_RECORDER: ContextVar[PaymosTraceRecorder | None] = ContextVar(
    "paymos_debug_toolbar_active_recorder",
    default=None,
)


def _clamp_max_entries(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_MAX_RECORDED_ENTRIES
    if value < 1:
        return 1
    if value > MAX_RECORDED_ENTRIES_CAP:
        return MAX_RECORDED_ENTRIES_CAP
    return value


def _sanitize_duration_ms(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        return 0.0
    return round(min(fval, 3_600_000.0), 3)


def _sanitize_status_code(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if 100 <= value <= 599:
        return value
    return None


def _sanitize_optional_int(value: Any, *, min_val: int = 0, max_val: int = 10_000_000) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if min_val <= value <= max_val:
        return value
    return None


def inspect_authorization_header(
    authorization: str | None,
    *,
    unsigned_route: bool = False,
) -> tuple[str, str]:
    """Classify an outbound ``Authorization`` header into ``(safe_status, env_hint)``.

    NEVER retains or returns raw API keys, raw API secrets, or base64 HMAC signatures.
    """
    if authorization is None or (isinstance(authorization, str) and not authorization.strip()):
        return ("unsigned" if unsigned_route else "missing"), ("unsigned" if unsigned_route else "unknown")
    if not isinstance(authorization, str):
        return "invalid_header", "unknown"
    if contains_control_char(authorization) or contains_lone_surrogate(authorization):
        return "invalid_header", "unknown"

    stripped = authorization.strip()
    scheme, sep, rest = stripped.partition(" ")
    if not sep:
        return "non_canonical_scheme", "unknown"
    if scheme != AUTHORIZATION_SCHEME:
        return "non_canonical_scheme", "unknown"

    api_key_part, colon, sig_part = rest.strip().partition(":")
    if not colon or not api_key_part or not sig_part:
        return f"{AUTHORIZATION_SCHEME} (malformed)", "unknown"
    try:
        meta = classify_api_key(api_key_part)
    except ValueError:
        return f"{AUTHORIZATION_SCHEME} (invalid_key)", "unknown"

    env_hint = "live" if meta.environment == KeyEnvironment.LIVE else "sandbox"
    return f"{AUTHORIZATION_SCHEME} ({meta.masked_key})", env_hint


def strip_url_userinfo(url_or_origin: str) -> str:
    """Replace any ``username[:password]@`` authority userinfo with ``[REDACTED]@``."""
    if not isinstance(url_or_origin, str) or "@" not in url_or_origin:
        return url_or_origin if isinstance(url_or_origin, str) else ""

    if "://" in url_or_origin:
        scheme, rest = url_or_origin.split("://", 1)
        delim_positions = [idx for idx in (rest.find("/"), rest.find("?"), rest.find("#")) if idx != -1]
        auth_end = min(delim_positions) if delim_positions else len(rest)
        authority = rest[:auth_end]
        tail = rest[auth_end:]
        if "@" in authority:
            hostport = authority.rsplit("@", 1)[1]
            return f"{scheme}://{REDACTED}@{hostport}{tail}"
        return url_or_origin

    delim_positions = [
        idx
        for idx in (url_or_origin.find("/"), url_or_origin.find("?"), url_or_origin.find("#"))
        if idx != -1
    ]
    auth_end = min(delim_positions) if delim_positions else len(url_or_origin)
    authority = url_or_origin[:auth_end]
    tail = url_or_origin[auth_end:]
    if "@" in authority:
        hostport = authority.rsplit("@", 1)[1]
        return f"{REDACTED}@{hostport}{tail}"
    return url_or_origin


def _is_sensitive_query_key(raw_key: str) -> bool:
    """Return ``True`` if a query parameter name (including percent-decoded forms) is sensitive."""
    if not raw_key:
        return False
    cur = raw_key
    for _ in range(MAX_DECODE_PASSES):
        if "%" not in cur and "+" not in cur:
            break
        nxt = unquote_plus(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    else:
        if ("%" in cur or "+" in cur) and unquote_plus(cur, errors="replace") != cur:
            # Excessive multi-pass encoding in parameter key -> fail closed.
            return True

    norm = scrub_control_chars(cur).strip().lower()
    if not norm:
        return False
    for needle in _SENSITIVE_QUERY_SUBSTRINGS:
        if needle in norm:
            return True
    if norm.startswith("auth") or norm.endswith("key") or norm.endswith("sig") or norm.endswith("pwd"):
        return True
    tokens = [tok for tok in _KEY_TOKEN_SPLIT_RE.split(norm) if tok]
    for tok in tokens:
        if tok in _SENSITIVE_QUERY_TOKENS:
            return True
    return False


def sanitize_query_string(query: str | None, explicit_secrets: Sequence[str] = ()) -> str:
    """Redact sensitive query parameter values and secrets before truncating for toolbar storage."""
    if not isinstance(query, str) or not query:
        return ""
    stripped = query[1:] if query.startswith("?") else query
    if not stripped:
        return ""

    parts = _QUERY_SPLIT_RE.split(stripped)
    rebuilt: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            rebuilt.append(part)
            continue
        if not part:
            continue
        if "=" in part:
            raw_k, raw_v = part.split("=", 1)
            if _is_sensitive_query_key(raw_k):
                safe_k = sanitize_for_display(raw_k, explicit_secrets) or "param"
                rebuilt.append(f"{safe_k}={REDACTED}")
            else:
                rebuilt.append(f"{raw_k}={raw_v}")
        else:
            rebuilt.append(part)

    joined = "".join(rebuilt)
    clean_query = redact_and_truncate(joined, 256, explicit_secrets)
    if clean_query and not clean_query.startswith("?") and clean_query != REDACTED:
        return f"?{clean_query}"
    return clean_query


def _sanitize_origin(
    host_or_url: str | None,
    *,
    allow_loopback_http: bool = False,
    explicit_secrets: Sequence[str] = (),
) -> tuple[str, bool]:
    """Validate and normalize an API host/origin against ``https://api.paymos.io`` or explicit loopback."""
    if not isinstance(host_or_url, str) or not host_or_url.strip():
        return API_BASE_URL, True

    candidate = host_or_url.strip()
    if "://" not in candidate and not candidate.startswith("/"):
        candidate = f"https://{candidate}"

    had_userinfo = False
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
                had_userinfo = True
                origin_only = strip_url_userinfo(f"{parsed.scheme}://{parsed.netloc}")
            else:
                origin_only = f"{parsed.scheme}://{parsed.netloc}"
        else:
            origin_only = strip_url_userinfo(candidate)
            had_userinfo = "@" in origin_only
    except ValueError:
        origin_only = strip_url_userinfo(candidate)
        had_userinfo = "@" in origin_only

    if not had_userinfo:
        try:
            canonical = validate_api_base_url(origin_only, allow_loopback_http=allow_loopback_http)
            return canonical, True
        except ValueError:
            pass

    safe_display = redact_and_truncate(origin_only, 128, explicit_secrets)
    return (safe_display or "(invalid origin)"), False


def _sanitize_path(path: str | None, explicit_secrets: Sequence[str] = ()) -> str:
    if not isinstance(path, str) or not path.strip():
        return "/"
    clean = redact_and_truncate(path.strip(), 256, explicit_secrets)
    if not clean:
        return "/"
    return clean if clean.startswith("/") else f"/{clean}"


@dataclass(frozen=True)
class PaymosApiCallRecord:
    """Immutable, pre-sanitized record of a single outbound Paymos Merchant API v1 call."""

    method: str
    path: str
    query: str
    host: str
    origin_trusted: bool
    environment: str
    status_code: int | None
    duration_ms: float
    auth_scheme_status: str
    timestamp_header_present: bool
    error_code: str | None = None
    error_detail: str | None = None
    recorded_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "host": self.host,
            "origin_trusted": self.origin_trusted,
            "environment": self.environment,
            "status_code": self.status_code,
            "duration_ms": self.duration_ms,
            "auth_scheme_status": self.auth_scheme_status,
            "timestamp_header_present": self.timestamp_header_present,
            "error_code": self.error_code,
            "error_detail": self.error_detail,
            "recorded_at": self.recorded_at,
        }


@dataclass(frozen=True)
class PaymosWebhookRecord:
    """Immutable, pre-sanitized record of a single inbound Paymos webhook verification."""

    event_id: str
    event_type: str
    is_known_event_type: bool
    verification_status: str
    secret_slot: str
    tolerance_seconds: int | None
    skew_seconds: int | None
    signature_count: int
    problem_status: int | None = None
    problem_code: str | None = None
    problem_detail: str | None = None
    is_test: bool | None = None
    duration_ms: float = 0.0
    recorded_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "is_known_event_type": self.is_known_event_type,
            "verification_status": self.verification_status,
            "secret_slot": self.secret_slot,
            "tolerance_seconds": self.tolerance_seconds,
            "skew_seconds": self.skew_seconds,
            "signature_count": self.signature_count,
            "problem_status": self.problem_status,
            "problem_code": self.problem_code,
            "problem_detail": self.problem_detail,
            "is_test": self.is_test,
            "duration_ms": self.duration_ms,
            "recorded_at": self.recorded_at,
        }


class PaymosTraceRecorder:
    """Bounded, fail-closed per-request trace recorder storing zero raw secrets."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_MAX_RECORDED_ENTRIES,
        explicit_secrets: Sequence[str] = (),
        allow_loopback_http: bool = False,
    ) -> None:
        self._max_entries = _clamp_max_entries(max_entries)
        self._explicit_secrets: tuple[str, ...] = tuple(
            s for s in explicit_secrets if isinstance(s, str) and s
        )
        self._allow_loopback_http = allow_loopback_http is True
        self._api_calls: list[PaymosApiCallRecord] = []
        self._webhook_deliveries: list[PaymosWebhookRecord] = []
        self._dropped_api_calls = 0
        self._dropped_webhook_deliveries = 0

    def __repr__(self) -> str:
        return (
            f"PaymosTraceRecorder(max_entries={self._max_entries}, "
            f"api_calls={len(self._api_calls)}, "
            f"webhook_deliveries={len(self._webhook_deliveries)})"
        )

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def api_calls(self) -> tuple[PaymosApiCallRecord, ...]:
        return tuple(self._api_calls)

    @property
    def webhook_deliveries(self) -> tuple[PaymosWebhookRecord, ...]:
        return tuple(self._webhook_deliveries)

    @property
    def dropped_api_calls(self) -> int:
        return self._dropped_api_calls

    @property
    def dropped_webhook_deliveries(self) -> int:
        return self._dropped_webhook_deliveries

    def record_api_call(
        self,
        *,
        method: str,
        path: str,
        host: str = API_BASE_URL,
        query: str = "",
        status_code: int | None = None,
        duration_ms: float = 0.0,
        authorization_header: str | None = None,
        auth_scheme_status: str | None = None,
        environment: str | None = None,
        timestamp_header_present: bool = False,
        error_code: str | None = None,
        error_detail: str | None = None,
        allow_loopback_http: bool | None = None,
    ) -> PaymosApiCallRecord | None:
        """Sanitize and record an outbound Paymos Merchant API v1 call."""
        if len(self._api_calls) >= self._max_entries:
            self._dropped_api_calls += 1
            return None

        secrets = self._explicit_secrets
        raw_method = sanitize_for_display(str(method), secrets).upper() if method else "GET"
        clean_method = raw_method[:16] if raw_method.isalpha() else "UNKNOWN"
        clean_path = _sanitize_path(path, secrets)
        clean_query = sanitize_query_string(query, secrets)

        eff_loopback = (
            self._allow_loopback_http
            if allow_loopback_http is None
            else (allow_loopback_http is True)
        )
        clean_host, trusted = _sanitize_origin(
            host,
            allow_loopback_http=eff_loopback,
            explicit_secrets=secrets,
        )

        lower_path = clean_path.lower()
        unsigned_route = lower_path in (
            "/v1/time",
            "/v1/time/",
            "/v1/sandbox/time",
            "/v1/sandbox/time/",
        )
        if auth_scheme_status is not None:
            safe_auth = redact_and_truncate(auth_scheme_status, 96, secrets) or "unknown"
            inferred_env = "unsigned" if unsigned_route else "unknown"
        else:
            safe_auth, inferred_env = inspect_authorization_header(
                authorization_header,
                unsigned_route=unsigned_route,
            )

        clean_env = (
            environment
            if environment in ("live", "sandbox", "unsigned", "unknown")
            else inferred_env
        )
        safe_err_code = (
            redact_and_truncate(error_code, 64, secrets)
            if isinstance(error_code, str) and error_code
            else None
        )
        safe_err_detail = (
            redact_and_truncate(error_detail, 240, secrets)
            if isinstance(error_detail, str) and error_detail
            else None
        )

        entry = PaymosApiCallRecord(
            method=clean_method,
            path=clean_path,
            query=clean_query,
            host=clean_host,
            origin_trusted=trusted,
            environment=clean_env,
            status_code=_sanitize_status_code(status_code),
            duration_ms=_sanitize_duration_ms(duration_ms),
            auth_scheme_status=safe_auth,
            timestamp_header_present=bool(timestamp_header_present),
            error_code=safe_err_code or None,
            error_detail=safe_err_detail or None,
            recorded_at=round(time.time(), 3),
        )
        self._api_calls.append(entry)
        return entry

    def record_webhook_delivery(
        self,
        *,
        event_id: str,
        event_type: str,
        verification_status: str = "valid",
        secret_slot: str = "primary",
        tolerance_seconds: int | None = None,
        skew_seconds: int | None = None,
        signature_count: int = 1,
        problem_status: int | None = None,
        problem_code: str | None = None,
        problem_detail: str | None = None,
        is_test: bool | None = None,
        duration_ms: float = 0.0,
    ) -> PaymosWebhookRecord | None:
        """Sanitize and record an inbound Paymos webhook delivery on the current request."""
        if len(self._webhook_deliveries) >= self._max_entries:
            self._dropped_webhook_deliveries += 1
            return None

        secrets = self._explicit_secrets
        clean_event_id = redact_and_truncate(event_id, 128, secrets) or "(unknown)"
        clean_event_type = redact_and_truncate(event_type, 128, secrets) or "(unknown)"
        known = is_webhook_event(clean_event_type)

        clean_status = (
            verification_status
            if verification_status in VALID_VERIFICATION_STATUSES
            else "invalid"
        )
        clean_slot = secret_slot if secret_slot in VALID_SECRET_SLOTS else "none"
        clean_sig_count = _sanitize_optional_int(signature_count, min_val=0, max_val=64) or 0

        safe_problem_status = _sanitize_status_code(problem_status)
        if safe_problem_status is not None and safe_problem_status < 400:
            safe_problem_status = None
        safe_problem_code = (
            redact_and_truncate(problem_code, 64, secrets)
            if isinstance(problem_code, str) and problem_code
            else None
        )
        safe_problem_detail = (
            redact_and_truncate(problem_detail, 240, secrets)
            if isinstance(problem_detail, str) and problem_detail
            else None
        )

        entry = PaymosWebhookRecord(
            event_id=clean_event_id,
            event_type=clean_event_type,
            is_known_event_type=known,
            verification_status=clean_status,
            secret_slot=clean_slot,
            tolerance_seconds=_sanitize_optional_int(tolerance_seconds, min_val=0, max_val=86_400),
            skew_seconds=_sanitize_optional_int(skew_seconds, min_val=0, max_val=100_000_000),
            signature_count=clean_sig_count,
            problem_status=safe_problem_status,
            problem_code=safe_problem_code or None,
            problem_detail=safe_problem_detail or None,
            is_test=is_test if isinstance(is_test, bool) else None,
            duration_ms=_sanitize_duration_ms(duration_ms),
            recorded_at=round(time.time(), 3),
        )
        self._webhook_deliveries.append(entry)
        return entry

    def to_stats(self) -> dict[str, Any]:
        """Serialize strictly sanitized, JSON-compatible stats for ``Panel.record_stats`` & ``HistoryPanel``."""
        api_dicts = [entry.to_dict() for entry in self._api_calls]
        wh_dicts = [entry.to_dict() for entry in self._webhook_deliveries]
        total_api_ms = round(sum(entry.duration_ms for entry in self._api_calls), 2)
        api_errors = sum(
            1
            for entry in self._api_calls
            if (entry.status_code is not None and entry.status_code >= 400) or entry.error_code
        )
        untrusted_origins = sum(1 for entry in self._api_calls if not entry.origin_trusted)
        wh_valid = sum(1 for entry in self._webhook_deliveries if entry.verification_status == "valid")
        wh_invalid = sum(1 for entry in self._webhook_deliveries if entry.verification_status == "invalid")
        wh_replayed = sum(1 for entry in self._webhook_deliveries if entry.verification_status == "replayed")

        return {
            "api_calls": api_dicts,
            "webhook_deliveries": wh_dicts,
            "summary": {
                "api_call_count": len(api_dicts),
                "total_api_ms": total_api_ms,
                "api_error_count": api_errors,
                "untrusted_origin_count": untrusted_origins,
                "webhook_count": len(wh_dicts),
                "webhook_valid_count": wh_valid,
                "webhook_invalid_count": wh_invalid,
                "webhook_replayed_count": wh_replayed,
            },
            "dropped_api_calls": self._dropped_api_calls,
            "dropped_webhook_deliveries": self._dropped_webhook_deliveries,
            "max_entries": self._max_entries,
        }


def get_active_recorder() -> PaymosTraceRecorder | None:
    """Return the active per-request :class:`PaymosTraceRecorder`, or ``None`` if inactive."""
    return _ACTIVE_RECORDER.get()


def set_active_recorder(recorder: PaymosTraceRecorder | None) -> Token[PaymosTraceRecorder | None]:
    """Bind ``recorder`` to the current thread/async context and return its reset token."""
    return _ACTIVE_RECORDER.set(recorder)


def reset_active_recorder(
    token: Token[PaymosTraceRecorder | None],
    *,
    expected: PaymosTraceRecorder | None = None,
) -> None:
    """Safely reset the active recorder ``ContextVar`` token without clobbering outer contexts."""
    try:
        _ACTIVE_RECORDER.reset(token)
    except ValueError:
        if expected is None or _ACTIVE_RECORDER.get() is expected:
            _ACTIVE_RECORDER.set(None)


@contextmanager
def trace_paymos_request(
    *,
    max_entries: int = DEFAULT_MAX_RECORDED_ENTRIES,
    explicit_secrets: Sequence[str] = (),
    allow_loopback_http: bool = False,
) -> Iterator[PaymosTraceRecorder]:
    """Context manager installing a fresh isolated :class:`PaymosTraceRecorder` for the current block."""
    recorder = PaymosTraceRecorder(
        max_entries=max_entries,
        explicit_secrets=explicit_secrets,
        allow_loopback_http=allow_loopback_http,
    )
    token = set_active_recorder(recorder)
    try:
        yield recorder
    finally:
        reset_active_recorder(token, expected=recorder)


def record_api_call(
    *,
    method: str,
    path: str,
    host: str = API_BASE_URL,
    query: str = "",
    status_code: int | None = None,
    duration_ms: float = 0.0,
    authorization_header: str | None = None,
    auth_scheme_status: str | None = None,
    environment: str | None = None,
    timestamp_header_present: bool = False,
    error_code: str | None = None,
    error_detail: str | None = None,
    allow_loopback_http: bool | None = None,
    recorder: PaymosTraceRecorder | None = None,
) -> PaymosApiCallRecord | None:
    """Record an outbound Paymos API call on the active request recorder (no-op when inactive)."""
    target = recorder if recorder is not None else get_active_recorder()
    if target is None:
        return None
    return target.record_api_call(
        method=method,
        path=path,
        host=host,
        query=query,
        status_code=status_code,
        duration_ms=duration_ms,
        authorization_header=authorization_header,
        auth_scheme_status=auth_scheme_status,
        environment=environment,
        timestamp_header_present=timestamp_header_present,
        error_code=error_code,
        error_detail=error_detail,
        allow_loopback_http=allow_loopback_http,
    )


def record_webhook_delivery(
    *,
    event_id: str,
    event_type: str,
    verification_status: str = "valid",
    secret_slot: str = "primary",
    tolerance_seconds: int | None = None,
    skew_seconds: int | None = None,
    signature_count: int = 1,
    problem_status: int | None = None,
    problem_code: str | None = None,
    problem_detail: str | None = None,
    is_test: bool | None = None,
    duration_ms: float = 0.0,
    recorder: PaymosTraceRecorder | None = None,
) -> PaymosWebhookRecord | None:
    """Record an inbound Paymos webhook delivery on the active request recorder (no-op when inactive)."""
    target = recorder if recorder is not None else get_active_recorder()
    if target is None:
        return None
    return target.record_webhook_delivery(
        event_id=event_id,
        event_type=event_type,
        verification_status=verification_status,
        secret_slot=secret_slot,
        tolerance_seconds=tolerance_seconds,
        skew_seconds=skew_seconds,
        signature_count=signature_count,
        problem_status=problem_status,
        problem_code=problem_code,
        problem_detail=problem_detail,
        is_test=is_test,
        duration_ms=duration_ms,
    )

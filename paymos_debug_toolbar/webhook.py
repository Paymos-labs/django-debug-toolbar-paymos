"""Constant-time Paymos ``X-Webhook-Signature`` verification, strict HTTP framing, and RFC 8259 JSON parsing.

Security guarantees:
- Strictly accepts ONLY ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``
  (``t > 0``, lowercase 64-char hex).
- Strict HTTP framing order on :func:`verify_django_webhook_request`:
  1. ``405`` + ``Allow: POST``: case-sensitive ``"POST"`` including method-override
     headers (``X-HTTP-Method-Override``, ``X-Method-Override``, ``X-HTTP-Method``)
     and ``_method`` query parameter (without false positives on valid UTF-8 + ``%XX``).
  2. ``413``: 1 MiB body cap enforced on declared ``Content-Length`` and bounded streaming
     read BEFORE checking ``415`` ``Content-Encoding``.
  3. ``415``: single ``"identity"`` ``Content-Encoding`` only (absent allowed).
  4. ``400``: ``CL+TE`` conflicts, invalid ``Transfer-Encoding`` (only single ``"chunked"``),
     invalid/duplicate/mismatched ``Content-Length``, RFC 9110 header syntax/controls,
     forbidden signature header aliases, and duplicate ``X-Webhook-Signature`` headers
     (including O(N) comma-joined duplicates).
  5. ``415``: ``Content-Type`` must be ``application/json`` (optional ``charset=utf-8``).
  6. ``401`` + ``WWW-Authenticate``: uniform fail-closed signature verification using
     branchless :func:`hmac.compare_digest` across primary + rotated ``previous_secret``
     (with non-prefixed constant-work dummy key ``b"paymos-djdt-constant-work-pad0"``),
     failing closed whenever the primary secret is empty/``None``/invalid even if
     ``previous_secret`` is set, and supporting ``0..86400s`` tolerance (allowing ``0``).
  7. ``400``: strict UTF-8 + RFC 8259 JSON parser rejecting duplicate keys (including
     ``\\uXXXX`` escapes), depth ``> 32``, numeric tokens ``> 64`` chars / exponent DoS /
     non-finite constants, lone surrogates, and ``event_id``/``event_type`` outer whitespace,
     C0/C1 controls, ``U+2028``/``U+2029``, Unicode ``\\p{Cf}`` format characters, or
     ``> 256`` chars, while preserving JSON ``null`` in ``data``.
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import io
import json
import math
import re
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, NoReturn, Union
from urllib.parse import unquote

from django.core.exceptions import RequestDataTooBig
from django.http import HttpResponse
from django.http.request import UnreadablePostError

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_BODY_BYTES_UPPER_CAP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event,
)
from .problem_details import (
    ProblemDetails,
    build_problem_details,
    problem_http_response,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_webhook_secret,
)

__all__ = (
    "FORBIDDEN_SIGNATURE_ALIASES",
    "FORBIDDEN_SIGNATURE_ALIAS_SET",
    "MAX_JSON_EXPONENT",
    "MAX_JSON_NUMBER_CHARS",
    "MAX_WEBHOOK_HEADER_LENGTH",
    "MAX_WEBHOOK_JSON_DEPTH",
    "MAX_WEBHOOK_SECRETS",
    "MAX_WEBHOOK_SIGNATURES",
    "PAYMOS_WWW_AUTHENTICATE",
    "HeaderInput",
    "ParsedWebhookHeader",
    "PaymosWebhookEvent",
    "RawBodyInput",
    "SecretInput",
    "WebhookClientDisconnectedError",
    "WebhookError",
    "WebhookHeaderError",
    "WebhookMethodNotAllowedError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookReplayError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "decode_and_validate_payload",
    "extract_webhook_signature_header",
    "has_comma_joined_duplicate_signature",
    "is_valid_rfc9110_header_name",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_content_encoding_values",
    "validate_content_type_values",
    "validate_transfer_encoding_values",
    "validate_webhook_envelope",
    "verify_django_webhook_request",
    "verify_webhook_headers",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "webhook_error_to_http_response",
    "webhook_error_to_problem",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]
HeaderInput = Union[Mapping[str, Any], Sequence[tuple[str, str]]]

MAX_WEBHOOK_HEADER_LENGTH = 8192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_SECRETS = 8
MAX_WEBHOOK_JSON_DEPTH = 32
MAX_JSON_NUMBER_CHARS = 64
MAX_JSON_EXPONENT = 10_000
PAYMOS_WWW_AUTHENTICATE = 'HMAC-SHA256 realm="paymos-webhook"'

_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
_VALID_PCT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}", re.ASCII)
_READ_CHUNK_SIZE = 8192
_MAX_EMPTY_STREAM_READS = 1024

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_ASCII_OWS = " \t"
_DUMMY_TIMING_KEY = b"paymos-djdt-constant-work-pad0"

_ALIAS_VENDOR = "paymos"
FORBIDDEN_SIGNATURE_ALIASES: tuple[str, ...] = (
    f"x-{_ALIAS_VENDOR}-signature",
    f"x-{_ALIAS_VENDOR}-webhook",
    f"x-{_ALIAS_VENDOR}-webhook-signature",
    f"{_ALIAS_VENDOR}-signature",
    f"{_ALIAS_VENDOR}-webhook-signature",
    "webhook-signature",
    "webhook-signatures",
    "x-webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
)
FORBIDDEN_SIGNATURE_ALIAS_SET: frozenset[str] = frozenset(FORBIDDEN_SIGNATURE_ALIASES)

_METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-method-override", "x-http-method"}
)
_METHOD_OVERRIDE_META_KEYS = (
    "HTTP_X_HTTP_METHOD_OVERRIDE",
    "HTTP_X_METHOD_OVERRIDE",
    "HTTP_X_HTTP_METHOD",
)

_ENVELOPE_CORE_KEYS: frozenset[str] = frozenset(
    {"event_id", "event_type", "version", "occurred_at", "data"}
)


class WebhookError(ValueError):
    """Base error for Paymos webhook signature, header, framing, and payload failures."""

    http_status: int = 400
    problem_code: str = "invalid_webhook"

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_webhook",
        problem_code: str | None = None,
    ) -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason
        if problem_code is not None:
            self.problem_code = problem_code


class WebhookVerificationError(WebhookError):
    """Raised when ``X-Webhook-Signature`` cryptographic, syntax, or replay verification fails."""

    http_status = 401
    problem_code = "invalid_signature"

    def __init__(
        self,
        message: str = "Webhook signature verification failed.",
        *,
        reason: str = "invalid_signature",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_signature")


class WebhookHeaderError(WebhookError):
    """Raised when webhook request headers are malformed, duplicated, conflicting, or use aliases."""

    http_status = 400
    problem_code = "invalid_header"

    def __init__(
        self,
        message: str = "Webhook request headers are invalid.",
        *,
        reason: str = "invalid_header",
        problem_code: str = "invalid_header",
    ) -> None:
        super().__init__(message, reason=reason, problem_code=problem_code)


class WebhookClientDisconnectedError(WebhookError):
    """Raised when a client disconnects before completing the webhook request body."""

    http_status = 400
    problem_code = "client_disconnected"

    def __init__(
        self,
        message: str = "Client disconnected before completing webhook request.",
        *,
        reason: str = "client_disconnected",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="client_disconnected")


class WebhookPayloadTooLargeError(WebhookError):
    """Raised when a webhook request exceeds ``max_body_bytes``."""

    http_status = 413
    problem_code = "payload_too_large"

    def __init__(
        self,
        message: str = "Webhook payload exceeds maximum allowed size.",
        *,
        reason: str = "payload_too_large",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="payload_too_large")


class WebhookPayloadError(WebhookError):
    """Raised when a verified webhook payload fails UTF-8, JSON, framing, or envelope validation."""

    http_status = 400
    problem_code = "invalid_payload"

    def __init__(
        self,
        message: str = "Webhook payload is malformed.",
        *,
        reason: str = "invalid_payload",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_payload")


class WebhookMethodNotAllowedError(WebhookError):
    """Raised when a webhook endpoint receives a non-POST HTTP request or method override."""

    http_status = 405
    problem_code = "method_not_allowed"

    def __init__(
        self,
        message: str = "Webhook endpoint requires HTTP POST.",
        *,
        reason: str = "method_not_allowed",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="method_not_allowed")


class WebhookUnsupportedMediaTypeError(WebhookError):
    """Raised when a webhook request sends a non-identity Content-Encoding or non-JSON Content-Type."""

    http_status = 415
    problem_code = "unsupported_media_type"

    def __init__(
        self,
        message: str = "Webhook request media type or Content-Encoding is unsupported.",
        *,
        reason: str = "unsupported_media_type",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="unsupported_media_type")


class WebhookReplayError(WebhookError):
    """Raised when a duplicate webhook event is rejected by replay protection."""

    http_status = 409
    problem_code = "duplicate_event"

    def __init__(
        self,
        message: str = "Webhook event has already been processed.",
        *,
        reason: str = "duplicate_event",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="duplicate_event")


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    matched_secret_index: int | None = None
    matched_secret_slot: str = "none"  # "primary", "previous", or "none"
    signature_count: int = 0
    skew_seconds: int | None = None


@dataclass(frozen=True)
class PaymosWebhookEvent:
    """Typed, immutable Paymos webhook event verified from exact raw UTF-8 bytes."""

    event_id: str
    event_type: str
    version: int
    occurred_at: int
    data: dict[str, Any]
    raw_body: bytes = field(default=b"", repr=False)
    signature_timestamp: int | None = None
    matched_secret_slot: str = "primary"
    is_duplicate: bool = False
    extra: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.extra, MappingProxyType):
            object.__setattr__(self, "extra", MappingProxyType(dict(self.extra)))

    @property
    def is_known_event_type(self) -> bool:
        """Return ``True`` iff ``event_type`` is one of the 18 canonical Paymos webhook events."""
        return is_webhook_event(self.event_type)

    @property
    def is_test(self) -> bool | None:
        """Return ``data['is_test']`` when present as a boolean, else ``None``."""
        raw = self.data.get("is_test")
        return raw if isinstance(raw, bool) else None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = dict(self.extra)
        result.update(
            {
                "event_id": self.event_id,
                "event_type": self.event_type,
                "version": self.version,
                "occurred_at": self.occurred_at,
                "data": dict(self.data),
            }
        )
        return result


_FIXED_HEADER_PROBLEMS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "unsupported_signature_header": (
            "unsupported_signature_header",
            "Legacy or aliased webhook signature headers are not accepted; use X-Webhook-Signature only.",
        ),
        "duplicate_signature_header": (
            "duplicate_signature_header",
            "Duplicate X-Webhook-Signature headers are not allowed.",
        ),
        "invalid_content_length": (
            "invalid_content_length",
            "Request Content-Length header is invalid or conflicting.",
        ),
        "invalid_transfer_encoding": (
            "invalid_transfer_encoding",
            "Request Transfer-Encoding header is invalid.",
        ),
        "invalid_header": (
            "invalid_header",
            "Request contains malformed HTTP headers.",
        ),
    }
)


def webhook_error_to_problem(exc: WebhookError) -> ProblemDetails:
    """Map a :class:`WebhookError` to a fixed, non-oracle RFC 9457 :class:`ProblemDetails`."""
    if isinstance(exc, WebhookPayloadTooLargeError):
        return build_problem_details(
            413,
            "payload_too_large",
            "Webhook payload exceeds maximum allowed size.",
        )
    if isinstance(exc, WebhookMethodNotAllowedError):
        return build_problem_details(
            405,
            "method_not_allowed",
            "Webhook endpoint requires HTTP POST.",
        )
    if isinstance(exc, WebhookUnsupportedMediaTypeError):
        if exc.reason == "unsupported_content_type":
            return build_problem_details(
                415,
                "unsupported_media_type",
                "Webhook Content-Type must be application/json.",
            )
        return build_problem_details(
            415,
            "unsupported_media_type",
            "Webhook payload must not use non-identity Content-Encoding.",
        )
    if isinstance(exc, WebhookReplayError):
        return build_problem_details(
            409,
            "duplicate_event",
            "Webhook event has already been processed.",
        )
    if isinstance(exc, WebhookClientDisconnectedError):
        return build_problem_details(
            400,
            "client_disconnected",
            "Client disconnected before completing webhook request.",
        )
    if isinstance(exc, WebhookHeaderError):
        code, detail = _FIXED_HEADER_PROBLEMS.get(
            exc.problem_code,
            ("invalid_header", "Request contains malformed HTTP headers."),
        )
        return build_problem_details(400, code, detail)
    if isinstance(exc, WebhookPayloadError):
        return build_problem_details(
            400,
            "invalid_payload",
            "Webhook payload is malformed.",
        )
    return build_problem_details(
        401,
        "invalid_signature",
        "Webhook signature verification failed.",
    )


def webhook_error_to_http_response(exc: WebhookError) -> HttpResponse:
    """Convert a :class:`WebhookError` into an RFC 9457 Django :class:`HttpResponse`."""
    problem = webhook_error_to_problem(exc)
    extra: dict[str, str] | None = None
    if problem.status == 405:
        extra = {"Allow": "POST"}
    elif problem.status == 401:
        extra = {"WWW-Authenticate": PAYMOS_WWW_AUTHENTICATE}
    return problem_http_response(problem, extra_headers=extra)


def is_valid_rfc9110_header_name(name: Any) -> bool:
    """Return ``True`` iff ``name`` is a valid RFC 9110 HTTP field-name token."""
    return (
        isinstance(name, str)
        and 1 <= len(name) <= 256
        and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))
    )


def has_comma_joined_duplicate_signature(value: str) -> bool:
    """Return ``True`` in O(N) time if ``value`` contains >= 2 comma-separated ``t=`` parts."""
    if not isinstance(value, str) or "," not in value:
        return False
    t_count = 0
    for part in value.split(","):
        eq_idx = part.find("=")
        if eq_idx > 0 and part[:eq_idx].strip(_ASCII_OWS) == "t":
            t_count += 1
            if t_count >= 2:
                return True
    return False


def validate_content_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow absent or single ``identity`` Content-Encoding token (ASCII OWS only)."""
    if not values:
        return
    if len(values) > 1:
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")
    raw_ce = values[0]
    if (
        not isinstance(raw_ce, str)
        or not raw_ce
        or "," in raw_ce
        or contains_control_char(raw_ce)
        or contains_lone_surrogate(raw_ce)
    ):
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")
    tok = raw_ce.strip(_ASCII_OWS)
    if not tok or not tok.isascii() or tok.lower() != "identity":
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")


def validate_transfer_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow only a single ``chunked`` Transfer-Encoding token (ASCII OWS only)."""
    if not values:
        return
    if len(values) > 1:
        raise WebhookHeaderError(
            "Duplicate Transfer-Encoding headers are not allowed.",
            reason="invalid_transfer_encoding",
            problem_code="invalid_transfer_encoding",
        )
    raw_te = values[0]
    if not isinstance(raw_te, str) or not raw_te or "," in raw_te:
        raise WebhookHeaderError(
            "Transfer-Encoding must specify a single 'chunked' token.",
            reason="invalid_transfer_encoding",
            problem_code="invalid_transfer_encoding",
        )
    tok = raw_te.strip(_ASCII_OWS)
    if not tok or not tok.isascii() or tok.lower() != "chunked":
        raise WebhookHeaderError(
            "Transfer-Encoding must be strictly 'chunked'.",
            reason="invalid_transfer_encoding",
            problem_code="invalid_transfer_encoding",
        )


def validate_content_type_values(values: Sequence[str], *, required: bool = True) -> None:
    """Strictly require ``application/json`` (optional ``charset=utf-8``) -> HTTP 415 otherwise."""
    if not values:
        if required:
            raise WebhookUnsupportedMediaTypeError(
                "Webhook Content-Type must be application/json.",
                reason="unsupported_content_type",
            )
        return
    if len(values) > 1:
        raise WebhookUnsupportedMediaTypeError(
            "Duplicate Content-Type headers are not allowed.",
            reason="unsupported_content_type",
        )
    raw_ct = values[0]
    if (
        not isinstance(raw_ct, str)
        or not raw_ct
        or contains_control_char(raw_ct)
        or contains_lone_surrogate(raw_ct)
        or not raw_ct.isascii()
    ):
        raise WebhookUnsupportedMediaTypeError(
            "Webhook Content-Type must be application/json.",
            reason="unsupported_content_type",
        )
    parts = raw_ct.split(";")
    media_type = parts[0].strip(_ASCII_OWS).lower()
    if media_type != "application/json":
        raise WebhookUnsupportedMediaTypeError(
            "Webhook Content-Type must be application/json.",
            reason="unsupported_content_type",
        )
    seen_charset = False
    for param in parts[1:]:
        cleaned = param.strip(_ASCII_OWS)
        if not cleaned:
            raise WebhookUnsupportedMediaTypeError(
                "Malformed Content-Type parameter.",
                reason="unsupported_content_type",
            )
        p_name, sep, p_val = cleaned.partition("=")
        if not sep:
            raise WebhookUnsupportedMediaTypeError(
                "Malformed Content-Type parameter.",
                reason="unsupported_content_type",
            )
        p_key = p_name.strip(_ASCII_OWS).lower()
        p_v = p_val.strip(_ASCII_OWS)
        if len(p_v) >= 2 and p_v[0] == '"' and p_v[-1] == '"':
            p_v = p_v[1:-1]
        if p_key == "charset":
            if seen_charset or p_v.lower() != "utf-8":
                raise WebhookUnsupportedMediaTypeError(
                    "Webhook Content-Type charset must be utf-8.",
                    reason="unsupported_content_type",
                )
            seen_charset = True


def _iter_header_pairs(headers: HeaderInput) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, email.message.Message):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                raise WebhookHeaderError(
                    "HTTP header names and values must be strings.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append((raw_name, raw_val))
        return pairs

    if isinstance(headers, Mapping):
        if callable(getattr(headers, "getall", None)):
            for raw_name, raw_val in headers.items():
                if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                    raise WebhookHeaderError(
                        "HTTP header names and values must be strings.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    )
                pairs.append((raw_name, raw_val))
            return pairs

        get_all = getattr(headers, "get_all", None) or getattr(headers, "getlist", None)
        if callable(get_all):
            seen_exact_names: set[str] = set()
            for raw_name in headers.keys():
                if not isinstance(raw_name, str):
                    raise WebhookHeaderError(
                        "HTTP header name must be a string.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    )
                if raw_name in seen_exact_names:
                    continue
                seen_exact_names.add(raw_name)
                values = get_all(raw_name)
                if values is None:
                    continue
                for val in values:
                    if not isinstance(val, str):
                        raise WebhookHeaderError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                            problem_code="invalid_header",
                        )
                    pairs.append((raw_name, val))
            return pairs

        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookHeaderError(
                    "HTTP header name must be a string.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            if isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
            elif isinstance(raw_val, Sequence) and not isinstance(raw_val, (bytes, bytearray)):
                for item in raw_val:
                    if not isinstance(item, str):
                        raise WebhookHeaderError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                            problem_code="invalid_header",
                        )
                    pairs.append((raw_name, item))
            else:
                raise WebhookHeaderError(
                    "HTTP header value must be a string.",
                    reason="invalid_header_value",
                    problem_code="invalid_header",
                )
        return pairs

    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                raise WebhookHeaderError(
                    "HTTP header pairs must be (name, value) string tuples.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append((entry[0], entry[1]))
        return pairs

    raise WebhookHeaderError(
        "HTTP headers must be a mapping or sequence of (name, value) tuples.",
        reason="invalid_header_name",
        problem_code="invalid_header",
    )


def extract_webhook_signature_header(
    headers: HeaderInput,
    *,
    reject_non_identity_content_encoding: bool = False,
) -> str:
    """Strictly extract the single ``X-Webhook-Signature`` header with RFC 9110 validation."""
    pairs = _iter_header_pairs(headers)
    matched_values: list[str] = []
    content_encoding_values: list[str] = []
    has_forbidden_alias = False

    for name, value in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        lower_name = name.lower()
        if lower_name == "content-encoding":
            content_encoding_values.append(value)
        elif lower_name in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower_name == _CANONICAL_HEADER_LOWER:
            matched_values.append(value)

    if reject_non_identity_content_encoding and content_encoding_values:
        validate_content_encoding_values(content_encoding_values)

    if has_forbidden_alias:
        raise WebhookHeaderError(
            f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )
    if len(matched_values) > 1 or any(
        has_comma_joined_duplicate_signature(val) for val in matched_values
    ):
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )
    if not matched_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    return matched_values[0]


def _to_required_bytes(body: Any) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            return None
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def _normalize_webhook_secrets(
    secret: SecretInput | None,
    previous_webhook_secret: str | None = None,
) -> list[tuple[str, bytes]] | None:
    """Validate primary + optional rotated secrets. Fails closed if primary is empty/None/invalid."""
    candidates: list[tuple[str, Any]] = []
    if secret is None:
        return None
    if isinstance(secret, str):
        if not secret:
            return None
        candidates.append(("primary", secret))
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        if len(secret) == 0:
            return None
        for idx, item in enumerate(secret):
            slot = "primary" if idx == 0 else "previous"
            candidates.append((slot, item))
    else:
        return None

    if previous_webhook_secret is not None:
        if not isinstance(previous_webhook_secret, str):
            return None
        if previous_webhook_secret != "":
            candidates.append(("previous", previous_webhook_secret))

    if not candidates or len(candidates) > MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()
    for slot, item in candidates:
        try:
            clean = validate_webhook_secret(item)
        except ValueError:
            return None
        key_bytes = clean.encode("utf-8")
        if key_bytes not in seen:
            seen.add(key_bytes)
            encoded.append((slot, key_bytes))
    return encoded if encoded else None


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            if len(value) > 12:
                return None
            parsed_ts = int(value)
            if parsed_ts <= 0 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase 64-char hex HMAC-SHA256 webhook signature over ``{t}.{raw_body}``."""
    clean_secret = validate_webhook_secret(secret)
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(f"Webhook timestamp must be an integer between 1 and {MAX_UNIX_TIMESTAMP}.")
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(clean_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret != "":
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` in constant time across ALL ``(secret, v1)`` pairs."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or max_body_bytes < 1
        or max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_max_body_bytes",
            message="max_body_bytes must be a positive integer within the allowed cap.",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )
    if len(raw_bytes) > max_body_bytes:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message=f"Webhook payload exceeds maximum allowed size of {max_body_bytes} bytes.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds <= 0
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message="Webhook timestamp is outside the allowed replay tolerance window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_payload = parsed.timestamp_str.encode("ascii") + b"." + raw_bytes
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    effective_previous = (
        previous_webhook_secret if previous_webhook_secret is not None else previous_secret
    )
    if (
        previous_webhook_secret is not None
        and previous_secret is not None
        and previous_webhook_secret != previous_secret
    ):
        secret_slots = None
    else:
        secret_slots = _normalize_webhook_secrets(
            secret,
            previous_webhook_secret=effective_previous,
        )

    if secret_slots is None:
        dummy_digest = hmac.new(_DUMMY_TIMING_KEY, signed_payload, hashlib.sha256).digest()
        for candidate_digest in candidate_digests:
            hmac.compare_digest(candidate_digest, dummy_digest)
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_secret",
            message="At least one valid whsec_* primary webhook signing secret is required.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    expected_digests = [
        (slot, hmac.new(key_bytes, signed_payload, hashlib.sha256).digest())
        for slot, key_bytes in secret_slots
    ]

    # Constant-time comparison across ALL (secret, v1) pairs with ZERO early exit.
    matched = 0
    matched_index: int | None = None
    matched_secret_index: int | None = None
    matched_slot = "none"
    for secret_idx, (slot, expected_digest) in enumerate(expected_digests):
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            eq = 1 if hmac.compare_digest(candidate_digest, expected_digest) else 0
            is_first_hit = eq & (1 - matched)
            if is_first_hit:
                matched_index = sig_idx
                matched_secret_index = secret_idx
                matched_slot = slot
            matched |= eq

    if matched == 1 and matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_secret_index=matched_secret_index,
            matched_secret_slot=matched_slot,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature did not match payload.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_headers(
    raw_body: RawBodyInput,
    headers: HeaderInput,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Validate body cap (413) BEFORE Content-Encoding (415) and headers, then verify signature."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or max_body_bytes < 1
        or max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_max_body_bytes",
            message="max_body_bytes must be a positive integer within the allowed cap.",
        )
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )
    if len(raw_bytes) > max_body_bytes:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message=f"Webhook payload exceeds maximum allowed size of {max_body_bytes} bytes.",
        )
    try:
        sig_header = extract_webhook_signature_header(
            headers,
            reject_non_identity_content_encoding=True,
        )
    except WebhookError as exc:
        return WebhookVerificationResult(
            valid=False,
            reason=exc.reason,
            message=str(exc),
        )
    return verify_webhook_signature_detailed(
        raw_bytes,
        sig_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> bool:
    """Return ``True`` iff ``X-Webhook-Signature`` verifies in constant time."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    ).valid


# ---------------------------------------------------------------------------
# Strict RFC 8259 JSON parser & Paymos envelope validation
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _make_strict_int_parser(max_number_chars: int):
    def _parse_int(token: str) -> int:
        if len(token) > max_number_chars:
            raise ValueError("JSON integer token exceeds maximum allowed length.")
        return int(token)

    return _parse_int


def _make_strict_float_parser(max_number_chars: int):
    def _parse_float(token: str) -> float:
        if len(token) > max_number_chars:
            raise ValueError("JSON numeric token exceeds maximum allowed length.")
        e_idx = token.find("e")
        if e_idx == -1:
            e_idx = token.find("E")
        if e_idx != -1:
            exp_str = token[e_idx + 1 :]
            if exp_str.startswith(("+", "-")):
                exp_str = exp_str[1:]
            if not exp_str or len(exp_str) > 5 or int(exp_str) > MAX_JSON_EXPONENT:
                raise ValueError("JSON numeric exponent exceeds maximum allowed bound.")
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("JSON float overflowed to non-finite value.")
        return val

    return _parse_float


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ValueError("JSON nesting depth exceeded.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key.")
        obj[key] = val
    return obj


def strict_json_loads(
    text: str,
    *,
    max_depth: int = MAX_WEBHOOK_JSON_DEPTH,
    max_number_chars: int = MAX_JSON_NUMBER_CHARS,
) -> Any:
    """Parse strict RFC 8259 JSON rejecting duplicate keys (incl. ``\\uXXXX``), depth > 32, surrogates, unbounded numbers, and NaN/Infinity.

    Preserves JSON ``null`` values as Python ``None`` inside parsed objects and arrays.
    """
    if not isinstance(text, str) or contains_lone_surrogate(text):
        raise ValueError("Invalid JSON text.")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer.")
    if (
        isinstance(max_number_chars, bool)
        or not isinstance(max_number_chars, int)
        or max_number_chars < 1
    ):
        raise ValueError("max_number_chars must be a positive integer.")

    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
        parse_int=_make_strict_int_parser(max_number_chars),
        parse_float=_make_strict_float_parser(max_number_chars),
    )
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def _contains_unicode_format_char(value: str) -> bool:
    """Return ``True`` if ``value`` contains any Unicode ``\\p{Cf}`` format character."""
    return any(unicodedata.category(ch) == "Cf" for ch in value)


def _is_valid_webhook_identifier(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 256
        and value == value.strip()
        and not contains_control_char(value)
        and not contains_lone_surrogate(value)
        and not _contains_unicode_format_char(value)
    )


def validate_webhook_envelope(
    parsed: Any,
    *,
    require_known_event_type: bool = False,
    raw_body: bytes = b"",
    signature_timestamp: int | None = None,
    matched_secret_slot: str = "primary",
) -> PaymosWebhookEvent:
    """Validate canonical Paymos webhook event envelope fields into a :class:`PaymosWebhookEvent`."""
    if not isinstance(parsed, dict):
        raise WebhookPayloadError("Webhook payload must be a JSON object.", reason="invalid_payload")

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if not _is_valid_webhook_identifier(event_id):
        raise WebhookPayloadError(
            "Webhook event_id must be 1..256 chars without outer whitespace, controls, or format chars."
        )
    if not _is_valid_webhook_identifier(event_type):
        raise WebhookPayloadError(
            "Webhook event_type must be 1..256 chars without outer whitespace, controls, or format chars."
        )
    if require_known_event_type and not is_webhook_event(event_type):
        raise WebhookPayloadError("Unsupported Paymos webhook event_type.")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise WebhookPayloadError("Webhook version must be a positive integer.")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at <= 0
        or occurred_at > MAX_UNIX_TIMESTAMP
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    extra = {k: v for k, v in parsed.items() if k not in _ENVELOPE_CORE_KEYS}
    return PaymosWebhookEvent(
        event_id=event_id,
        event_type=event_type,
        version=version,
        occurred_at=occurred_at,
        data=data,
        raw_body=raw_body,
        signature_timestamp=signature_timestamp,
        matched_secret_slot=matched_secret_slot,
        extra=extra,
    )


def decode_and_validate_payload(
    raw_bytes: bytes,
    *,
    require_known_event_type: bool = False,
    signature_timestamp: int | None = None,
    matched_secret_slot: str = "primary",
) -> PaymosWebhookEvent:
    """Strictly decode UTF-8 JSON bytes and validate the Paymos webhook envelope."""
    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WebhookPayloadError("Webhook body is not valid UTF-8.", reason="invalid_utf8") from exc

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = strict_json_loads(json_text, max_depth=MAX_WEBHOOK_JSON_DEPTH)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise WebhookPayloadError("Webhook body is not valid JSON.", reason="invalid_json") from exc

    return validate_webhook_envelope(
        parsed,
        require_known_event_type=require_known_event_type,
        raw_body=raw_bytes,
        signature_timestamp=signature_timestamp,
        matched_secret_slot=matched_secret_slot,
    )


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    require_known_event_type: bool = False,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> PaymosWebhookEvent:
    """Verify ``X-Webhook-Signature`` over exact raw bytes, then decode and validate event JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if not result.valid:
        if result.reason == "payload_too_large":
            raise WebhookPayloadTooLargeError()
        raise WebhookVerificationError(
            "Webhook signature verification failed.",
            reason=result.reason or "invalid_signature",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise WebhookPayloadError("Webhook body must be valid UTF-8.", reason="invalid_utf8")
    return decode_and_validate_payload(
        raw_bytes,
        require_known_event_type=require_known_event_type,
        signature_timestamp=result.timestamp,
        matched_secret_slot=result.matched_secret_slot,
    )


# ---------------------------------------------------------------------------
# Strict Django HttpRequest HTTP Framing & Webhook Verification
# ---------------------------------------------------------------------------


def _query_has_method_override(query_str: str) -> bool:
    """Detect ``_method`` query parameter (including multi-pass ``%XX``) without false-positives on UTF-8 + ``%XX``."""
    if not query_str:
        return False
    for pair in re.split(r"[&;]", query_str):
        if not pair:
            continue
        raw_key = pair.split("=", 1)[0]
        if not raw_key:
            continue
        if raw_key.replace("+", " ").strip().lower() == "_method":
            return True
        if "%" in raw_key and _VALID_PCT_ESCAPE_RE.search(raw_key):
            cur = raw_key
            for _ in range(6):
                nxt = unquote(cur, errors="replace")
                if nxt == cur:
                    break
                if nxt.replace("+", " ").strip().lower() == "_method":
                    return True
                cur = nxt
            else:
                if _VALID_PCT_ESCAPE_RE.search(cur) and unquote(cur, errors="replace") != cur:
                    return True
    return False


def _decode_raw_header_pair(raw_k: Any, raw_v: Any) -> tuple[str, str]:
    if isinstance(raw_k, (bytes, bytearray)):
        try:
            k_str = bytes(raw_k).decode("ascii")
        except UnicodeDecodeError as exc:
            raise WebhookHeaderError(
                "HTTP header name must be ASCII.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            ) from exc
    elif isinstance(raw_k, str):
        k_str = raw_k
    else:
        raise WebhookHeaderError(
            "HTTP header name must be str or bytes.",
            reason="invalid_header_name",
            problem_code="invalid_header",
        )

    if isinstance(raw_v, (bytes, bytearray)):
        v_str = bytes(raw_v).decode("latin-1")
    elif isinstance(raw_v, str):
        v_str = raw_v
    else:
        raise WebhookHeaderError(
            "HTTP header value must be str or bytes.",
            reason="invalid_header_value",
            problem_code="invalid_header",
        )
    return (k_str, v_str)


def _extract_django_raw_headers(request: Any) -> list[tuple[str, str]]:
    meta = getattr(request, "META", None)
    if not isinstance(meta, Mapping):
        meta = {}

    explicit_raw = meta.get("paymos.raw_headers")
    if explicit_raw is None:
        explicit_raw = meta.get("wsgi.raw_headers")
    if explicit_raw is not None:
        if not isinstance(explicit_raw, Sequence) or isinstance(explicit_raw, (str, bytes, bytearray)):
            raise WebhookHeaderError(
                "Raw headers must be a sequence of (name, value) pairs.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        pairs: list[tuple[str, str]] = []
        for item in explicit_raw:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise WebhookHeaderError(
                    "Malformed raw header pair.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append(_decode_raw_header_pair(item[0], item[1]))
        return pairs

    scope = getattr(request, "scope", None)
    if isinstance(scope, Mapping) and scope.get("headers") is not None:
        asgi_headers = scope["headers"]
        if not isinstance(asgi_headers, Sequence) or isinstance(asgi_headers, (str, bytes, bytearray)):
            raise WebhookHeaderError(
                "ASGI scope headers must be a sequence of (name, value) pairs.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        pairs = []
        for item in asgi_headers:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise WebhookHeaderError(
                    "Malformed ASGI header pair.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append(_decode_raw_header_pair(item[0], item[1]))
        return pairs

    pairs = []
    if "CONTENT_LENGTH" in meta:
        cl_val = meta["CONTENT_LENGTH"]
        if cl_val is not None and cl_val != "":
            if not isinstance(cl_val, str):
                raise WebhookHeaderError(
                    "CONTENT_LENGTH must be a string.",
                    reason="invalid_content_length",
                    problem_code="invalid_content_length",
                )
            pairs.append(("Content-Length", cl_val))
    if "CONTENT_TYPE" in meta:
        ct_val = meta["CONTENT_TYPE"]
        if ct_val is not None and ct_val != "":
            if not isinstance(ct_val, str):
                raise WebhookHeaderError(
                    "CONTENT_TYPE must be a string.",
                    reason="invalid_header_value",
                    problem_code="invalid_header",
                )
            pairs.append(("Content-Type", ct_val))

    for key, val in meta.items():
        if not isinstance(key, str) or not key.startswith("HTTP_"):
            continue
        hdr_name = key[5:].replace("_", "-")
        if not isinstance(val, str):
            raise WebhookHeaderError(
                "HTTP header value must be a string.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        pairs.append((hdr_name, val))
    return pairs


def _has_method_override(request: Any, raw_pairs: Sequence[tuple[str, str]]) -> bool:
    for name, _ in raw_pairs:
        if name.lower() in _METHOD_OVERRIDE_HEADERS:
            return True
    meta = getattr(request, "META", None)
    if isinstance(meta, Mapping):
        for meta_key in _METHOD_OVERRIDE_META_KEYS:
            if meta_key in meta:
                return True
        qs = meta.get("QUERY_STRING")
        if isinstance(qs, str) and _query_has_method_override(qs):
            return True
        for raw_key in ("RAW_URI", "REQUEST_URI"):
            raw_uri = meta.get(raw_key)
            if isinstance(raw_uri, (bytes, bytearray)):
                raw_uri = bytes(raw_uri).decode("utf-8", errors="replace")
            if isinstance(raw_uri, str) and "?" in raw_uri:
                if _query_has_method_override(raw_uri.split("?", 1)[1].split("#", 1)[0]):
                    return True
    scope = getattr(request, "scope", None)
    if isinstance(scope, Mapping):
        scope_qs = scope.get("query_string")
        if isinstance(scope_qs, (bytes, bytearray)):
            if _query_has_method_override(bytes(scope_qs).decode("utf-8", errors="replace")):
                return True
        elif isinstance(scope_qs, str) and _query_has_method_override(scope_qs):
            return True
    return False


def _is_valid_chunked_te(values: Sequence[str]) -> bool:
    if len(values) != 1:
        return False
    raw_te = values[0]
    if not isinstance(raw_te, str) or not raw_te or "," in raw_te:
        return False
    tok = raw_te.strip(_ASCII_OWS)
    return bool(tok) and tok.isascii() and tok.lower() == "chunked"


def _is_bounded_or_seekable_stream(stream: Any) -> bool:
    if isinstance(stream, io.BytesIO):
        return True
    if type(stream).__name__ in ("FakePayload", "LimitedStream"):
        return True
    seekable_fn = getattr(stream, "seekable", None)
    if callable(seekable_fn):
        try:
            return bool(seekable_fn())
        except Exception:
            return False
    return False


def _read_django_body_bounded(
    request: Any,
    *,
    max_body_bytes: int,
    declared_content_length: int | None,
    allow_unbounded_stream_read: bool = False,
) -> tuple[bytes, bool]:
    """Read raw body enforcing 413 cap without blocking non-seekable PEP 3333 keep-alive sockets."""
    cached = getattr(request, "_body", None)
    if isinstance(cached, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(cached)
        if len(raw_bytes) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        return raw_bytes, False

    meta = getattr(request, "META", None)
    wsgi_input = meta.get("wsgi.input") if isinstance(meta, Mapping) else None
    if wsgi_input is not None and not getattr(request, "_read_started", False):
        stream = wsgi_input
    else:
        stream = getattr(request, "_stream", None)
        if stream is None:
            stream = wsgi_input

    if stream is None or not callable(getattr(stream, "read", None)):
        try:
            body_bytes = request.body
        except RequestDataTooBig as exc:
            raise WebhookPayloadTooLargeError() from exc
        except (OSError, UnreadablePostError) as exc:
            raise WebhookClientDisconnectedError() from exc
        if len(body_bytes) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        return bytes(body_bytes), False

    is_bounded_stream = _is_bounded_or_seekable_stream(stream)
    if declared_content_length is None and not allow_unbounded_stream_read and not is_bounded_stream:
        return b"", False

    buf = bytearray()
    empty_reads = 0
    has_extra = False
    read_fn = stream.read
    try:
        while True:
            fake_rem = (
                getattr(stream, "_FakePayload__len", None)
                if type(stream).__name__ == "FakePayload"
                else None
            )
            if fake_rem is None and type(stream).__name__ == "LimitedStream":
                rem_attr = getattr(stream, "remaining", None)
                if isinstance(rem_attr, int) and not isinstance(rem_attr, bool) and rem_attr >= 0:
                    fake_rem = rem_attr
                else:
                    inner = getattr(stream, "stream", None)
                    if inner is not None and type(inner).__name__ == "FakePayload":
                        inner_rem = getattr(inner, "_FakePayload__len", None)
                        if isinstance(inner_rem, int) and inner_rem >= 0:
                            fake_rem = inner_rem
            if fake_rem == 0:
                break

            if declared_content_length is not None:
                if len(buf) < declared_content_length:
                    to_read = min(declared_content_length - len(buf), _READ_CHUNK_SIZE)
                else:
                    if isinstance(fake_rem, int) and fake_rem > 0:
                        if len(buf) + fake_rem > max_body_bytes:
                            raise WebhookPayloadTooLargeError()
                        has_extra = True
                        break
                    seekable_fn = getattr(stream, "seekable", None)
                    is_mem = isinstance(stream, io.BytesIO) or (
                        callable(seekable_fn) and bool(seekable_fn())
                    )
                    if not is_mem:
                        break
                    extra = read_fn(1)
                    if not extra:
                        break
                    if len(buf) + len(extra) > max_body_bytes:
                        raise WebhookPayloadTooLargeError()
                    # Check if total seekable length exceeds max_body_bytes (413 before 415/400).
                    remaining_to_cap = (max_body_bytes - len(buf) - len(extra)) + 1
                    more = read_fn(remaining_to_cap)
                    if more and (len(buf) + len(extra) + len(more) > max_body_bytes):
                        raise WebhookPayloadTooLargeError()
                    has_extra = True
                    break
            else:
                to_read = min((max_body_bytes - len(buf)) + 1, _READ_CHUNK_SIZE)

            if isinstance(fake_rem, int) and fake_rem > 0 and to_read > fake_rem:
                to_read = fake_rem
            if to_read <= 0:
                break

            chunk = read_fn(to_read)
            if chunk is None or chunk == b"":
                break
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise WebhookPayloadError(
                    "Request input stream yielded non-bytes chunk.",
                    reason="invalid_body_framing",
                )
            if len(chunk) == 0:
                empty_reads += 1
                if empty_reads > _MAX_EMPTY_STREAM_READS:
                    raise WebhookPayloadError(
                        "Excessive empty request body chunks.",
                        reason="invalid_body_framing",
                    )
                continue
            empty_reads = 0
            if len(buf) + len(chunk) > max_body_bytes:
                raise WebhookPayloadTooLargeError()
            buf.extend(chunk)
    except WebhookPayloadTooLargeError:
        try:
            if not hasattr(request, "_body"):
                request._body = b""
            request._read_started = True
        except (AttributeError, TypeError):
            pass
        raise
    except WebhookError:
        raise
    except RequestDataTooBig as exc:
        raise WebhookPayloadTooLargeError() from exc
    except (OSError, UnreadablePostError) as exc:
        raise WebhookClientDisconnectedError() from exc

    raw_bytes = bytes(buf)
    try:
        if not hasattr(request, "_body"):
            request._body = raw_bytes
        request._read_started = True
    except (AttributeError, TypeError):
        pass
    return raw_bytes, has_extra


def verify_django_webhook_request(
    request: Any,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    require_known_event_type: bool = False,
    require_json_content_type: bool = True,
    record_to_toolbar: bool = True,
) -> tuple[PaymosWebhookEvent, WebhookVerificationResult]:
    """Verify a Django ``HttpRequest`` webhook delivery with strict HTTP framing and optional toolbar recording.

    Strict framing order:
    1. ``405`` + ``Allow: POST`` (case-sensitive ``"POST"`` + method-override headers & ``_method``)
    2. ``413`` (1 MiB declared/streaming cap BEFORE ``415`` ``Content-Encoding``)
    3. ``415`` (single ``"identity"`` ``Content-Encoding``)
    4. ``400`` (``CL+TE``, invalid ``TE``/``CL``/mismatch, RFC 9110 syntax, aliases, duplicate sig)
    5. ``415`` (``Content-Type: application/json``)
    6. ``401`` (constant-time ``X-Webhook-Signature`` verification)
    7. ``400`` (strict UTF-8 + RFC 8259 JSON + envelope validation)
    """
    started = time.perf_counter()

    def _record_failure(exc: WebhookError, vr: WebhookVerificationResult | None = None) -> None:
        if not record_to_toolbar:
            return
        from .recorder import record_webhook_delivery

        problem = webhook_error_to_problem(exc)
        status_label = "replayed" if isinstance(exc, WebhookReplayError) else "invalid"
        record_webhook_delivery(
            event_id="(rejected)",
            event_type="(unverified)",
            verification_status=status_label,
            secret_slot="none",
            tolerance_seconds=tolerance_seconds if isinstance(tolerance_seconds, int) and not isinstance(tolerance_seconds, bool) else None,
            skew_seconds=vr.skew_seconds if vr is not None else None,
            signature_count=vr.signature_count if vr is not None else 0,
            problem_status=problem.status,
            problem_code=problem.code,
            problem_detail=problem.detail,
            duration_ms=(time.perf_counter() - started) * 1000.0,
        )

    try:
        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or max_body_bytes < 1
            or max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
        ):
            raise WebhookHeaderError("Invalid max_body_bytes.", reason="invalid_max_body_bytes")

        # 1. Strict case-sensitive POST + method-override check -> 405 + Allow: POST.
        meta = getattr(request, "META", None)
        raw_method = meta.get("REQUEST_METHOD", "") if isinstance(meta, Mapping) else ""
        req_method = getattr(request, "method", "")
        if raw_method != "POST" or req_method != "POST":
            raise WebhookMethodNotAllowedError()

        raw_pairs = _extract_django_raw_headers(request)
        if _has_method_override(request, raw_pairs):
            raise WebhookMethodNotAllowedError()

        content_length_values: list[str] = []
        transfer_encoding_values: list[str] = []
        content_encoding_values: list[str] = []
        content_type_values: list[str] = []
        signature_values: list[str] = []
        has_forbidden_alias = False
        header_syntax_error: WebhookHeaderError | None = None

        for name, value in raw_pairs:
            if not is_valid_rfc9110_header_name(name):
                if header_syntax_error is None:
                    header_syntax_error = WebhookHeaderError(
                        "HTTP header name violates RFC 9110 token syntax.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    )
                continue
            if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
                if header_syntax_error is None:
                    header_syntax_error = WebhookHeaderError(
                        "HTTP header value contains disallowed control characters.",
                        reason="invalid_header_value",
                        problem_code="invalid_header",
                    )
                continue
            lower = name.lower()
            if lower == "content-length":
                content_length_values.append(value)
            elif lower == "transfer-encoding":
                transfer_encoding_values.append(value)
            elif lower == "content-encoding":
                content_encoding_values.append(value)
            elif lower == "content-type":
                content_type_values.append(value)
            elif lower in FORBIDDEN_SIGNATURE_ALIAS_SET:
                has_forbidden_alias = True
            elif lower == _CANONICAL_HEADER_LOWER:
                signature_values.append(value)

        # Fast-path 413 if a single canonical Content-Length exceeds max_body_bytes BEFORE 415/400.
        declared_content_length: int | None = None
        cl_format_error: WebhookHeaderError | None = None
        if content_length_values:
            if len(content_length_values) > 1:
                cl_format_error = WebhookHeaderError(
                    "Duplicate Content-Length headers are not allowed.",
                    reason="duplicate_content_length",
                    problem_code="invalid_content_length",
                )
            else:
                raw_cl = content_length_values[0]
                if "," in raw_cl or not raw_cl or not _ASCII_DIGITS_RE.fullmatch(raw_cl):
                    cl_format_error = WebhookHeaderError(
                        "Content-Length header must contain ASCII digits only.",
                        reason="invalid_content_length",
                        problem_code="invalid_content_length",
                    )
                elif len(raw_cl) > 1 and raw_cl.startswith("0"):
                    cl_format_error = WebhookHeaderError(
                        "Leading zero-padded Content-Length header is not allowed.",
                        reason="invalid_content_length",
                        problem_code="invalid_content_length",
                    )
                elif len(raw_cl) > 18 or int(raw_cl) > max_body_bytes:
                    raise WebhookPayloadTooLargeError()
                else:
                    declared_content_length = int(raw_cl)

        # 2. Bounded streaming read enforces 413 BEFORE 415 Content-Encoding!
        body_check_cl = (
            None
            if (cl_format_error is not None or (content_length_values and transfer_encoding_values))
            else declared_content_length
        )
        allow_chunked_unbounded = (
            not content_length_values and _is_valid_chunked_te(transfer_encoding_values)
        )
        raw_bytes, has_extra_bytes = _read_django_body_bounded(
            request,
            max_body_bytes=max_body_bytes,
            declared_content_length=body_check_cl,
            allow_unbounded_stream_read=allow_chunked_unbounded,
        )

        # 3. 415 Content-Encoding (absent or single "identity").
        validate_content_encoding_values(content_encoding_values)

        # 4. 400 framing/header checks (RFC 9110 syntax, CL+TE, TE, CL, aliases, dup sig).
        if header_syntax_error is not None:
            raise header_syntax_error
        if content_length_values and transfer_encoding_values:
            raise WebhookHeaderError(
                "Conflicting Content-Length and Transfer-Encoding headers are not allowed.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        validate_transfer_encoding_values(transfer_encoding_values)
        if cl_format_error is not None:
            raise cl_format_error
        if declared_content_length is not None and (
            has_extra_bytes or len(raw_bytes) != declared_content_length
        ):
            raise WebhookPayloadError(
                "Webhook request body length does not match Content-Length.",
                reason="content_length_mismatch",
            )
        if has_forbidden_alias:
            raise WebhookHeaderError(
                f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
                reason="forbidden_header_alias",
                problem_code="unsupported_signature_header",
            )
        if len(signature_values) > 1 or any(
            has_comma_joined_duplicate_signature(val) for val in signature_values
        ):
            raise WebhookHeaderError(
                f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
                reason="duplicate_signature_header",
                problem_code="duplicate_signature_header",
            )

        # 5. 415 Content-Type (application/json).
        validate_content_type_values(content_type_values, required=require_json_content_type)

        # 6. 401 signature verification.
        sig_header = signature_values[0] if signature_values else None
        vr = verify_webhook_signature_detailed(
            raw_bytes,
            sig_header,
            secret,
            previous_webhook_secret=previous_webhook_secret,
            previous_secret=previous_secret,
            tolerance_seconds=tolerance_seconds,
            now_seconds=now_seconds,
            max_body_bytes=max_body_bytes,
        )
        if not vr.valid:
            exc_ver = WebhookVerificationError(
                "Webhook signature verification failed.",
                reason=vr.reason or "invalid_signature",
            )
            _record_failure(exc_ver, vr)
            raise exc_ver

        # 7. 400 strict UTF-8 + RFC 8259 JSON + envelope validation.
        event = decode_and_validate_payload(
            raw_bytes,
            require_known_event_type=require_known_event_type,
            signature_timestamp=vr.timestamp,
            matched_secret_slot=vr.matched_secret_slot,
        )

        if record_to_toolbar:
            from .recorder import record_webhook_delivery

            record_webhook_delivery(
                event_id=event.event_id,
                event_type=event.event_type,
                verification_status="valid",
                secret_slot=vr.matched_secret_slot,
                tolerance_seconds=tolerance_seconds,
                skew_seconds=vr.skew_seconds,
                signature_count=vr.signature_count,
                is_test=event.is_test,
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )

        return event, vr
    except WebhookError as exc:
        if not isinstance(exc, WebhookVerificationError):
            _record_failure(exc)
        raise

"""Opt-in, monkey-patch-free outbound Paymos API instrumentation hooks for ``urllib``, ``httpx``, and HTTP adapters.

None of these hooks mutate global stdlib or third-party HTTP modules at import time.
Applications explicitly attach the hook they want (``PaymosInstrumentedHTTPAdapter``,
``PaymosUrllibHandler``, or ``make_httpx_event_hooks`` / ``make_async_httpx_event_hooks``).
All captured headers, paths, queries, and error payloads are sanitized before storage.
"""

from __future__ import annotations

import time
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    REQUEST_TIMESTAMP_HEADER,
    validate_api_base_url,
)
from .problem_details import parse_problem_details
from .recorder import (
    PaymosTraceRecorder,
    get_active_recorder,
    record_api_call,
    strip_url_userinfo,
)

__all__ = (
    "PaymosInstrumentedHTTPAdapter",
    "PaymosUrllibHandler",
    "is_paymos_target_url",
    "make_async_httpx_event_hooks",
    "make_httpx_event_hooks",
)


def _extract_header_ci(headers: Mapping[str, Any] | None, target_lower: str) -> str | None:
    if not isinstance(headers, Mapping):
        return None
    for key, val in headers.items():
        if isinstance(key, str) and key.lower() == target_lower:
            return val if isinstance(val, str) else str(val)
    return None


def _split_url_parts(url: str) -> tuple[str, str, str]:
    safe_url = strip_url_userinfo(url)
    try:
        parsed = urlsplit(safe_url)
    except ValueError:
        return (safe_url, "/", "")
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else safe_url
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return origin, path, query


def _extract_buffered_response_text(response: Any, *, max_bytes: int = 16_384) -> str | None:
    """Safely read ONLY already-buffered response bytes without consuming unread streams."""
    try:
        buf = getattr(response, "_content", None)
        if isinstance(buf, (bytes, bytearray, memoryview)):
            return bytes(buf[:max_bytes]).decode("utf-8", errors="replace")
        # Never force-read unread streaming responses (e.g. httpx.ResponseNotRead or requests stream=True).
        if getattr(response, "_content_consumed", None) is False:
            return None
        if getattr(response, "is_stream_consumed", None) is False:
            return None
        if getattr(response, "is_closed", None) is False and buf is None:
            return None
        raw_text = getattr(response, "text", None)
        if isinstance(raw_text, str):
            return raw_text[:max_bytes]
    except Exception:
        return None
    return None


def is_paymos_target_url(url: str, *, allow_loopback_http: bool = False) -> bool:
    """Return ``True`` if ``url`` targets ``https://api.paymos.io`` or (when opted-in) loopback ``/v1/...``."""
    if not isinstance(url, str) or not url:
        return False
    origin, path, _ = _split_url_parts(url)
    try:
        canonical = validate_api_base_url(origin, allow_loopback_http=allow_loopback_http)
    except ValueError:
        return False
    if canonical == API_BASE_URL:
        return True
    return path == "/v1" or path.startswith("/v1/")


def _extract_problem_metadata(status_code: int | None, body_text: str | None) -> tuple[str | None, str | None]:
    if status_code is None or status_code < 400 or not isinstance(body_text, str) or not body_text:
        return None, None
    parsed = parse_problem_details(body_text, expected_status=status_code)
    if parsed is not None:
        return parsed.code, parsed.detail
    return None, None


class PaymosInstrumentedHTTPAdapter:
    """Opt-in wrapper around any ``send(request, **kwargs)`` HTTP adapter (``requests``, ``django-paymos``, custom).

    Delegates execution directly to the wrapped adapter (or callable transport) without
    monkey-patching globals, recording sanitized Paymos API v1 metrics into the active
    request's :class:`PaymosTraceRecorder`.
    """

    def __init__(
        self,
        wrapped: Any,
        *,
        allow_loopback_http: bool = False,
        record_all_hosts: bool = False,
        recorder: PaymosTraceRecorder | None = None,
    ) -> None:
        if wrapped is None or (not callable(getattr(wrapped, "send", None)) and not callable(wrapped)):
            raise TypeError("wrapped must expose a callable .send(request, **kwargs) method or be callable.")
        self._wrapped = wrapped
        self._allow_loopback_http = allow_loopback_http is True
        self._record_all_hosts = record_all_hosts is True
        self._explicit_recorder = recorder

    def _invoke(self, request: Any, **kwargs: Any) -> Any:
        send_fn = getattr(self._wrapped, "send", None)
        if callable(send_fn):
            return send_fn(request, **kwargs)
        return self._wrapped(request, **kwargs)

    def send(self, request: Any, **kwargs: Any) -> Any:
        url = str(getattr(request, "url", "") or "")
        method = str(getattr(request, "method", "GET") or "GET").upper()
        req_headers = getattr(request, "headers", None)
        should_record = self._record_all_hosts or is_paymos_target_url(
            url, allow_loopback_http=self._allow_loopback_http
        )

        started = time.perf_counter()
        response: Any = None
        error_code: str | None = None
        error_detail: str | None = None
        status_code: int | None = None

        try:
            response = self._invoke(request, **kwargs)
        except Exception as exc:
            error_code = "transport_error"
            error_detail = type(exc).__name__
            raise
        else:
            try:
                raw_status = getattr(response, "status_code", getattr(response, "status", None))
                if isinstance(raw_status, int) and not isinstance(raw_status, bool):
                    status_code = raw_status
                if status_code is not None and status_code >= 400:
                    raw_text = _extract_buffered_response_text(response)
                    if isinstance(raw_text, str):
                        error_code, error_detail = _extract_problem_metadata(status_code, raw_text)
            except Exception:
                pass
            return response
        finally:
            if should_record:
                origin, path, query = _split_url_parts(url)
                auth_header = _extract_header_ci(req_headers, "authorization")
                ts_header = _extract_header_ci(req_headers, REQUEST_TIMESTAMP_HEADER.lower())
                record_api_call(
                    method=method,
                    path=path,
                    host=origin,
                    query=query,
                    status_code=status_code,
                    duration_ms=(time.perf_counter() - started) * 1000.0,
                    authorization_header=auth_header,
                    timestamp_header_present=bool(ts_header),
                    error_code=error_code,
                    error_detail=error_detail,
                    allow_loopback_http=self._allow_loopback_http,
                    recorder=self._explicit_recorder,
                )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._wrapped, name)


class PaymosUrllibHandler(urllib.request.BaseHandler):
    """Opt-in ``urllib.request.BaseHandler`` recording outbound Paymos API calls cleanly.

    Usage::

        opener = urllib.request.build_opener(PaymosUrllibHandler())
        response = opener.open(req)
    """

    handler_order = 100

    def __init__(
        self,
        *,
        allow_loopback_http: bool = False,
        record_all_hosts: bool = False,
        recorder: PaymosTraceRecorder | None = None,
    ) -> None:
        self._allow_loopback_http = allow_loopback_http is True
        self._record_all_hosts = record_all_hosts is True
        self._explicit_recorder = recorder

    def _start_timing(self, req: urllib.request.Request) -> urllib.request.Request:
        setattr(req, "_paymos_djdt_started_at", time.perf_counter())
        return req

    def _finish_timing(self, req: urllib.request.Request, response: Any) -> Any:
        url = req.full_url
        if not (
            self._record_all_hosts
            or is_paymos_target_url(url, allow_loopback_http=self._allow_loopback_http)
        ):
            return response
        started = getattr(req, "_paymos_djdt_started_at", None)
        elapsed_ms = (time.perf_counter() - started) * 1000.0 if isinstance(started, float) else 0.0
        origin, path, query = _split_url_parts(url)
        headers = dict(req.header_items())
        auth_header = _extract_header_ci(headers, "authorization")
        ts_header = _extract_header_ci(headers, REQUEST_TIMESTAMP_HEADER.lower())
        raw_status = getattr(response, "status", getattr(response, "code", None))
        status_code = raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
        record_api_call(
            method=req.get_method(),
            path=path,
            host=origin,
            query=query,
            status_code=status_code,
            duration_ms=elapsed_ms,
            authorization_header=auth_header,
            timestamp_header_present=bool(ts_header),
            allow_loopback_http=self._allow_loopback_http,
            recorder=self._explicit_recorder,
        )
        return response

    http_request = _start_timing
    https_request = _start_timing
    http_response = _finish_timing
    https_response = _finish_timing


def make_httpx_event_hooks(
    *,
    allow_loopback_http: bool = False,
    record_all_hosts: bool = False,
    recorder: PaymosTraceRecorder | None = None,
) -> dict[str, list[Callable[..., Any]]]:
    """Build opt-in synchronous ``httpx.Client(event_hooks=...)`` hooks without requiring ``httpx``."""
    allow_lb = allow_loopback_http is True
    rec_all = record_all_hosts is True

    def on_request(request: Any) -> None:
        ext = getattr(request, "extensions", None)
        if isinstance(ext, dict):
            ext["paymos_djdt_started_at"] = time.perf_counter()

    def on_response(response: Any) -> None:
        target_rec = recorder if recorder is not None else get_active_recorder()
        if target_rec is None:
            return
        req = getattr(response, "request", None)
        if req is None:
            return
        url = str(getattr(req, "url", "") or "")
        if not (rec_all or is_paymos_target_url(url, allow_loopback_http=allow_lb)):
            return
        ext = getattr(req, "extensions", None)
        started = ext.get("paymos_djdt_started_at") if isinstance(ext, Mapping) else None
        elapsed_ms = (time.perf_counter() - started) * 1000.0 if isinstance(started, float) else 0.0
        origin, path, query = _split_url_parts(url)
        headers = getattr(req, "headers", None)
        auth_header = _extract_header_ci(headers, "authorization")
        ts_header = _extract_header_ci(headers, REQUEST_TIMESTAMP_HEADER.lower())
        raw_status = getattr(response, "status_code", None)
        status_code = raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
        err_code: str | None = None
        err_detail: str | None = None
        if status_code is not None and status_code >= 400:
            raw_text = _extract_buffered_response_text(response)
            if isinstance(raw_text, str):
                try:
                    err_code, err_detail = _extract_problem_metadata(status_code, raw_text)
                except Exception:
                    err_code, err_detail = None, None
        target_rec.record_api_call(
            method=str(getattr(req, "method", "GET") or "GET").upper(),
            path=path,
            host=origin,
            query=query,
            status_code=status_code,
            duration_ms=elapsed_ms,
            authorization_header=auth_header,
            timestamp_header_present=bool(ts_header),
            error_code=err_code,
            error_detail=err_detail,
            allow_loopback_http=allow_lb,
        )

    return {"request": [on_request], "response": [on_response]}


def make_async_httpx_event_hooks(
    *,
    allow_loopback_http: bool = False,
    record_all_hosts: bool = False,
    recorder: PaymosTraceRecorder | None = None,
) -> dict[str, list[Callable[..., Any]]]:
    """Build opt-in async ``httpx.AsyncClient(event_hooks=...)`` hooks without requiring ``httpx``."""
    sync_hooks = make_httpx_event_hooks(
        allow_loopback_http=allow_loopback_http,
        record_all_hosts=record_all_hosts,
        recorder=recorder,
    )
    sync_req = sync_hooks["request"][0]
    sync_resp = sync_hooks["response"][0]

    async def on_request(request: Any) -> None:
        sync_req(request)

    async def on_response(response: Any) -> None:
        sync_resp(response)

    return {"request": [on_request], "response": [on_response]}

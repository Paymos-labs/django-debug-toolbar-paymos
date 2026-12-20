"""Pytest Django + real ``django-debug-toolbar`` configuration fixture."""

from __future__ import annotations

import os
from typing import Any

import django
from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import include, path
from django.views.decorators.csrf import csrf_exempt

from paymos_debug_toolbar import (
    WebhookError,
    record_api_call,
    record_webhook_delivery,
    sign_request,
    verify_django_webhook_request,
    webhook_error_to_http_response,
)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.conftest")


def _always_show_toolbar(request: HttpRequest) -> bool:
    return True


def _sync_checkout_view(request: HttpRequest) -> HttpResponse:
    signed = sign_request(
        "pk_test_viewkey",
        "sk_test_viewsecret",
        1700000000,
        "POST",
        "/v1/invoices",
        body='{"amount":"25.00","currency":"USD"}',
    )
    record_api_call(
        method="POST",
        path="/v1/invoices",
        host="https://api.paymos.io",
        status_code=201,
        duration_ms=18.5,
        authorization_header=signed.authorization,
        timestamp_header_present=True,
    )
    record_webhook_delivery(
        event_id="evt_toolbar_demo_1",
        event_type="invoice.paid",
        verification_status="valid",
        secret_slot="primary",
        tolerance_seconds=300,
        skew_seconds=2,
        signature_count=1,
        is_test=True,
        duration_ms=1.4,
    )
    return HttpResponse("<!doctype html><html><body><h1>Checkout Demo</h1></body></html>")


async def _async_checkout_view(request: HttpRequest) -> HttpResponse:
    tag = request.GET.get("tag", "a")
    record_api_call(
        method="GET",
        path=f"/v1/invoices/inv_async_{tag}",
        host="https://api.paymos.io",
        status_code=200,
        duration_ms=7.25,
        authorization_header="HMAC-SHA256 pk_test_asynckey:abc123signature",
        timestamp_header_present=True,
    )
    return HttpResponse(f"<!doctype html><html><body><h1>Async {tag}</h1></body></html>")


def _xss_untrusted_trace_view(request: HttpRequest) -> HttpResponse:
    record_api_call(
        method="POST",
        path='/v1/invoices/<script>alert("xss1")</script>',
        query='?q="><img src=x onerror=alert(1)>',
        host="https://evil.example.com",
        status_code=400,
        duration_ms=3.1,
        authorization_header="HMAC-SHA256 pk_test_rawsecret999:SUPERSECRETSIG888",
        error_code="validation",
        error_detail='<b>bad</b> <script>alert("xss2")</script> sk_test_LEAKED99',
    )
    record_webhook_delivery(
        event_id='<script>alert("evt")</script>',
        event_type='invoice.<img src=x onerror=alert(2)>',
        verification_status="invalid",
        secret_slot="none",
        problem_status=401,
        problem_code="invalid_signature",
        problem_detail="<svg onload=alert(3)>",
    )
    return HttpResponse("<!doctype html><html><body><p>XSS Safety View</p></body></html>")


@csrf_exempt
def _webhook_endpoint_view(request: HttpRequest) -> HttpResponse:
    primary = getattr(settings, "PAYMOS_WEBHOOK_SECRET", "whsec_endpoint_primary_1")
    previous = getattr(settings, "PAYMOS_PREVIOUS_WEBHOOK_SECRET", None)
    try:
        event, result = verify_django_webhook_request(
            request,
            secret=primary,
            previous_webhook_secret=previous,
            now_seconds=1700000000,
            tolerance_seconds=300,
        )
    except WebhookError as exc:
        return webhook_error_to_http_response(exc)
    return JsonResponse(
        {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "slot": result.matched_secret_slot,
        }
    )


if not settings.configured:
    settings.configure(
        DEBUG=True,
        SECRET_KEY="django-debug-toolbar-paymos-test-only-key",
        ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"],
        ROOT_URLCONF="tests.conftest",
        INTERNAL_IPS=["127.0.0.1"],
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "django.contrib.staticfiles",
            "debug_toolbar",
            "paymos_debug_toolbar",
        ],
        MIDDLEWARE=[
            "debug_toolbar.middleware.DebugToolbarMiddleware",
        ],
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        STATIC_URL="/static/",
        TEMPLATES=[
            {
                "BACKEND": "django.template.backends.django.DjangoTemplates",
                "APP_DIRS": True,
                "OPTIONS": {
                    "context_processors": [
                        "django.template.context_processors.request",
                    ],
                },
            }
        ],
        DEBUG_TOOLBAR_PANELS=[
            "debug_toolbar.panels.history.HistoryPanel",
            "debug_toolbar.panels.timer.TimerPanel",
            "paymos_debug_toolbar.panels.PaymosPanel",
        ],
        DEBUG_TOOLBAR_CONFIG={
            "SHOW_TOOLBAR_CALLBACK": _always_show_toolbar,
        },
        PAYMOS_API_KEY="pk_test_django_panel_demo",
        PAYMOS_API_SECRET="sk_test_django_panel_secret",
        PAYMOS_WEBHOOK_SECRET="whsec_endpoint_primary_1",
        USE_TZ=True,
    )
    django.setup()


urlpatterns: list[Any] = [
    path("checkout/", _sync_checkout_view, name="sync-checkout"),
    path("async-checkout/", _async_checkout_view, name="async-checkout"),
    path("xss-demo/", _xss_untrusted_trace_view, name="xss-demo"),
    path("webhooks/paymos/", _webhook_endpoint_view, name="paymos-webhook"),
    path("__debug__/", include("debug_toolbar.urls")),
]

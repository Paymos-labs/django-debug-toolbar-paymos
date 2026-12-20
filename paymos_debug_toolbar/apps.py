"""Django AppConfig for ``django-debug-toolbar-paymos``."""

from __future__ import annotations

from django.apps import AppConfig


class PaymosDebugToolbarConfig(AppConfig):
    """Django application configuration enabling template auto-discovery for ``PaymosPanel``."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "paymos_debug_toolbar"
    verbose_name = "Paymos Debug Toolbar"

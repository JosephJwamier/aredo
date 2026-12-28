"""
DRF throttles that keep the API answering if the shared cache is unreachable.

The counters live in Redis so every gunicorn worker sees the same count (a
per-process LocMemCache split the counts three ways, so a 20/minute login
limit never triggered). Every view runs these throttles, so without this
wrapper a Redis outage would turn every request into a 500. Failing open
means a short window without rate limits instead of the whole API going down.
"""
import logging

from rest_framework import throttling

logger = logging.getLogger(__name__)


class _FailOpenMixin:
    def allow_request(self, request, view):
        try:
            return super().allow_request(request, view)
        except Exception as exc:  # redis.exceptions.ConnectionError, TimeoutError, ...
            logger.error("Throttle cache unavailable, request allowed: %s", exc)
            return True


class AnonRateThrottle(_FailOpenMixin, throttling.AnonRateThrottle):
    pass


class UserRateThrottle(_FailOpenMixin, throttling.UserRateThrottle):
    pass


class ScopedRateThrottle(_FailOpenMixin, throttling.ScopedRateThrottle):
    pass

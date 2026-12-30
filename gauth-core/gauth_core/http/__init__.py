"""GAuth HTTP binding — optional FastAPI routers for Management API and PEP."""

from gauth_core.http.app import create_app
from gauth_core.http.limits import InMemoryRateLimiter, RateLimiter, SQLAlchemyRateLimiter
from gauth_core.http.security import AuditEvent, AuditSink, AuthenticatedPrincipal
from gauth_core.privacy import PrivacyDataStore, PrivacyService, RetentionPolicy

__all__ = [
    "create_app",
    "AuthenticatedPrincipal",
    "AuditEvent",
    "AuditSink",
    "RateLimiter",
    "InMemoryRateLimiter",
    "SQLAlchemyRateLimiter",
    "PrivacyDataStore",
    "PrivacyService",
    "RetentionPolicy",
]

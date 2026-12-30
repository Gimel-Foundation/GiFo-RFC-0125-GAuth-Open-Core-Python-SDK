"""HTTP request limits and safe error responses."""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from gauth_core.http import (
    AuthenticatedPrincipal,
    InMemoryRateLimiter,
    SQLAlchemyRateLimiter,
    create_app,
)
from gauth_core.http.limits import RequestProtectionMiddleware
from gauth_core.storage.memory import InMemoryMandateRepository
from gauth_core.vc.session_store import InMemorySessionStore


def _allow(_request, _permission):
    return AuthenticatedPrincipal("limit-test-user")


def _audit(_event):
    return None


def test_declared_large_body_is_rejected_before_route_processing():
    app = create_app(
        production_mode=False,
        api_authorizer=_allow,
        audit_sink=_audit,
        max_request_body_bytes=64,
    )
    response = TestClient(app).post(
        "/gauth/mgmt/v1/mandates",
        content=b"x" * 65,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Request body is too large"
    assert response.json()["request_id"]
    assert response.headers["X-GAuth-Request-ID"] == response.json()["request_id"]


def test_chunked_large_body_is_rejected_even_without_content_length():
    reached_application = False
    events = [
        {"type": "http.request", "body": b"123456", "more_body": True},
        {"type": "http.request", "body": b"789", "more_body": False},
    ]
    sent = []

    async def receive():
        return events.pop(0)

    async def send(message):
        sent.append(message)

    async def app(_scope, _receive, _send):
        nonlocal reached_application
        reached_application = True

    middleware = RequestProtectionMiddleware(
        app,
        max_request_body_bytes=8,
        rate_limiter=InMemoryRateLimiter(),
        max_requests_per_window=20,
        rate_limit_window_seconds=60,
    )
    asyncio.run(
        middleware(
            {"type": "http", "method": "POST", "headers": [], "client": ("127.0.0.1", 1)},
            receive,
            send,
        )
    )

    assert not reached_application
    assert sent[0]["status"] == 413


def test_malformed_content_length_is_rejected_without_reading_body():
    sent = []

    async def receive():
        raise AssertionError("The body should not be read after an invalid length.")

    async def send(message):
        sent.append(message)

    async def app(_scope, _receive, _send):
        raise AssertionError("The application should not be called.")

    middleware = RequestProtectionMiddleware(
        app,
        max_request_body_bytes=128,
        rate_limiter=InMemoryRateLimiter(),
        max_requests_per_window=20,
        rate_limit_window_seconds=60,
    )
    asyncio.run(
        middleware(
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"content-length", b"+4")],
                "client": ("127.0.0.1", 1),
            },
            receive,
            send,
        )
    )

    assert sent[0]["status"] == 400


def test_batch_enforcement_limit_rejects_before_pep_is_called():
    app = create_app(
        production_mode=False,
        api_authorizer=_allow,
        audit_sink=_audit,
        max_batch_enforcement_requests=1,
    )
    # Use valid Pydantic request shapes; the batch limit must stop the route
    # before the PEP engine needs to make an authorization decision.
    request = {
        "request_id": "limit-test",
        "credential": {
            "mandate_id": "mandate-test",
            "subject": "agent-test",
            "governance_profile": "minimal",
            "phase": "build",
        },
        "action": {"verb": "file.read", "resource": "src/main.py"},
        "context": {
            "agent_id": "agent-test",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    }
    response = TestClient(app).post(
        "/gauth/pep/v1/batch-enforce",
        json={"requests": [request, {**request, "request_id": "limit-test-2"}]},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Batch exceeds the configured request limit"
    assert response.headers["X-GAuth-Request-ID"]


def test_rate_limit_returns_429_and_retry_after():
    client = TestClient(
        create_app(
            production_mode=False,
            max_requests_per_window=1,
            rate_limit_window_seconds=60,
        )
    )

    assert client.get("/gauth/mgmt/v1/health").status_code == 200
    limited = client.get("/gauth/mgmt/v1/health")

    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) >= 1
    assert limited.json()["detail"] == "Too many requests"
    assert limited.json()["request_id"] == limited.headers["X-GAuth-Request-ID"]


def test_production_startup_rejects_process_local_rate_limiter():
    class ReadyRepository(InMemoryMandateRepository):
        durable = True
        production_ready = True

    class ReadySessionStore(InMemorySessionStore):
        durable = True
        production_ready = True

    with pytest.raises(ValueError, match="shared production-ready rate_limiter"):
        create_app(
            repository=ReadyRepository(),
            session_store=ReadySessionStore(),
            signing_key=ec.generate_private_key(ec.SECP256R1()),
        )


def test_sqlalchemy_rate_limiter_rejects_sqlite_for_production(tmp_path):
    pytest.importorskip("sqlalchemy")
    with pytest.raises(ValueError, match="requires PostgreSQL"):
        SQLAlchemyRateLimiter(f"sqlite:///{tmp_path / 'local-limiter.sqlite'}")


def test_invalid_request_response_does_not_echo_submitted_values():
    client = TestClient(
        create_app(
            production_mode=False,
            api_authorizer=_allow,
            audit_sink=_audit,
        )
    )

    response = client.post(
        "/gauth/mgmt/v1/mandates",
        json={"parties": {"subject": "SENSITIVE-INPUT-MARKER"}, "scope": {}, "requirements": {}},
    )

    assert response.status_code == 422
    assert "SENSITIVE-INPUT-MARKER" not in response.text
    assert response.json()["detail"] == "Request validation failed"
    assert response.json()["request_id"] == response.headers["X-GAuth-Request-ID"]


def test_unexpected_error_is_generic_and_logs_no_exception_text(caplog):
    class ExplodingRepository(InMemoryMandateRepository):
        def list_mandates(self, *args, **kwargs):
            raise RuntimeError("SENSITIVE-EXCEPTION-MARKER")

    app = create_app(
        production_mode=False,
        repository=ExplodingRepository(),
        api_authorizer=_allow,
        audit_sink=_audit,
    )
    client = TestClient(app, raise_server_exceptions=False)

    with caplog.at_level(logging.ERROR, logger="gauth_core.http"):
        response = client.get("/gauth/mgmt/v1/mandates")

    assert response.status_code == 500
    assert "SENSITIVE-EXCEPTION-MARKER" not in response.text
    assert "SENSITIVE-EXCEPTION-MARKER" not in caplog.text
    assert response.json()["detail"] == "Internal server error"
    assert response.json()["request_id"] == response.headers["X-GAuth-Request-ID"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_request_body_bytes": 0},
        {"max_request_body_bytes": 16 * 1024 * 1024 + 1},
        {"max_batch_enforcement_requests": 0},
        {"max_batch_enforcement_requests": 1_001},
        {"max_requests_per_window": 0},
        {"rate_limit_window_seconds": 0},
    ],
)
def test_invalid_request_limit_configuration_is_rejected(kwargs):
    with pytest.raises(ValueError):
        create_app(production_mode=False, **kwargs)


@pytest.mark.skipif(
    not os.getenv("GAUTH_TEST_POSTGRES_URL")
    or os.getenv("GAUTH_RUN_POSTGRES_INTEGRATION") != "1",
    reason="A dedicated PostgreSQL test database is required for this concurrency check.",
)
def test_postgres_rate_limiter_counts_concurrent_requests_atomically():
    database_url = os.environ["GAUTH_TEST_POSTGRES_URL"]
    limiter = SQLAlchemyRateLimiter(database_url)
    client_key = f"gap13-test-{uuid.uuid4().hex}"
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            retry_after = list(
                pool.map(
                    lambda _: limiter.consume(
                        client_key,
                        max_requests=2,
                        window_seconds=60,
                    ),
                    range(8),
                )
            )
        assert retry_after.count(0) == 2
        assert sum(value > 0 for value in retry_after) == 6
    finally:
        limiter.close()

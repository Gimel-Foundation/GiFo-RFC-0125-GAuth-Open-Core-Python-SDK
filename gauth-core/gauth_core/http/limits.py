"""Request-size and rate-limit middleware for the GAuth HTTP binding."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import threading
import time
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class RateLimiter(Protocol):
    """Shared request-rate counter used by the HTTP boundary."""

    @property
    def production_ready(self) -> bool: ...

    def consume(
        self,
        client_key: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> int:
        """Return 0 when allowed, otherwise the seconds until retry."""
        ...


class InMemoryRateLimiter:
    """Single-process fixed-window limiter for local development and tests."""

    production_ready = False

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, int]] = {}

    def consume(
        self,
        client_key: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> int:
        now = int(time.time())
        window_start = now - (now % window_seconds)
        with self._lock:
            previous = self._windows.get(client_key)
            count = previous[1] + 1 if previous and previous[0] == window_start else 1
            self._windows[client_key] = (window_start, count)
            if len(self._windows) > 10_000:
                cutoff = window_start - window_seconds
                self._windows = {
                    key: value
                    for key, value in self._windows.items()
                    if value[0] >= cutoff
                }
        if count <= max_requests:
            return 0
        return max(1, window_start + window_seconds - now)


try:
    from sqlalchemy import Column, Integer, String, case, create_engine, delete
    from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
    from sqlalchemy.dialects.postgresql import insert as postgresql_insert

    _HAS_SQLALCHEMY = True
except ImportError:
    _HAS_SQLALCHEMY = False


if _HAS_SQLALCHEMY:

    class _RateLimitBase(DeclarativeBase):
        pass

    class _RateLimitWindow(_RateLimitBase):
        __tablename__ = "gauth_http_rate_limit_windows"

        client_key = Column(String(64), primary_key=True)
        window_start = Column(Integer, nullable=False, index=True)
        request_count = Column(Integer, nullable=False)


class SQLAlchemyRateLimiter:
    """PostgreSQL-backed rate limiter shared by SDK workers.

    Client addresses are hashed before storage. Old rows should be removed
    periodically with ``cleanup_expired`` according to the host application's
    retention policy.
    """

    def __init__(self, database_url: str) -> None:
        if not _HAS_SQLALCHEMY:
            raise ImportError(
                "SQLAlchemy is required for SQLAlchemyRateLimiter. "
                "Install gauth-core[sql]."
            )
        if not database_url:
            raise ValueError("database_url is required")
        self._engine = create_engine(database_url, pool_pre_ping=True)
        self.production_ready = self._engine.dialect.name == "postgresql"
        if not self.production_ready:
            raise ValueError("SQLAlchemyRateLimiter requires PostgreSQL")
        self._session_factory = sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
            class_=Session,
        )
        _RateLimitBase.metadata.create_all(self._engine)

    def consume(
        self,
        client_key: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> int:
        now = int(time.time())
        window_start = now - (now % window_seconds)
        hashed_key = hashlib.sha256(client_key.encode("utf-8")).hexdigest()
        same_window = _RateLimitWindow.window_start == window_start
        statement = (
            postgresql_insert(_RateLimitWindow)
            .values(
                client_key=hashed_key,
                window_start=window_start,
                request_count=1,
            )
            .on_conflict_do_update(
                index_elements=[_RateLimitWindow.client_key],
                set_={
                    "window_start": case(
                        (same_window, _RateLimitWindow.window_start),
                        else_=window_start,
                    ),
                    "request_count": case(
                        (same_window, _RateLimitWindow.request_count + 1),
                        else_=1,
                    ),
                },
            )
            .returning(_RateLimitWindow.request_count)
        )
        with self._session_factory() as session:
            count = session.execute(statement).scalar_one()
            session.commit()
        if count <= max_requests:
            return 0
        return max(1, window_start + window_seconds - now)

    def cleanup_expired(self, older_than_seconds: int = 86_400) -> int:
        if older_than_seconds <= 0:
            raise ValueError("older_than_seconds must be positive")
        cutoff = int(time.time()) - older_than_seconds
        with self._session_factory() as session:
            result = session.execute(
                delete(_RateLimitWindow).where(
                    _RateLimitWindow.window_start < cutoff
                )
            )
            session.commit()
            return int(result.rowcount or 0)

    def close(self) -> None:
        self._engine.dispose()


class RequestProtectionMiddleware:
    """Bound incoming bodies and request rates before route processing."""

    def __init__(
        self,
        app: Any,
        *,
        max_request_body_bytes: int,
        rate_limiter: RateLimiter,
        max_requests_per_window: int,
        rate_limit_window_seconds: int,
    ) -> None:
        self.app = app
        self.max_request_body_bytes = max_request_body_bytes
        self.rate_limiter = rate_limiter
        self.max_requests_per_window = max_requests_per_window
        self.rate_limit_window_seconds = rate_limit_window_seconds

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        request_id = state.get("gauth_request_id")
        if not isinstance(request_id, str) or not request_id:
            request_id = secrets.token_urlsafe(18)
            state["gauth_request_id"] = request_id
        client = scope.get("client")
        client_host = str(client[0]) if client else "unknown"
        try:
            retry_after = await asyncio.to_thread(
                self.rate_limiter.consume,
                client_host,
                max_requests=self.max_requests_per_window,
                window_seconds=self.rate_limit_window_seconds,
            )
        except Exception:
            await self._send_error(
                send,
                503,
                "Request protection is temporarily unavailable",
                request_id,
            )
            return
        if retry_after:
            await self._send_error(
                send,
                429,
                "Too many requests",
                request_id,
                headers=[(b"retry-after", str(retry_after).encode("ascii"))],
            )
            return

        content_lengths = [
            value for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(content_lengths) > 1:
            await self._send_error(send, 400, "Invalid Content-Length", request_id)
            return
        if content_lengths:
            try:
                raw_content_length = content_lengths[0].decode("ascii")
                if not raw_content_length.isdecimal():
                    raise ValueError
                declared_length = int(raw_content_length)
            except (UnicodeDecodeError, ValueError):
                await self._send_error(send, 400, "Invalid Content-Length", request_id)
                return
            if declared_length > self.max_request_body_bytes:
                await self._send_error(send, 413, "Request body is too large", request_id)
                return

        chunks: list[bytes] = []
        total_bytes = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > self.max_request_body_bytes:
                await self._send_error(send, 413, "Request body is too large", request_id)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        replay_pending = True

        async def replay_receive() -> dict[str, Any]:
            nonlocal replay_pending
            if replay_pending:
                replay_pending = False
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _send_error(
        send: Any,
        status_code: int,
        detail: str,
        request_id: str,
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        payload = json.dumps(
            {"detail": detail, "request_id": request_id},
            separators=(",", ":"),
        ).encode("utf-8")
        response_headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
            (b"x-gauth-request-id", request_id.encode("ascii")),
        ]
        if headers:
            response_headers.extend(headers)
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": response_headers,
            }
        )
        await send({"type": "http.response.body", "body": payload})

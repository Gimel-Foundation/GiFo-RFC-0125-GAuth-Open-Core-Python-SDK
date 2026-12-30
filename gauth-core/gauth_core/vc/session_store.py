"""Shared storage contracts for OpenID protocol nonces, tokens, and sessions."""

from __future__ import annotations

import copy
import threading
import time
from collections.abc import Iterator, MutableMapping
from typing import Any, Mapping, Protocol, runtime_checkable


@runtime_checkable
class SessionStore(Protocol):
    """Store short-lived protocol records across application workers.

    `consume_once` must atomically return and remove a live value. The issuer
    uses it for one-time nonces and pre-authorized codes to prevent replay
    across workers.
    """

    @property
    def durable(self) -> bool: ...

    @property
    def production_ready(self) -> bool: ...

    def put(
        self,
        namespace: str,
        key: str,
        value: Mapping[str, Any],
        expires_at: float | None = None,
    ) -> None: ...

    def get(self, namespace: str, key: str) -> dict[str, Any] | None: ...

    def merge(
        self,
        namespace: str,
        key: str,
        updates: Mapping[str, Any],
    ) -> bool: ...

    def delete(self, namespace: str, key: str) -> bool: ...

    def consume_once(
        self,
        namespace: str,
        key: str,
        now: float | None = None,
    ) -> tuple[str, dict[str, Any] | None]: ...

    def purge_expired(self, namespace: str, now: float | None = None) -> int: ...


class InMemorySessionStore:
    """Single-process store for explicit development and test use only."""

    durable = False
    production_ready = False

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], tuple[dict[str, Any], float | None]] = {}
        self._lock = threading.RLock()

    def put(
        self,
        namespace: str,
        key: str,
        value: Mapping[str, Any],
        expires_at: float | None = None,
    ) -> None:
        if not namespace or not key or not isinstance(value, Mapping):
            raise ValueError("Session namespace, key, and mapping value are required")
        with self._lock:
            self._records[(namespace, key)] = (copy.deepcopy(dict(value)), expires_at)

    def get(self, namespace: str, key: str) -> dict[str, Any] | None:
        with self._lock:
            record_key = (namespace, key)
            record = self._records.get(record_key)
            if record is None:
                return None
            value, expires_at = record
            if expires_at is not None and expires_at <= time.time():
                self._records.pop(record_key, None)
                return None
            return copy.deepcopy(value)

    def merge(
        self,
        namespace: str,
        key: str,
        updates: Mapping[str, Any],
    ) -> bool:
        with self._lock:
            record_key = (namespace, key)
            current = self.get(namespace, key)
            if current is None:
                return False
            _, expires_at = self._records[record_key]
            current.update(copy.deepcopy(dict(updates)))
            self._records[record_key] = (current, expires_at)
            return True

    def delete(self, namespace: str, key: str) -> bool:
        with self._lock:
            return self._records.pop((namespace, key), None) is not None

    def consume_once(
        self,
        namespace: str,
        key: str,
        now: float | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        with self._lock:
            record = self._records.pop((namespace, key), None)
            if record is None:
                return "missing", None
            value, expires_at = record
            if expires_at is not None and expires_at <= (time.time() if now is None else now):
                return "expired", None
            return "consumed", copy.deepcopy(value)

    def purge_expired(self, namespace: str, now: float | None = None) -> int:
        current_time = time.time() if now is None else now
        with self._lock:
            expired = [
                record_key
                for record_key, (_, expires_at) in self._records.items()
                if record_key[0] == namespace
                and expires_at is not None
                and expires_at <= current_time
            ]
            for record_key in expired:
                self._records.pop(record_key, None)
            return len(expired)


class StoredRecord(MutableMapping[str, Any]):
    """A mapping proxy that persists field updates to a shared store."""

    def __init__(self, store: SessionStore, namespace: str, key: str) -> None:
        self._store = store
        self._namespace = namespace
        self._key = key

    def _snapshot(self) -> dict[str, Any]:
        value = self._store.get(self._namespace, self._key)
        if value is None:
            raise KeyError(self._key)
        return value

    def __getitem__(self, key: str) -> Any:
        return self._snapshot()[key]

    def __setitem__(self, key: str, value: Any) -> None:
        if not self._store.merge(self._namespace, self._key, {key: value}):
            raise KeyError(self._key)

    def __delitem__(self, key: str) -> None:
        raise TypeError("Stored protocol records do not support deleting individual fields")

    def __iter__(self) -> Iterator[str]:
        return iter(self._snapshot())

    def __len__(self) -> int:
        return len(self._snapshot())


class SessionStoreMapping(MutableMapping[str, StoredRecord]):
    """Dictionary-like access to one namespace in a `SessionStore`."""

    def __init__(self, store: SessionStore, namespace: str) -> None:
        self._store = store
        self._namespace = namespace

    def __getitem__(self, key: str) -> StoredRecord:
        if self._store.get(self._namespace, key) is None:
            raise KeyError(key)
        return StoredRecord(self._store, self._namespace, key)

    def __setitem__(self, key: str, value: Mapping[str, Any]) -> None:
        expires_at = value.get("expires_at")
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            expires_at = None
        self._store.put(self._namespace, key, value, expires_at)

    def __delitem__(self, key: str) -> None:
        if not self._store.delete(self._namespace, key):
            raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        raise TypeError("SessionStoreMapping does not support listing session identifiers")

    def __len__(self) -> int:
        raise TypeError("SessionStoreMapping does not support counting session identifiers")

    def consume_once(self, key: str) -> dict[str, Any] | None:
        status, value = self._store.consume_once(self._namespace, key)
        return value if status == "consumed" else None

    def cleanup_expired(self) -> int:
        return self._store.purge_expired(self._namespace)


try:
    from sqlalchemy import Column, Float, JSON, String, create_engine, delete, select
    from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

    _HAS_SQLALCHEMY = True
except ImportError:
    _HAS_SQLALCHEMY = False


if _HAS_SQLALCHEMY:

    class _SessionBase(DeclarativeBase):
        pass

    class _ProtocolSessionRow(_SessionBase):
        __tablename__ = "gauth_protocol_sessions"

        namespace = Column(String(128), primary_key=True)
        record_key = Column(String(512), primary_key=True)
        payload = Column(JSON, nullable=False)
        expires_at = Column(Float, nullable=True, index=True)


class SQLAlchemySessionStore:
    """Durable shared session store backed by SQLAlchemy and a shared database.

    Use a transactional database such as PostgreSQL for multi-worker production
    deployments. SQLite is useful for local persistence tests, but is not proof
    of production locking behavior.
    """

    durable = True

    def __init__(self, database_url: str) -> None:
        if not _HAS_SQLALCHEMY:
            raise ImportError(
                "SQLAlchemy is required for SQLAlchemySessionStore. "
                "Install gauth-core[sql]."
            )
        if not database_url:
            raise ValueError("database_url is required")
        self._engine = create_engine(database_url, pool_pre_ping=True)
        self.production_ready = self._engine.dialect.name == "postgresql"
        self._session_factory = sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
            class_=Session,
        )
        _SessionBase.metadata.create_all(self._engine)

    def put(
        self,
        namespace: str,
        key: str,
        value: Mapping[str, Any],
        expires_at: float | None = None,
    ) -> None:
        if not namespace or not key or not isinstance(value, Mapping):
            raise ValueError("Session namespace, key, and mapping value are required")
        with self._session_factory() as session:
            with session.begin():
                row = session.get(_ProtocolSessionRow, (namespace, key))
                if row is None:
                    session.add(
                        _ProtocolSessionRow(
                            namespace=namespace,
                            record_key=key,
                            payload=copy.deepcopy(dict(value)),
                            expires_at=expires_at,
                        )
                    )
                else:
                    row.payload = copy.deepcopy(dict(value))
                    row.expires_at = expires_at

    def get(self, namespace: str, key: str) -> dict[str, Any] | None:
        with self._session_factory() as session:
            with session.begin():
                row = session.get(_ProtocolSessionRow, (namespace, key))
                if row is None:
                    return None
                if row.expires_at is not None and row.expires_at <= time.time():
                    session.delete(row)
                    return None
                return copy.deepcopy(dict(row.payload))

    def merge(
        self,
        namespace: str,
        key: str,
        updates: Mapping[str, Any],
    ) -> bool:
        with self._session_factory() as session:
            with session.begin():
                row = session.execute(
                    select(_ProtocolSessionRow)
                    .where(
                        _ProtocolSessionRow.namespace == namespace,
                        _ProtocolSessionRow.record_key == key,
                    )
                    .with_for_update()
                ).scalar_one_or_none()
                if row is None:
                    return False
                if row.expires_at is not None and row.expires_at <= time.time():
                    session.delete(row)
                    return False
                payload = dict(row.payload)
                payload.update(copy.deepcopy(dict(updates)))
                row.payload = payload
                return True

    def delete(self, namespace: str, key: str) -> bool:
        with self._session_factory() as session:
            with session.begin():
                row = session.get(_ProtocolSessionRow, (namespace, key))
                if row is None:
                    return False
                session.delete(row)
                return True

    def consume_once(
        self,
        namespace: str,
        key: str,
        now: float | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        current_time = time.time() if now is None else now
        with self._session_factory() as session:
            with session.begin():
                row = session.execute(
                    select(_ProtocolSessionRow)
                    .where(
                        _ProtocolSessionRow.namespace == namespace,
                        _ProtocolSessionRow.record_key == key,
                    )
                    .with_for_update()
                ).scalar_one_or_none()
                if row is None:
                    return "missing", None
                payload = copy.deepcopy(dict(row.payload))
                expired = row.expires_at is not None and row.expires_at <= current_time
                session.delete(row)
                return ("expired", None) if expired else ("consumed", payload)

    def purge_expired(self, namespace: str, now: float | None = None) -> int:
        current_time = time.time() if now is None else now
        with self._session_factory() as session:
            with session.begin():
                result = session.execute(
                    delete(_ProtocolSessionRow).where(
                        _ProtocolSessionRow.namespace == namespace,
                        _ProtocolSessionRow.expires_at.is_not(None),
                        _ProtocolSessionRow.expires_at <= current_time,
                    )
                )
                return int(result.rowcount or 0)

    def close(self) -> None:
        self._engine.dispose()

"""SQLAlchemy-based mandate repository for production use.

Install with: pip install gauth-core[sql]

This module provides a PostgreSQL-backed implementation of MandateRepository
using SQLAlchemy ORM. It requires SQLAlchemy 2.0+ and a PostgreSQL database.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

try:
    from sqlalchemy import (
        Column,
        DateTime,
        Integer,
        String,
        Text,
        JSON,
        Boolean,
        create_engine,
        select,
        func,
    )
    from sqlalchemy.exc import IntegrityError
    from sqlalchemy.orm import (
        DeclarativeBase,
        Session,
        sessionmaker,
    )

    HAS_SQLALCHEMY = True
except ImportError:
    HAS_SQLALCHEMY = False

    class IntegrityError(Exception):
        """Fallback type so optional SQL storage fails with its clear import error."""

from gauth_core.storage.base import MandateRepository


def _require_sqlalchemy() -> None:
    if not HAS_SQLALCHEMY:
        raise ImportError(
            "SQLAlchemy is required for the SQL storage backend. "
            "Install with: pip install gauth-core[sql]"
        )


if HAS_SQLALCHEMY:

    class Base(DeclarativeBase):
        pass

    class MandateRow(Base):
        __tablename__ = "gauth_mandates"

        mandate_id = Column(String(64), primary_key=True)
        status = Column(String(32), nullable=False, index=True)
        parties = Column(JSON, nullable=False)
        scope = Column(JSON, nullable=False)
        requirements = Column(JSON, nullable=False)
        scope_checksum = Column(String(128))
        tool_permissions_hash = Column(String(128))
        platform_permissions_hash = Column(String(128))
        budget_state = Column(JSON)
        parent_mandate_id = Column(String(64), index=True)
        created_at = Column(String(64))
        activated_at = Column(String(64))
        expires_at = Column(String(64))
        ttl_seconds = Column(Integer)
        data = Column(JSON)

    class AuditRow(Base):
        __tablename__ = "gauth_audit"

        id = Column(Integer, primary_key=True, autoincrement=True)
        mandate_id = Column(String(64), index=True, nullable=False)
        operation = Column(String(32), nullable=False)
        performed_by = Column(String(256))
        timestamp = Column(String(64))
        data = Column(JSON)

    class ConsumptionRow(Base):
        __tablename__ = "gauth_consumptions"

        enforcement_request_id = Column(String(128), primary_key=True)
        mandate_id = Column(String(64), index=True, nullable=False)
        consumed_cents = Column(Integer, nullable=False)
        recorded_at = Column(String(64))

    class BudgetIncreaseRow(Base):
        __tablename__ = "gauth_budget_increases"

        idempotency_key = Column(String(128), primary_key=True)
        mandate_id = Column(String(64), index=True, nullable=False)
        additional_cents = Column(Integer, nullable=False)
        recorded_at = Column(String(64), nullable=False)

    class DelegationRow(Base):
        __tablename__ = "gauth_delegations"

        id = Column(Integer, primary_key=True, autoincrement=True)
        parent_mandate_id = Column(String(64), index=True, nullable=False)
        child_mandate_id = Column(String(64), index=True, nullable=False)
        data = Column(JSON)


class SQLAlchemyMandateRepository(MandateRepository):
    durable = True

    def __init__(self, database_url: str, echo: bool = False) -> None:
        _require_sqlalchemy()
        self._engine = create_engine(database_url, echo=echo)
        Base.metadata.create_all(self._engine)
        self._session_factory = sessionmaker(bind=self._engine)

    @property
    def production_ready(self) -> bool:
        return self._engine.dialect.name == "postgresql"

    def _session(self) -> Session:
        return self._session_factory()

    def _mandate_to_dict(self, row: MandateRow) -> dict[str, Any]:
        result = {
            "mandate_id": row.mandate_id,
            "status": row.status,
            "parties": row.parties or {},
            "scope": row.scope or {},
            "requirements": row.requirements or {},
            "scope_checksum": row.scope_checksum,
            "tool_permissions_hash": row.tool_permissions_hash,
            "platform_permissions_hash": row.platform_permissions_hash,
            "budget_state": row.budget_state or {},
            "parent_mandate_id": row.parent_mandate_id,
            "created_at": row.created_at,
            "activated_at": row.activated_at,
            "expires_at": row.expires_at,
            "ttl_seconds": row.ttl_seconds,
        }
        if row.data:
            result.update(row.data)
        return result

    def create(self, mandate: dict[str, Any]) -> dict[str, Any]:
        with self._session() as session:
            row = MandateRow(
                mandate_id=mandate["mandate_id"],
                status=mandate.get("status", "DRAFT"),
                parties=mandate.get("parties"),
                scope=mandate.get("scope"),
                requirements=mandate.get("requirements"),
                scope_checksum=mandate.get("scope_checksum"),
                tool_permissions_hash=mandate.get("tool_permissions_hash"),
                platform_permissions_hash=mandate.get("platform_permissions_hash"),
                budget_state=mandate.get("budget_state"),
                parent_mandate_id=mandate.get("parent_mandate_id"),
                created_at=mandate.get("created_at"),
                activated_at=mandate.get("activated_at"),
                expires_at=mandate.get("expires_at"),
                ttl_seconds=mandate.get("ttl_seconds"),
                data={k: v for k, v in mandate.items()
                      if k not in {"mandate_id", "status", "parties", "scope",
                                   "requirements", "scope_checksum",
                                   "tool_permissions_hash",
                                   "platform_permissions_hash", "budget_state",
                                   "parent_mandate_id", "created_at",
                                   "activated_at", "expires_at", "ttl_seconds"}},
            )
            session.add(row)
            session.commit()
            return copy.deepcopy(mandate)

    def get(self, mandate_id: str) -> dict[str, Any] | None:
        with self._session() as session:
            row = session.get(MandateRow, mandate_id)
            return self._mandate_to_dict(row) if row else None

    def list_mandates(
        self,
        status: str | None = None,
        agent_id: str | None = None,
        project_id: str | None = None,
        governance_profile: str | None = None,
        cursor: str | None = None,
        limit: int = 20,
    ) -> tuple[list[dict[str, Any]], str | None, int]:
        with self._session() as session:
            query = select(MandateRow)

            if status:
                query = query.where(MandateRow.status == status)

            if agent_id:
                query = query.where(MandateRow.parties["subject"].as_string() == agent_id)

            if project_id:
                query = query.where(MandateRow.parties["project_id"].as_string() == project_id)

            if governance_profile:
                query = query.where(MandateRow.scope["governance_profile"].as_string() == governance_profile)

            total_query = select(func.count()).select_from(query.subquery())
            total = session.execute(total_query).scalar() or 0

            query = query.order_by(MandateRow.created_at.desc())

            if cursor:
                cursor_row = session.get(MandateRow, cursor)
                if cursor_row:
                    query = query.where(MandateRow.created_at < cursor_row.created_at)

            query = query.limit(limit)
            rows = session.execute(query).scalars().all()

            results = [self._mandate_to_dict(r) for r in rows]
            next_cursor = results[-1]["mandate_id"] if len(results) == limit else None

            return results, next_cursor, total

    def update_status(self, mandate_id: str, new_status: str, **kwargs: Any) -> dict[str, Any] | None:
        with self._session() as session:
            row = session.get(MandateRow, mandate_id)
            if not row:
                return None
            row.status = new_status
            if "activated_at" in kwargs:
                row.activated_at = kwargs["activated_at"]
            if "expires_at" in kwargs:
                row.expires_at = kwargs["expires_at"]
            extra = row.data or {}
            for k, v in kwargs.items():
                if k not in {"activated_at", "expires_at"}:
                    extra[k] = v
            row.data = extra
            session.commit()
            return self._mandate_to_dict(row)

    def update_budget(self, mandate_id: str, new_total_cents: int, new_remaining_cents: int) -> dict[str, Any] | None:
        with self._session() as session:
            row = session.get(MandateRow, mandate_id)
            if not row:
                return None
            budget = dict(row.budget_state or {})
            budget["total_cents"] = new_total_cents
            budget["remaining_cents"] = new_remaining_cents
            budget["consumed_cents"] = new_total_cents - new_remaining_cents
            row.budget_state = budget
            session.commit()
            return self._mandate_to_dict(row)

    def increase_budget_atomic(
        self,
        mandate_id: str,
        additional_cents: int,
        idempotency_key: str,
    ) -> dict[str, Any]:
        try:
            with self._session() as session:
                with session.begin():
                    prior = session.get(BudgetIncreaseRow, idempotency_key)
                    if prior is not None:
                        if (
                            prior.mandate_id != mandate_id
                            or prior.additional_cents != additional_cents
                        ):
                            return {"status": "idempotency_conflict"}
                        current = session.get(MandateRow, mandate_id)
                        budget = current.budget_state or {} if current else {}
                        return {
                            "status": "duplicate",
                            "total_cents": budget.get("total_cents", 0),
                            "remaining_cents": budget.get("remaining_cents", 0),
                        }
                    row = session.execute(
                        select(MandateRow)
                        .where(MandateRow.mandate_id == mandate_id)
                        .with_for_update()
                    ).scalar_one_or_none()
                    if row is None:
                        return {"status": "not_found"}
                    prior = session.get(BudgetIncreaseRow, idempotency_key)
                    if prior is not None:
                        if (
                            prior.mandate_id != mandate_id
                            or prior.additional_cents != additional_cents
                        ):
                            return {"status": "idempotency_conflict"}
                        budget = row.budget_state or {}
                        return {
                            "status": "duplicate",
                            "total_cents": budget.get("total_cents", 0),
                            "remaining_cents": budget.get("remaining_cents", 0),
                        }
                    if row.status not in {"ACTIVE", "SUSPENDED"}:
                        return {"status": "inactive"}
                    budget = dict(row.budget_state or {})
                    previous_total = budget.get("total_cents", 0)
                    budget["total_cents"] = previous_total + additional_cents
                    budget["remaining_cents"] = (
                        budget.get("remaining_cents", 0) + additional_cents
                    )
                    row.budget_state = budget
                    session.add(
                        BudgetIncreaseRow(
                            idempotency_key=idempotency_key,
                            mandate_id=mandate_id,
                            additional_cents=additional_cents,
                            recorded_at=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    session.flush()
                    return {
                        "status": "updated",
                        "previous_total_cents": previous_total,
                        "total_cents": budget["total_cents"],
                        "remaining_cents": budget["remaining_cents"],
                    }
        except IntegrityError:
            with self._session() as session:
                prior = session.get(BudgetIncreaseRow, idempotency_key)
                if prior is None:
                    raise
                if (
                    prior.mandate_id != mandate_id
                    or prior.additional_cents != additional_cents
                ):
                    return {"status": "idempotency_conflict"}
                current = session.get(MandateRow, mandate_id)
                budget = current.budget_state or {} if current else {}
                return {
                    "status": "duplicate",
                    "total_cents": budget.get("total_cents", 0),
                    "remaining_cents": budget.get("remaining_cents", 0),
                }

    def update_ttl(self, mandate_id: str, new_ttl_seconds: int, new_expires_at: str) -> dict[str, Any] | None:
        with self._session() as session:
            row = session.get(MandateRow, mandate_id)
            if not row:
                return None
            row.ttl_seconds = new_ttl_seconds
            row.expires_at = new_expires_at
            session.commit()
            return self._mandate_to_dict(row)

    def update_reservation(self, mandate_id: str, reserved_cents: int) -> dict[str, Any] | None:
        with self._session() as session:
            row = session.get(MandateRow, mandate_id)
            if not row:
                return None
            budget = dict(row.budget_state or {})
            budget["reserved_for_delegations_cents"] = reserved_cents
            row.budget_state = budget
            session.commit()
            return self._mandate_to_dict(row)

    def create_delegation_atomic(
        self,
        parent_id: str,
        child_mandate: dict[str, Any],
        delegation_info: dict[str, Any],
        budget_cents: int,
    ) -> dict[str, Any]:
        child_id = child_mandate["mandate_id"]
        expected_keys = (
            "parent_mandate_id",
            "delegate_agent_id",
            "scope_restriction",
            "budget_cents",
            "ttl_seconds",
            "delegated_by",
        )

        def existing_result(session: Session, parent_row: MandateRow | None) -> dict[str, Any] | None:
            existing_child = session.get(MandateRow, child_id)
            if existing_child is None:
                return None
            link = session.execute(
                select(DelegationRow).where(
                    DelegationRow.parent_mandate_id == parent_id,
                    DelegationRow.child_mandate_id == child_id,
                )
            ).scalars().first()
            existing_info = link.data if link else None
            if not existing_info or any(
                existing_info.get(key) != delegation_info.get(key)
                for key in expected_keys
            ):
                return {"status": "idempotency_conflict"}
            return {
                "status": "duplicate",
                "mandate": self._mandate_to_dict(existing_child),
                "delegation_info": existing_info,
                "parent_budget": (
                    dict(parent_row.budget_state or {}) if parent_row else {}
                ),
            }

        with self._session() as session:
            with session.begin():
                # Check for a completed retry before requiring the parent to
                # remain active; a retry must return its original result.
                result = existing_result(session, None)
                if result is not None:
                    parent_row = session.get(MandateRow, parent_id)
                    result["parent_budget"] = (
                        dict(parent_row.budget_state or {}) if parent_row else {}
                    )
                    return result

                parent_row = session.execute(
                    select(MandateRow)
                    .where(MandateRow.mandate_id == parent_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if parent_row is None:
                    return {"status": "not_found"}
                result = existing_result(session, parent_row)
                if result is not None:
                    return result
                if parent_row.status != "ACTIVE":
                    return {"status": "inactive"}

                parent_budget = dict(parent_row.budget_state or {})
                remaining = parent_budget.get("remaining_cents", 0)
                reserved = parent_budget.get("reserved_for_delegations_cents", 0)
                available = max(0, remaining - reserved)
                if budget_cents > available:
                    return {
                        "status": "insufficient_budget",
                        "available_cents": available,
                    }

                parent_budget["reserved_for_delegations_cents"] = reserved + budget_cents
                parent_row.budget_state = parent_budget
                reserved_fields = {
                    "mandate_id",
                    "status",
                    "parties",
                    "scope",
                    "requirements",
                    "scope_checksum",
                    "tool_permissions_hash",
                    "platform_permissions_hash",
                    "budget_state",
                    "parent_mandate_id",
                    "created_at",
                    "activated_at",
                    "expires_at",
                    "ttl_seconds",
                }
                child_row = MandateRow(
                    mandate_id=child_mandate["mandate_id"],
                    status=child_mandate.get("status", "DRAFT"),
                    parties=child_mandate.get("parties"),
                    scope=child_mandate.get("scope"),
                    requirements=child_mandate.get("requirements"),
                    scope_checksum=child_mandate.get("scope_checksum"),
                    tool_permissions_hash=child_mandate.get("tool_permissions_hash"),
                    platform_permissions_hash=child_mandate.get(
                        "platform_permissions_hash"
                    ),
                    budget_state=child_mandate.get("budget_state"),
                    parent_mandate_id=parent_id,
                    created_at=child_mandate.get("created_at"),
                    activated_at=child_mandate.get("activated_at"),
                    expires_at=child_mandate.get("expires_at"),
                    ttl_seconds=child_mandate.get("ttl_seconds"),
                    data={
                        key: value
                        for key, value in child_mandate.items()
                        if key not in reserved_fields
                    },
                )
                session.add(child_row)
                session.add(
                    DelegationRow(
                        parent_mandate_id=parent_id,
                        child_mandate_id=child_id,
                        data={
                            "parent_mandate_id": parent_id,
                            "child_mandate_id": child_id,
                            **delegation_info,
                        },
                    )
                )
                session.flush()
                return {
                    "status": "created",
                    "parent_budget": dict(parent_budget),
                }

    def approve_delegation_atomic(
        self,
        mandate_id: str,
        approved_by: str,
        required_approvers: int,
        approved_at: str,
        expires_at: str,
    ) -> dict[str, Any]:
        with self._session() as session:
            with session.begin():
                row = session.execute(
                    select(MandateRow)
                    .where(MandateRow.mandate_id == mandate_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if row is None:
                    return {"status": "not_found"}
                data = dict(row.data or {})
                approvals = list(data.get("_approvals", []))
                if approved_by in {
                    item.get("approved_by") for item in approvals
                }:
                    return {
                        "status": "duplicate",
                        "mandate": self._mandate_to_dict(row),
                        "approvals": approvals,
                    }
                if row.status != "PENDING_APPROVAL":
                    return {"status": "not_pending"}
                approvals.append(
                    {"approved_by": approved_by, "approved_at": approved_at}
                )
                data["_approvals"] = approvals
                row.data = data
                if len(approvals) >= required_approvers:
                    row.status = "ACTIVE"
                    row.activated_at = approved_at
                    row.expires_at = expires_at
                    result_status = "approved"
                else:
                    result_status = "pending"
                session.flush()
                return {
                    "status": result_status,
                    "mandate": self._mandate_to_dict(row),
                    "approvals": approvals,
                }

    def reject_delegation_atomic(
        self,
        mandate_id: str,
        rejected_by: str,
        reason: str,
    ) -> dict[str, Any]:
        with self._session() as session:
            with session.begin():
                row = session.execute(
                    select(MandateRow)
                    .where(MandateRow.mandate_id == mandate_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if row is None:
                    return {"status": "not_found"}
                data = dict(row.data or {})
                if row.status == "DELETED":
                    if (
                        data.get("_rejected_by") == rejected_by
                        and data.get("_rejection_reason", "") == reason
                    ):
                        return {"status": "duplicate"}
                    return {"status": "not_pending"}
                if row.status != "PENDING_APPROVAL":
                    return {"status": "not_pending"}

                parent_id = row.parent_mandate_id
                parent = None
                if parent_id:
                    parent = session.execute(
                        select(MandateRow)
                        .where(MandateRow.mandate_id == parent_id)
                        .with_for_update()
                    ).scalar_one_or_none()
                if parent is not None:
                    parent_budget = dict(parent.budget_state or {})
                    child_budget = (row.budget_state or {}).get("total_cents", 0)
                    parent_budget["reserved_for_delegations_cents"] = max(
                        0,
                        parent_budget.get("reserved_for_delegations_cents", 0)
                        - child_budget,
                    )
                    parent.budget_state = parent_budget
                data["_rejected_by"] = rejected_by
                data["_rejection_reason"] = reason
                row.data = data
                row.status = "DELETED"
                session.flush()
                return {"status": "rejected"}

    def store_audit_record(self, record: dict[str, Any]) -> None:
        with self._session() as session:
            row = AuditRow(
                mandate_id=record.get("mandate_id", ""),
                operation=record.get("operation", ""),
                performed_by=record.get("performed_by", ""),
                timestamp=record.get("timestamp", ""),
                data=record,
            )
            session.add(row)
            session.commit()

    def get_audit_trail(self, mandate_id: str) -> list[dict[str, Any]]:
        with self._session() as session:
            rows = session.execute(
                select(AuditRow).where(AuditRow.mandate_id == mandate_id)
            ).scalars().all()
            return [r.data or {} for r in rows]

    def find_active_mandate(self, agent_id: str, project_id: str) -> dict[str, Any] | None:
        with self._session() as session:
            rows = session.execute(
                select(MandateRow).where(MandateRow.status == "ACTIVE")
            ).scalars().all()
            for row in rows:
                parties = row.parties or {}
                if parties.get("subject") == agent_id and parties.get("project_id") == project_id:
                    return self._mandate_to_dict(row)
            return None

    def get_children(self, parent_mandate_id: str) -> list[dict[str, Any]]:
        with self._session() as session:
            delegations = session.execute(
                select(DelegationRow).where(
                    DelegationRow.parent_mandate_id == parent_mandate_id
                )
            ).scalars().all()
            children = []
            for d in delegations:
                data = d.data or {}
                child_id = data.get("child_mandate_id", d.child_mandate_id)
                child_row = session.get(MandateRow, child_id)
                if child_row:
                    children.append(self._mandate_to_dict(child_row))
            return children

    def check_consumption_idempotency(self, enforcement_request_id: str) -> bool:
        with self._session() as session:
            row = session.get(ConsumptionRow, enforcement_request_id)
            return row is not None

    def record_consumption(self, mandate_id: str, enforcement_request_id: str, consumed_cents: int) -> None:
        result = self.consume_budget_atomic(
            mandate_id,
            enforcement_request_id,
            consumed_cents,
        )
        if result["status"] not in {"consumed", "duplicate"}:
            raise ValueError(f"Budget consumption could not be recorded: {result['status']}")

    def consume_budget_atomic(
        self,
        mandate_id: str,
        enforcement_request_id: str,
        consumed_cents: int,
    ) -> dict[str, Any]:
        try:
            with self._session() as session:
                with session.begin():
                    mandate_row = session.execute(
                        select(MandateRow)
                        .where(MandateRow.mandate_id == mandate_id)
                        .with_for_update()
                    ).scalar_one_or_none()
                    if mandate_row is None:
                        return {"status": "not_found"}
                    existing = session.get(ConsumptionRow, enforcement_request_id)
                    if existing is not None:
                        if (
                            existing.mandate_id != mandate_id
                            or existing.consumed_cents != consumed_cents
                        ):
                            return {"status": "idempotency_conflict"}
                        budget = mandate_row.budget_state or {}
                        return {
                            "status": "duplicate",
                            "remaining_cents": budget.get("remaining_cents", 0),
                            "budget_exceeded": mandate_row.status == "BUDGET_EXCEEDED",
                        }
                    if mandate_row.status != "ACTIVE":
                        return {"status": "inactive"}
                    budget = dict(mandate_row.budget_state or {})
                    remaining = budget.get("remaining_cents", 0)
                    reserved = budget.get("reserved_for_delegations_cents", 0)
                    available = max(0, remaining - reserved)
                    if consumed_cents > available:
                        return {
                            "status": "insufficient_budget",
                            "available_cents": available,
                        }

                    new_remaining = remaining - consumed_cents
                    budget["remaining_cents"] = new_remaining
                    budget["consumed_cents"] = (
                        budget.get("consumed_cents", 0) + consumed_cents
                    )
                    budget_exceeded = new_remaining == 0
                    mandate_row.budget_state = budget
                    if budget_exceeded:
                        mandate_row.status = "BUDGET_EXCEEDED"
                    session.add(
                        ConsumptionRow(
                            enforcement_request_id=enforcement_request_id,
                            mandate_id=mandate_id,
                            consumed_cents=consumed_cents,
                            recorded_at=datetime.now(timezone.utc).isoformat(),
                        )
                    )
                    session.flush()
                    return {
                        "status": "consumed",
                        "remaining_cents": new_remaining,
                        "budget_exceeded": budget_exceeded,
                    }
        except IntegrityError:
            # A same-ID request racing against another mandate can lose the
            # primary-key insert. Re-read after rollback to decide duplicate
            # versus idempotency-key reuse without applying a second charge.
            with self._session() as session:
                existing = session.get(ConsumptionRow, enforcement_request_id)
                if existing is None:
                    raise
                if (
                    existing.mandate_id != mandate_id
                    or existing.consumed_cents != consumed_cents
                ):
                    return {"status": "idempotency_conflict"}
                mandate_row = session.get(MandateRow, mandate_id)
                budget = mandate_row.budget_state or {} if mandate_row else {}
                return {
                    "status": "duplicate",
                    "remaining_cents": budget.get("remaining_cents", 0),
                    "budget_exceeded": (
                        mandate_row.status == "BUDGET_EXCEEDED"
                        if mandate_row
                        else False
                    ),
                }

    def store_delegation(self, parent_id: str, child_id: str, delegation_info: dict[str, Any]) -> None:
        with self._session() as session:
            row = DelegationRow(
                parent_mandate_id=parent_id,
                child_mandate_id=child_id,
                data={"parent_mandate_id": parent_id, "child_mandate_id": child_id, **delegation_info},
            )
            session.add(row)
            session.commit()

    def get_delegation_chain(self, mandate_id: str) -> list[dict[str, Any]]:
        with self._session() as session:
            chain: list[dict[str, Any]] = []
            current_id = mandate_id
            visited: set[str] = set()

            while current_id and current_id not in visited:
                visited.add(current_id)
                row = session.execute(
                    select(DelegationRow).where(
                        DelegationRow.child_mandate_id == current_id
                    )
                ).scalars().first()
                if row:
                    data = row.data or {}
                    chain.insert(0, data)
                    current_id = row.parent_mandate_id
                else:
                    break

            return chain

"""Repository and optional PostgreSQL concurrency tests for GAP-12."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest

pytest.importorskip("sqlalchemy")

from gauth_core.mgmt.service import ManagementError, MandateManagementService
from gauth_core.schema.enums import ManagementErrorCode
from gauth_core.storage.sqlalchemy import (
    AuditRow,
    BudgetIncreaseRow,
    ConsumptionRow,
    DelegationRow,
    MandateRow,
    SQLAlchemyMandateRepository,
)


def _new_service(database_url: str) -> tuple[MandateManagementService, SQLAlchemyMandateRepository]:
    repository = SQLAlchemyMandateRepository(database_url)
    return MandateManagementService(repository), repository


def _new_active_parent(
    service: MandateManagementService,
    approval_mode: str = "supervised",
) -> str:
    created = service.create_mandate(
        {
            "parties": {
                "issued_by": "test_owner",
                "customer_id": "test_customer",
                "project_id": "test_project",
                "subject": f"agent-{uuid4().hex}",
                **(
                    {"approval_chain": ["approver-1", "approver-2"]}
                    if approval_mode == "four-eyes"
                    else {}
                ),
            },
            "scope": {
                "governance_profile": "standard",
                "phase": "build",
                "core_verbs": {
                    "file.read": {"allowed": True},
                    "file.write": {"allowed": True},
                    "code.execute": {"allowed": True, "requires_approval": True},
                },
                "allowed_sectors": ["fintech", "health"],
                "allowed_regions": ["EU", "US"],
                "platform_permissions": {
                    "auto_deploy": False,
                    "db_write": True,
                    "shell_mode": "denylist",
                },
            },
            "requirements": {
                "approval_mode": approval_mode,
                "ttl_seconds": 43200,
                "budget": {"total_cents": 10000},
            },
        }
    )
    service.activate_mandate(created["mandate_id"], "test_owner")
    return created["mandate_id"]


def _delete_test_rows(repository, parent_id: str) -> None:
    child_ids = [
        child["mandate_id"]
        for child in repository.get_children(parent_id)
    ]
    all_ids = [parent_id, *child_ids]
    with repository._session() as session:
        session.query(DelegationRow).filter(
            DelegationRow.parent_mandate_id == parent_id
        ).delete(synchronize_session=False)
        session.query(ConsumptionRow).filter(
            ConsumptionRow.mandate_id.in_(all_ids)
        ).delete(synchronize_session=False)
        session.query(BudgetIncreaseRow).filter(
            BudgetIncreaseRow.mandate_id.in_(all_ids)
        ).delete(synchronize_session=False)
        session.query(AuditRow).filter(
            AuditRow.mandate_id.in_(all_ids)
        ).delete(synchronize_session=False)
        session.query(MandateRow).filter(
            MandateRow.mandate_id.in_(all_ids)
        ).delete(synchronize_session=False)
        session.commit()


def test_sql_repository_consumption_is_atomic_and_idempotent(tmp_path):
    service, repository = _new_service(f"sqlite:///{tmp_path / 'gap12.sqlite'}")
    try:
        parent_id = _new_active_parent(service)
        service.consume_budget(parent_id, "sqlite-request-1", 7000, "read", "a")
        with pytest.raises(ManagementError) as exc_info:
            service.consume_budget(parent_id, "sqlite-request-2", 4000, "read", "b")
        assert exc_info.value.code == ManagementErrorCode.BUDGET_EXCEEDED

        replay = service.consume_budget(parent_id, "sqlite-request-1", 7000, "read", "a")
        assert replay["audit"]["note"] == "duplicate_idempotent"
        assert service.get_budget_state(parent_id)["remaining_cents"] == 3000
    finally:
        repository._engine.dispose()


def test_sql_repository_delegation_creation_and_retry_are_atomic(tmp_path):
    service, repository = _new_service(f"sqlite:///{tmp_path / 'delegation.sqlite'}")
    try:
        parent_id = _new_active_parent(service)
        first = service.create_delegation(
            parent_id,
            "child-agent",
            {},
            2000,
            1800,
            "test_owner",
            "sqlite-delegation-key",
        )
        replay = service.create_delegation(
            parent_id,
            "child-agent",
            {},
            2000,
            1800,
            "test_owner",
            "sqlite-delegation-key",
        )
        assert replay["idempotent_replay"] is True
        assert replay["mandate_id"] == first["mandate_id"]
        assert service.get_budget_state(parent_id)["reserved_for_delegations_cents"] == 2000
    finally:
        repository._engine.dispose()


def test_sql_repository_budget_increase_retry_is_idempotent(tmp_path):
    service, repository = _new_service(f"sqlite:///{tmp_path / 'increase.sqlite'}")
    try:
        parent_id = _new_active_parent(service)
        first = service.increase_budget(parent_id, 500, "test_owner", "increase-key")
        replay = service.increase_budget(parent_id, 500, "test_owner", "increase-key")
        assert first["new_total_cents"] == replay["new_total_cents"] == 10500
        assert replay["idempotent_replay"] is True
        assert service.get_budget_state(parent_id)["total_cents"] == 10500
    finally:
        repository._engine.dispose()


def test_sql_repository_approval_and_rejection_update_delegation_and_reservation_together(
    tmp_path,
):
    service, repository = _new_service(f"sqlite:///{tmp_path / 'approval.sqlite'}")
    try:
        parent_id = _new_active_parent(service, "four-eyes")
        delegation = service.create_delegation(
            parent_id,
            "child-agent",
            {},
            2000,
            1800,
            "test_owner",
            "approval-delegation-key",
        )
        child_id = delegation["mandate_id"]
        assert service.get_budget_state(parent_id)["reserved_for_delegations_cents"] == 2000

        first_approval = service.approve_delegation(child_id, "approver-1")
        assert first_approval["fully_approved"] is False
        final_approval = service.approve_delegation(child_id, "approver-2")
        assert final_approval["fully_approved"] is True
        approval_replay = service.approve_delegation(child_id, "approver-2")
        assert approval_replay["idempotent_replay"] is True

        # A second pending delegation is rejected and its reservation is
        # released in the same database transaction as its status update.
        parent_id_2 = _new_active_parent(service, "supervised")
        pending = service.create_delegation(
            parent_id_2,
            "rejected-child",
            {},
            3000,
            1800,
            "test_owner",
            "rejection-delegation-key",
        )
        rejected = service.reject_delegation(
            pending["mandate_id"],
            "approver-1",
            "not approved",
        )
        replay = service.reject_delegation(
            pending["mandate_id"],
            "approver-1",
            "not approved",
        )
        assert rejected["status"] == "DELETED"
        assert replay["idempotent_replay"] is True
        assert service.get_budget_state(parent_id_2)["reserved_for_delegations_cents"] == 0
    finally:
        repository._engine.dispose()


POSTGRES_URL = os.getenv("GAUTH_TEST_POSTGRES_URL")
RUN_POSTGRES_CONCURRENCY = os.getenv("GAUTH_RUN_POSTGRES_INTEGRATION") == "1"


@pytest.mark.skipif(
    not POSTGRES_URL or not RUN_POSTGRES_CONCURRENCY,
    reason=(
        "Set GAUTH_TEST_POSTGRES_URL to a dedicated disposable PostgreSQL test "
        "database and GAUTH_RUN_POSTGRES_INTEGRATION=1 to run this test."
    ),
)
def test_postgres_parallel_spends_and_delegations_never_overspend():
    if not POSTGRES_URL or not POSTGRES_URL.startswith(("postgresql://", "postgresql+")):
        pytest.fail("GAUTH_TEST_POSTGRES_URL must point to PostgreSQL.")
    service, repository = _new_service(POSTGRES_URL)
    parent_id = _new_active_parent(service)
    delegation_parent_id = _new_active_parent(service)
    increase_parent_id = _new_active_parent(service)
    try:
        barrier = Barrier(8)

        def spend(index):
            barrier.wait()
            try:
                service.consume_budget(
                    parent_id,
                    f"pg-spend-{uuid4().hex}",
                    2000,
                    "read",
                    f"resource-{index}",
                )
                return True
            except ManagementError as exc:
                assert exc.code in {
                    ManagementErrorCode.BUDGET_EXCEEDED,
                    ManagementErrorCode.MANDATE_NOT_ACTIVE,
                }
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            spent = list(pool.map(spend, range(8)))
        assert sum(spent) == 5
        assert service.get_budget_state(parent_id)["remaining_cents"] == 0

        delegation_barrier = Barrier(8)

        def delegate(index):
            delegation_barrier.wait()
            try:
                return service.create_delegation(
                    delegation_parent_id,
                    f"child-{index}",
                    {},
                    2000,
                    1800,
                    "test_owner",
                    f"pg-delegation-{uuid4().hex}",
                )
            except ManagementError as exc:
                assert exc.code == ManagementErrorCode.DELEGATION_BUDGET_EXCEEDED
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            delegated = list(pool.map(delegate, range(8)))
        assert sum(result is not None for result in delegated) == 5
        assert (
            service.get_budget_state(delegation_parent_id)[
                "reserved_for_delegations_cents"
            ]
            == 10000
        )

        increase_barrier = Barrier(8)

        def increase(index):
            increase_barrier.wait()
            return service.increase_budget(
                increase_parent_id,
                100,
                "test_owner",
                f"pg-increase-{uuid4().hex}",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(increase, range(8)))
        assert service.get_budget_state(increase_parent_id)["total_cents"] == 10800
    finally:
        _delete_test_rows(repository, parent_id)
        _delete_test_rows(repository, delegation_parent_id)
        _delete_test_rows(repository, increase_parent_id)
        repository._engine.dispose()


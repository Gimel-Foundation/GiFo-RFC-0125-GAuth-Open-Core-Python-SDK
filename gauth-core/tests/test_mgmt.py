"""Tests for the Management Service — mandate lifecycle operations."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from gauth_core.mgmt.service import MandateManagementService, ManagementError
from gauth_core.schema.enums import ManagementErrorCode, MandateStatus
from gauth_core.storage.memory import InMemoryMandateRepository


def _valid_mandate_data():
    return {
        "parties": {
            "subject": "agent_1",
            "customer_id": "cust_1",
            "project_id": "proj_1",
            "issued_by": "user_1",
        },
        "scope": {
            "governance_profile": "minimal",
            "phase": "build",
        },
        "requirements": {
            "approval_mode": "autonomous",
            "budget": {"total_cents": 10000},
            "ttl_seconds": 43200,
        },
    }


@pytest.fixture
def service():
    return MandateManagementService(InMemoryMandateRepository())


class TestCreateMandate:
    def test_creates_draft(self, service):
        result = service.create_mandate(_valid_mandate_data())
        assert result["status"] == "DRAFT"
        assert result["mandate_id"].startswith("mdt_")
        assert result["scope_checksum"].startswith("sha256:")
        assert result["validation"]["accepted"] is True

    def test_invalid_data_raises(self, service):
        with pytest.raises(ManagementError) as exc_info:
            service.create_mandate({"parties": {}, "scope": {}, "requirements": {}})
        assert exc_info.value.code == ManagementErrorCode.SCHEMA_VALIDATION_FAILED


class TestActivateMandate:
    def test_activate_draft(self, service):
        created = service.create_mandate(_valid_mandate_data())
        mid = created["mandate_id"]
        result = service.activate_mandate(mid, "user_1")
        assert result["status"] == "ACTIVE"
        assert result["activated_at"] is not None
        assert result["expires_at"] is not None

    def test_activate_nonexistent(self, service):
        with pytest.raises(ManagementError) as exc_info:
            service.activate_mandate("mdt_fake", "user_1")
        assert exc_info.value.code == ManagementErrorCode.MANDATE_NOT_FOUND

    def test_activate_already_active(self, service):
        created = service.create_mandate(_valid_mandate_data())
        mid = created["mandate_id"]
        service.activate_mandate(mid, "user_1")
        with pytest.raises(ManagementError) as exc_info:
            service.activate_mandate(mid, "user_1")
        assert exc_info.value.code == ManagementErrorCode.MANDATE_NOT_DRAFT

    def test_supersedes_existing(self, service):
        d1 = _valid_mandate_data()
        c1 = service.create_mandate(d1)
        service.activate_mandate(c1["mandate_id"], "user_1")

        d2 = _valid_mandate_data()
        c2 = service.create_mandate(d2)
        result = service.activate_mandate(c2["mandate_id"], "user_1")
        assert result["superseded_mandate_id"] == c1["mandate_id"]


class TestRevokeMandate:
    def test_revoke_active(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.revoke_mandate(created["mandate_id"], "user_1", "test reason")
        assert result["status"] == "REVOKED"
        assert result["reason"] == "test reason"

    def test_revoke_terminal_fails(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        service.revoke_mandate(created["mandate_id"], "user_1", "first")
        with pytest.raises(ManagementError):
            service.revoke_mandate(created["mandate_id"], "user_1", "second")


class TestSuspendResume:
    def test_suspend_active(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.suspend_mandate(created["mandate_id"], "user_1", "investigation")
        assert result["status"] == "SUSPENDED"

    def test_resume_suspended(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        service.suspend_mandate(created["mandate_id"], "user_1", "investigation")
        result = service.resume_mandate(created["mandate_id"], "user_1", "cleared")
        assert result["status"] == "ACTIVE"
        assert result["remaining_ttl_seconds"] > 0

    def test_suspend_draft_fails(self, service):
        created = service.create_mandate(_valid_mandate_data())
        with pytest.raises(ManagementError) as exc_info:
            service.suspend_mandate(created["mandate_id"], "user_1", "reason")
        assert exc_info.value.code == ManagementErrorCode.MANDATE_NOT_ACTIVE

    def test_revoke_suspended(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        service.suspend_mandate(created["mandate_id"], "user_1", "investigation")
        result = service.revoke_mandate(created["mandate_id"], "user_1", "confirmed threat")
        assert result["status"] == "REVOKED"


class TestBudget:
    def test_increase_additive_only(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.increase_budget(
            created["mandate_id"], 5000, "user_1", "budget-increase-1"
        )
        assert result["new_total_cents"] == 15000
        assert result["remaining_cents"] == 15000

    def test_budget_increase_retry_is_idempotent(self, service):
        created = service.create_mandate(_valid_mandate_data())
        mandate_id = created["mandate_id"]
        service.activate_mandate(mandate_id, "user_1")

        first = service.increase_budget(mandate_id, 5000, "user_1", "increase-retry-1")
        replay = service.increase_budget(mandate_id, 5000, "user_1", "increase-retry-1")

        assert replay["idempotent_replay"] is True
        assert first["new_total_cents"] == replay["new_total_cents"] == 15000
        assert service.get_budget_state(mandate_id)["total_cents"] == 15000

    def test_budget_increase_key_cannot_be_reused_for_different_amount(self, service):
        created = service.create_mandate(_valid_mandate_data())
        mandate_id = created["mandate_id"]
        service.activate_mandate(mandate_id, "user_1")
        service.increase_budget(mandate_id, 1000, "user_1", "increase-key")

        with pytest.raises(ManagementError) as exc_info:
            service.increase_budget(mandate_id, 2000, "user_1", "increase-key")

        assert exc_info.value.code == ManagementErrorCode.IDEMPOTENCY_KEY_REUSED

    def test_parallel_budget_increases_do_not_lose_updates(self, service):
        created = service.create_mandate(_valid_mandate_data())
        mandate_id = created["mandate_id"]
        service.activate_mandate(mandate_id, "user_1")
        barrier = Barrier(8)

        def increase(index):
            barrier.wait()
            return service.increase_budget(
                mandate_id,
                100,
                "user_1",
                f"parallel-increase-{index}",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(increase, range(8)))

        budget = service.get_budget_state(mandate_id)
        assert budget["total_cents"] == 10800
        assert budget["remaining_cents"] == 10800

    def test_consume_budget(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.consume_budget(
            created["mandate_id"], "req_001", 3000, "file.write", "src/main.py",
        )
        assert result["accepted"] is True
        assert result["remaining_cents"] == 7000

    def test_consume_idempotent(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        service.consume_budget(created["mandate_id"], "req_001", 3000, "file.write", "src/main.py")
        result = service.consume_budget(created["mandate_id"], "req_001", 3000, "file.write", "src/main.py")
        assert result["accepted"] is True

    def test_consume_negative_rejected(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        with pytest.raises(ManagementError) as exc_info:
            service.consume_budget(
                created["mandate_id"], "req_neg", -100, "file.write", "src/main.py",
            )
        assert exc_info.value.code == ManagementErrorCode.BUDGET_DECREASE_NOT_ALLOWED

    def test_consume_zero_rejected(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        with pytest.raises(ManagementError):
            service.consume_budget(
                created["mandate_id"], "req_zero", 0, "file.write", "src/main.py",
            )

    def test_budget_exhaustion(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.consume_budget(
            created["mandate_id"], "req_full", 10000, "file.write", "src/main.py",
        )
        assert result["budget_exceeded"] is True
        mandate = service.get_mandate(created["mandate_id"])
        assert mandate["status"] == "BUDGET_EXCEEDED"

    def test_overspending_is_rejected_without_charging_the_request(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        service.consume_budget(
            created["mandate_id"], "req_first", 7000, "file.write", "first"
        )

        with pytest.raises(ManagementError) as exc_info:
            service.consume_budget(
                created["mandate_id"], "req_too_large", 4000, "file.write", "second"
            )

        assert exc_info.value.code == ManagementErrorCode.BUDGET_EXCEEDED
        assert service.get_budget_state(created["mandate_id"])["remaining_cents"] == 3000
        assert service._repo.check_consumption_idempotency("req_too_large") is False

    def test_parallel_budget_spends_never_overspend(self, service):
        created = service.create_mandate(_valid_mandate_data())
        mandate_id = created["mandate_id"]
        service.activate_mandate(mandate_id, "user_1")
        barrier = Barrier(8)

        def spend(index):
            barrier.wait()
            try:
                return service.consume_budget(
                    mandate_id,
                    f"parallel-{index}",
                    2000,
                    "file.write",
                    f"file-{index}",
                )["accepted"]
            except ManagementError as exc:
                assert exc.code in {
                    ManagementErrorCode.BUDGET_EXCEEDED,
                    ManagementErrorCode.MANDATE_NOT_ACTIVE,
                }
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(spend, range(8)))

        assert sum(outcomes) == 5
        budget = service.get_budget_state(mandate_id)
        assert budget["remaining_cents"] == 0
        assert budget["consumed_cents"] == 10000


class TestTTL:
    def test_extend_additive(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.extend_ttl(created["mandate_id"], 3600, "user_1")
        assert result["new_ttl_seconds"] == 43200 + 3600


class TestDelegation:
    def test_create_delegation(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent_1",
            {"phase": "build"},
            2000,
            3600,
            "agent_1",
            "create_delegation",
        )
        assert result["status"] == "ACTIVE"
        assert result["delegation_depth"] == 1
        assert result["budget_cents"] == 2000

    def test_delegation_budget_exceeded(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        with pytest.raises(ManagementError) as exc_info:
            service.create_delegation(
                created["mandate_id"], "sub_agent", {}, 50000, 3600, "agent_1",
                "delegation_budget_exceeded",
            )
        assert exc_info.value.code == ManagementErrorCode.DELEGATION_BUDGET_EXCEEDED

    def test_delegation_budget_reservation_persisted(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        service.create_delegation(
            created["mandate_id"], "sub_agent_1", {}, 4000, 3600, "agent_1",
            "reservation_1",
        )
        service.create_delegation(
            created["mandate_id"], "sub_agent_2", {}, 4000, 3600, "agent_1",
            "reservation_2",
        )
        with pytest.raises(ManagementError) as exc_info:
            service.create_delegation(
                created["mandate_id"], "sub_agent_3", {}, 4000, 3600, "agent_1",
                "reservation_3",
            )
        assert exc_info.value.code == ManagementErrorCode.DELEGATION_BUDGET_EXCEEDED

    def test_delegation_retry_with_same_key_does_not_reserve_twice(self, service):
        created = service.create_mandate(_valid_mandate_data())
        parent_id = created["mandate_id"]
        service.activate_mandate(parent_id, "user_1")
        args = (parent_id, "sub_agent_1", {}, 2000, 3600, "agent_1", "retry-1")

        first = service.create_delegation(*args)
        replay = service.create_delegation(*args)

        assert first["mandate_id"] == replay["mandate_id"]
        assert replay["idempotent_replay"] is True
        assert service.get_budget_state(parent_id)["reserved_for_delegations_cents"] == 2000

    def test_parallel_delegation_retries_with_same_key_create_only_one_child(self, service):
        created = service.create_mandate(_valid_mandate_data())
        parent_id = created["mandate_id"]
        service.activate_mandate(parent_id, "user_1")
        barrier = Barrier(2)

        def create():
            barrier.wait()
            return service.create_delegation(
                parent_id,
                "same-agent",
                {},
                2000,
                3600,
                "agent_1",
                "parallel-same-key",
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = list(pool.map(lambda _: create(), range(2)))

        assert first["mandate_id"] == second["mandate_id"]
        assert service.get_budget_state(parent_id)["reserved_for_delegations_cents"] == 2000

    def test_delegation_idempotency_key_cannot_be_reused_for_different_input(self, service):
        created = service.create_mandate(_valid_mandate_data())
        parent_id = created["mandate_id"]
        service.activate_mandate(parent_id, "user_1")
        service.create_delegation(
            parent_id, "agent-a", {}, 1000, 3600, "agent_1", "same-key"
        )

        with pytest.raises(ManagementError) as exc_info:
            service.create_delegation(
                parent_id, "agent-b", {}, 1000, 3600, "agent_1", "same-key"
            )

        assert exc_info.value.code == ManagementErrorCode.IDEMPOTENCY_KEY_REUSED

    def test_parallel_delegations_cannot_reserve_more_than_parent_budget(self, service):
        created = service.create_mandate(_valid_mandate_data())
        parent_id = created["mandate_id"]
        service.activate_mandate(parent_id, "user_1")
        barrier = Barrier(8)

        def delegate(index):
            barrier.wait()
            try:
                return service.create_delegation(
                    parent_id,
                    f"sub-agent-{index}",
                    {},
                    2000,
                    3600,
                    "agent_1",
                    f"parallel-delegation-{index}",
                )
            except ManagementError as exc:
                assert exc.code == ManagementErrorCode.DELEGATION_BUDGET_EXCEEDED
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(delegate, range(8)))

        assert sum(result is not None for result in results) == 5
        assert service.get_budget_state(parent_id)["reserved_for_delegations_cents"] == 10000

    def test_delegation_scope_narrowing(self, service):
        data = _valid_mandate_data()
        data["scope"]["allowed_paths"] = ["src/", "tests/"]
        created = service.create_mandate(data)
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent",
            {"allowed_paths": ["src/", "docs/"]},
            2000,
            3600,
            "agent_1",
            "scope_narrowing",
        )
        child = service.get_mandate(result["mandate_id"])
        assert child["scope"]["allowed_paths"] == ["src/"]

    def test_delegation_platform_permissions_narrowed(self, service):
        data = _valid_mandate_data()
        data["scope"]["platform_permissions"] = {
            "auto_deploy": True,
            "db_write": True,
            "db_production": False,
        }
        created = service.create_mandate(data)
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent",
            {"platform_permissions": {"auto_deploy": True, "db_write": False, "db_production": True}},
            2000,
            3600,
            "agent_1",
            "platform_narrowing",
        )
        child = service.get_mandate(result["mandate_id"])
        pp = child["scope"]["platform_permissions"]
        assert pp["auto_deploy"] is True
        assert pp["db_write"] is False
        assert pp["db_production"] is False

    def test_delegation_core_verbs_cannot_escalate_allowed(self, service):
        data = _valid_mandate_data()
        data["scope"]["core_verbs"] = {
            "read": {"allowed": True},
            "delete": {"allowed": False},
        }
        created = service.create_mandate(data)
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent",
            {"core_verbs": {"read": {"allowed": True}, "delete": {"allowed": True}}},
            2000,
            3600,
            "agent_1",
            "core_verbs_narrowing",
        )
        child = service.get_mandate(result["mandate_id"])
        assert child["scope"]["core_verbs"]["delete"]["allowed"] is False

    def test_delegation_core_verbs_requires_approval_monotonic(self, service):
        data = _valid_mandate_data()
        data["scope"]["core_verbs"] = {
            "write": {"allowed": True, "requires_approval": True},
        }
        created = service.create_mandate(data)
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent",
            {"core_verbs": {"write": {"allowed": True, "requires_approval": False}}},
            2000,
            3600,
            "agent_1",
            "approval_monotonic",
        )
        child = service.get_mandate(result["mandate_id"])
        assert child["scope"]["core_verbs"]["write"]["requires_approval"] is True

    def test_delegation_governance_profile_immutable(self, service):
        data = _valid_mandate_data()
        created = service.create_mandate(data)
        service.activate_mandate(created["mandate_id"], "user_1")
        parent_profile = service.get_mandate(created["mandate_id"])["scope"]["governance_profile"]
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent",
            {"governance_profile": "enterprise"},
            2000,
            3600,
            "agent_1",
            "immutable_profile",
        )
        child = service.get_mandate(result["mandate_id"])
        assert child["scope"]["governance_profile"] == parent_profile

    def test_delegation_ignores_unknown_scope_keys(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.create_delegation(
            created["mandate_id"],
            "sub_agent",
            {"nonexistent_key": "some_value"},
            2000,
            3600,
            "agent_1",
            "unknown_scope_key",
        )
        child = service.get_mandate(result["mandate_id"])
        assert "nonexistent_key" not in child["scope"]

    def test_cascade_revocation(self, service):
        parent = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(parent["mandate_id"], "user_1")
        child = service.create_delegation(
            parent["mandate_id"], "sub_agent", {}, 2000, 3600, "agent_1",
            "cascade_revocation",
        )
        result = service.revoke_mandate(parent["mandate_id"], "user_1", "security")
        assert child["mandate_id"] in result["cascaded_revocations"]


class TestQueryOperations:
    def test_get_mandate(self, service):
        created = service.create_mandate(_valid_mandate_data())
        result = service.get_mandate(created["mandate_id"])
        assert result["mandate_id"] == created["mandate_id"]

    def test_list_mandates(self, service):
        service.create_mandate(_valid_mandate_data())
        service.create_mandate(_valid_mandate_data())
        result = service.list_mandates()
        assert result["total_count"] == 2

    def test_get_history(self, service):
        created = service.create_mandate(_valid_mandate_data())
        result = service.get_history(created["mandate_id"])
        assert len(result["history"]) >= 1

    def test_get_budget_state(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        result = service.get_budget_state(created["mandate_id"])
        assert result["total_cents"] == 10000
        assert result["remaining_cents"] == 10000

    def test_delete_draft(self, service):
        created = service.create_mandate(_valid_mandate_data())
        result = service.delete_draft(created["mandate_id"])
        assert result["deleted"] is True

    def test_delete_active_fails(self, service):
        created = service.create_mandate(_valid_mandate_data())
        service.activate_mandate(created["mandate_id"], "user_1")
        with pytest.raises(ManagementError) as exc_info:
            service.delete_draft(created["mandate_id"])
        assert exc_info.value.code == ManagementErrorCode.MANDATE_NOT_DRAFT


class TestProfiles:
    def test_list_profiles(self, service):
        profiles = service.get_profiles()
        assert len(profiles) == 5

    def test_get_profile_ceilings(self, service):
        result = service.get_profile_ceilings("standard")
        assert result["profile"] == "standard"
        assert "max_tool_calls" in result["ceilings"]

    def test_unknown_profile_raises(self, service):
        with pytest.raises(ManagementError) as exc_info:
            service.get_profile_ceilings("unknown")
        assert exc_info.value.code == ManagementErrorCode.PROFILE_NOT_FOUND

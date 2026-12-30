"""MandateManagementService — all lifecycle operations per RFC 0118."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from gauth_core.schema.enums import (
    TERMINAL_STATUSES,
    ManagementErrorCode,
    MandateStatus,
    OperationType,
)
from gauth_core.profiles.ceilings import get_ceiling, list_profiles, GovernanceProfile, CEILING_TABLE
from gauth_core.storage.base import MandateRepository
from gauth_core.utils.checksums import (
    compute_platform_permissions_hash,
    compute_scope_checksum,
    compute_tool_permissions_hash,
)
from gauth_core.validation.pipeline import validate_mandate, ValidationResult


def _narrow_constraints(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    merged = dict(parent)
    for key, child_val in child.items():
        if key not in merged:
            merged[key] = child_val
            continue
        parent_val = merged[key]
        if key in ("max_delegation_depth", "max_file_size_bytes"):
            merged[key] = min(parent_val, child_val)
        elif key == "allowed_commands":
            merged[key] = sorted(set(parent_val) & set(child_val))
        elif key == "denied_commands":
            merged[key] = sorted(set(parent_val) | set(child_val))
        elif key == "path_patterns":
            merged[key] = sorted(set(parent_val) & set(child_val)) if parent_val else child_val
        else:
            merged[key] = child_val
    return merged


class ManagementError(Exception):
    def __init__(self, code: ManagementErrorCode, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


class MandateManagementService:

    def __init__(self, repository: MandateRepository) -> None:
        self._repo = repository

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def _generate_id(self) -> str:
        return f"mdt_{uuid.uuid4().hex[:12]}"

    def _audit(self, operation: OperationType, performed_by: str, mandate_id: str, **extra: Any) -> dict[str, Any]:
        record = {
            "operation": operation.value,
            "performed_by": performed_by,
            "timestamp": self._now().isoformat(),
            "mandate_id": mandate_id,
            **extra,
        }
        self._repo.store_audit_record(record)
        return record

    def create_mandate(self, data: dict[str, Any]) -> dict[str, Any]:
        validation = validate_mandate(data)
        if not validation.accepted:
            raise ManagementError(
                ManagementErrorCode.SCHEMA_VALIDATION_FAILED,
                "Mandate validation failed",
                {"validation": validation.to_dict()},
            )

        mandate_id = self._generate_id()
        now = self._now()
        scope = data["scope"]
        scope_checksum = compute_scope_checksum(scope)
        tool_hash = compute_tool_permissions_hash(scope.get("core_verbs", {}))
        platform_hash = compute_platform_permissions_hash(scope.get("platform_permissions", {}))

        total_cents = data["requirements"]["budget"]["total_cents"]
        mandate = {
            "mandate_id": mandate_id,
            "status": MandateStatus.DRAFT.value,
            "parties": data["parties"],
            "scope": scope,
            "requirements": data["requirements"],
            "scope_checksum": scope_checksum,
            "tool_permissions_hash": tool_hash,
            "platform_permissions_hash": platform_hash,
            "created_at": now.isoformat(),
            "activated_at": None,
            "expires_at": None,
            "ttl_seconds": data["requirements"]["ttl_seconds"],
            "budget_state": {
                "total_cents": total_cents,
                "remaining_cents": total_cents,
                "consumed_cents": 0,
                "reserved_for_delegations_cents": 0,
            },
        }

        self._repo.create(mandate)
        audit = self._audit(OperationType.CREATE, data["parties"]["issued_by"], mandate_id)

        return {
            "mandate_id": mandate_id,
            "status": MandateStatus.DRAFT.value,
            "scope_checksum": scope_checksum,
            "tool_permissions_hash": tool_hash,
            "platform_permissions_hash": platform_hash,
            "created_at": now.isoformat(),
            "validation": validation.to_dict(),
            "audit": audit,
        }

    def activate_mandate(self, mandate_id: str, activated_by: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        if mandate["status"] != MandateStatus.DRAFT.value:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_DRAFT, "Mandate must be in DRAFT state to activate")

        validation = validate_mandate({
            "parties": mandate["parties"],
            "scope": mandate["scope"],
            "requirements": mandate["requirements"],
        })
        if not validation.accepted:
            raise ManagementError(
                ManagementErrorCode.SCHEMA_VALIDATION_FAILED,
                "Re-validation failed at activation time",
                {"validation": validation.to_dict()},
            )

        agent_id = mandate["parties"]["subject"]
        project_id = mandate["parties"]["project_id"]
        existing = self._repo.find_active_mandate(agent_id, project_id)
        superseded_id = None
        if existing and existing["mandate_id"] != mandate_id:
            self._repo.update_status(existing["mandate_id"], MandateStatus.SUPERSEDED.value)
            self._audit(OperationType.SUPERSEDE, activated_by, existing["mandate_id"])
            superseded_id = existing["mandate_id"]

        now = self._now()
        ttl = mandate["ttl_seconds"]
        expires_at = now + timedelta(seconds=ttl)

        self._repo.update_status(
            mandate_id,
            MandateStatus.ACTIVE.value,
            activated_at=now.isoformat(),
            expires_at=expires_at.isoformat(),
        )

        audit = self._audit(OperationType.ACTIVATE, activated_by, mandate_id)

        return {
            "mandate_id": mandate_id,
            "status": MandateStatus.ACTIVE.value,
            "activated_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
            "superseded_mandate_id": superseded_id,
            "audit": audit,
        }

    def revoke_mandate(self, mandate_id: str, revoked_by: str, reason: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        if mandate["status"] in {s.value for s in TERMINAL_STATUSES}:
            raise ManagementError(
                ManagementErrorCode.INVALID_STATE_TRANSITION,
                f"Cannot revoke mandate in {mandate['status']} state",
            )

        if mandate["status"] not in {MandateStatus.ACTIVE.value, MandateStatus.SUSPENDED.value}:
            raise ManagementError(
                ManagementErrorCode.MANDATE_NOT_ACTIVE,
                "Mandate must be ACTIVE or SUSPENDED to revoke",
            )

        now = self._now()
        self._repo.update_status(mandate_id, MandateStatus.REVOKED.value, revoked_at=now.isoformat())

        cascaded = self._cascade_status(mandate_id, MandateStatus.REVOKED, revoked_by, "PARENT_REVOKED")

        audit = self._audit(OperationType.REVOKE, revoked_by, mandate_id, reason=reason)

        return {
            "mandate_id": mandate_id,
            "status": MandateStatus.REVOKED.value,
            "revoked_at": now.isoformat(),
            "revoked_by": revoked_by,
            "reason": reason,
            "cascaded_revocations": cascaded,
            "audit": audit,
        }

    def suspend_mandate(self, mandate_id: str, suspended_by: str, reason: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        if mandate["status"] != MandateStatus.ACTIVE.value:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_ACTIVE, "Mandate must be ACTIVE to suspend")

        now = self._now()
        self._repo.update_status(mandate_id, MandateStatus.SUSPENDED.value, suspended_at=now.isoformat())

        cascaded = self._cascade_status(mandate_id, MandateStatus.SUSPENDED, suspended_by, "PARENT_SUSPENDED")

        audit = self._audit(OperationType.SUSPEND, suspended_by, mandate_id, reason=reason)

        return {
            "mandate_id": mandate_id,
            "status": MandateStatus.SUSPENDED.value,
            "suspended_at": now.isoformat(),
            "suspended_by": suspended_by,
            "reason": reason,
            "cascaded_suspensions": cascaded,
            "audit": audit,
        }

    def resume_mandate(self, mandate_id: str, resumed_by: str, reason: str = "") -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        if mandate["status"] != MandateStatus.SUSPENDED.value:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_SUSPENDED, "Mandate must be SUSPENDED to resume")

        expires_at = mandate.get("expires_at")
        if expires_at:
            exp = datetime.fromisoformat(expires_at) if isinstance(expires_at, str) else expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= self._now():
                self._repo.update_status(mandate_id, MandateStatus.EXPIRED.value)
                raise ManagementError(ManagementErrorCode.MANDATE_EXPIRED, "Mandate expired during suspension")

        now = self._now()
        self._repo.update_status(mandate_id, MandateStatus.ACTIVE.value, resumed_at=now.isoformat())

        remaining_ttl = 0
        if expires_at:
            exp = datetime.fromisoformat(expires_at) if isinstance(expires_at, str) else expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            remaining_ttl = max(0, int((exp - now).total_seconds()))

        self._cascade_resume(mandate_id, resumed_by)

        audit = self._audit(OperationType.RESUME, resumed_by, mandate_id, reason=reason)

        return {
            "mandate_id": mandate_id,
            "status": MandateStatus.ACTIVE.value,
            "resumed_at": now.isoformat(),
            "resumed_by": resumed_by,
            "remaining_ttl_seconds": remaining_ttl,
            "audit": audit,
        }

    def increase_budget(
        self,
        mandate_id: str,
        additional_cents: int,
        increased_by: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        if additional_cents <= 0:
            raise ManagementError(ManagementErrorCode.BUDGET_DECREASE_NOT_ALLOWED, "Budget can only increase")
        if not idempotency_key or len(idempotency_key) > 128:
            raise ManagementError(
                ManagementErrorCode.SCHEMA_VALIDATION_FAILED,
                "idempotency_key must contain 1 to 128 characters",
            )

        result = self._repo.increase_budget_atomic(
            mandate_id,
            additional_cents,
            idempotency_key,
        )
        if result["status"] == "not_found":
            raise ManagementError(
                ManagementErrorCode.MANDATE_NOT_FOUND,
                f"Mandate {mandate_id} not found",
            )
        if result["status"] == "inactive":
            raise ManagementError(
                ManagementErrorCode.MANDATE_NOT_ACTIVE,
                "Mandate must be ACTIVE or SUSPENDED",
            )
        if result["status"] == "idempotency_conflict":
            raise ManagementError(
                ManagementErrorCode.IDEMPOTENCY_KEY_REUSED,
                "idempotency_key was already used for a different budget increase",
            )
        if result["status"] == "duplicate":
            return {
                "mandate_id": mandate_id,
                "new_total_cents": result["total_cents"],
                "remaining_cents": result["remaining_cents"],
                "idempotent_replay": True,
                "audit": {"operation": "BUDGET_INCREASE", "note": "duplicate_idempotent"},
            }
        audit = self._audit(OperationType.BUDGET_INCREASE, increased_by, mandate_id)

        return {
            "mandate_id": mandate_id,
            "previous_total_cents": result["previous_total_cents"],
            "new_total_cents": result["total_cents"],
            "remaining_cents": result["remaining_cents"],
            "audit": audit,
        }

    def consume_budget(
        self,
        mandate_id: str,
        enforcement_request_id: str,
        consumed_cents: int,
        action_verb: str,
        resource: str,
        performed_by: str = "pep_system",
    ) -> dict[str, Any]:
        if consumed_cents <= 0:
            raise ManagementError(
                ManagementErrorCode.BUDGET_DECREASE_NOT_ALLOWED,
                "consumed_cents must be > 0",
            )
        if not enforcement_request_id or len(enforcement_request_id) > 128:
            raise ManagementError(
                ManagementErrorCode.SCHEMA_VALIDATION_FAILED,
                "enforcement_request_id must contain 1 to 128 characters",
            )

        result = self._repo.consume_budget_atomic(
            mandate_id,
            enforcement_request_id,
            consumed_cents,
        )
        if result["status"] == "not_found":
            raise ManagementError(
                ManagementErrorCode.MANDATE_NOT_FOUND,
                f"Mandate {mandate_id} not found",
            )
        if result["status"] == "inactive":
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_ACTIVE, "Mandate must be ACTIVE")
        if result["status"] == "idempotency_conflict":
            raise ManagementError(
                ManagementErrorCode.IDEMPOTENCY_KEY_REUSED,
                "enforcement_request_id was already used for a different budget request",
            )
        if result["status"] == "insufficient_budget":
            raise ManagementError(
                ManagementErrorCode.BUDGET_EXCEEDED,
                "Budget consumption exceeds the available, unreserved budget",
                {
                    "available_cents": result["available_cents"],
                    "requested_cents": consumed_cents,
                },
            )
        if result["status"] == "duplicate":
            return {
                "mandate_id": mandate_id,
                "enforcement_request_id": enforcement_request_id,
                "accepted": True,
                "remaining_cents": result["remaining_cents"],
                "budget_exceeded": result["budget_exceeded"],
                "audit": {"operation": "BUDGET_CONSUME", "note": "duplicate_idempotent"},
            }

        audit = self._audit(OperationType.BUDGET_CONSUME, performed_by, mandate_id)

        return {
            "mandate_id": mandate_id,
            "enforcement_request_id": enforcement_request_id,
            "accepted": True,
            "remaining_cents": result["remaining_cents"],
            "budget_exceeded": result["budget_exceeded"],
            "audit": audit,
        }

    def extend_ttl(self, mandate_id: str, additional_seconds: int, extended_by: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        if mandate["status"] not in {MandateStatus.ACTIVE.value, MandateStatus.SUSPENDED.value}:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_ACTIVE, "Mandate must be ACTIVE or SUSPENDED")

        if additional_seconds <= 0:
            raise ManagementError(ManagementErrorCode.TTL_DECREASE_NOT_ALLOWED, "TTL can only increase")

        prev_ttl = mandate.get("ttl_seconds", 0)
        new_ttl = prev_ttl + additional_seconds

        expires_at = mandate.get("expires_at")
        if expires_at:
            exp = datetime.fromisoformat(expires_at) if isinstance(expires_at, str) else expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            new_expires = exp + timedelta(seconds=additional_seconds)
        else:
            new_expires = self._now() + timedelta(seconds=new_ttl)

        self._repo.update_ttl(mandate_id, new_ttl, new_expires.isoformat())
        audit = self._audit(OperationType.TTL_EXTEND, extended_by, mandate_id)

        return {
            "mandate_id": mandate_id,
            "previous_ttl_seconds": prev_ttl,
            "new_ttl_seconds": new_ttl,
            "new_expires_at": new_expires.isoformat(),
            "audit": audit,
        }

    def get_mandate(self, mandate_id: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")
        return mandate

    def list_mandates(self, **filters: Any) -> dict[str, Any]:
        mandates, next_cursor, total = self._repo.list_mandates(**filters)
        return {
            "mandates": mandates,
            "next_cursor": next_cursor,
            "total_count": total,
        }

    def get_history(self, mandate_id: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")
        history = self._repo.get_audit_trail(mandate_id)
        return {"mandate_id": mandate_id, "history": history}

    def get_budget_state(self, mandate_id: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")
        budget = mandate.get("budget_state", {})
        total = budget.get("total_cents", 0)
        remaining = budget.get("remaining_cents", 0)
        consumed = budget.get("consumed_cents", 0)
        reserved = budget.get("reserved_for_delegations_cents", 0)
        return {
            "mandate_id": mandate_id,
            "total_cents": total,
            "remaining_cents": remaining,
            "consumed_cents": consumed,
            "reserved_for_delegations_cents": reserved,
            "utilization_percent": round((consumed / total * 100) if total > 0 else 0.0, 1),
            "budget_exceeded": remaining == 0 and total > 0,
        }

    def generate_poa_map(self, mandate_id: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        scope = mandate.get("scope", {})
        requirements = mandate.get("requirements", {})
        parties = mandate.get("parties", {})

        permissions: list[dict[str, str]] = []
        core_verbs = scope.get("core_verbs", {})
        allowed_actions: list[str] = []
        for verb_name, policy in core_verbs.items():
            if isinstance(policy, dict):
                if policy.get("allowed", True):
                    allowed_actions.append(verb_name)
                    permissions.append({
                        "action": verb_name,
                        "resource": "*",
                        "effect": "allow",
                    })
                else:
                    permissions.append({
                        "action": verb_name,
                        "resource": "*",
                        "effect": "deny",
                    })
            elif policy:
                allowed_actions.append(verb_name)
                permissions.append({
                    "action": verb_name,
                    "resource": "*",
                    "effect": "allow",
                })

        for path in scope.get("allowed_paths", []):
            permissions.append({
                "action": "*",
                "resource": path,
                "effect": "allow",
            })
        for path in scope.get("denied_paths", []):
            permissions.append({
                "action": "*",
                "resource": path,
                "effect": "deny",
            })

        allowed_decisions = list(scope.get("allowed_decisions", []))
        approval_mode = requirements.get("approval_mode", "autonomous")
        if approval_mode != "autonomous" and "approval" not in allowed_decisions:
            allowed_decisions.append("approval")

        return {
            "mandate_id": mandate_id,
            "subject": parties.get("subject", ""),
            "governance_profile": scope.get("governance_profile", ""),
            "status": mandate.get("status", ""),
            "permissions": permissions,
            "allowed_actions": sorted(allowed_actions),
            "allowed_decisions": allowed_decisions,
            "allowed_sectors": scope.get("allowed_sectors", []),
            "allowed_regions": scope.get("allowed_regions", []),
        }

    def delete_draft(self, mandate_id: str, deleted_by: str = "system") -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")
        if mandate["status"] != MandateStatus.DRAFT.value:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_DRAFT, "Only DRAFT mandates can be deleted")
        self._repo.update_status(mandate_id, MandateStatus.DELETED.value)
        audit = self._audit(OperationType.DELETE, deleted_by, mandate_id)
        return {"mandate_id": mandate_id, "deleted": True, "audit": audit}

    @staticmethod
    def _delegation_request_matches(
        stored: dict[str, Any] | None,
        expected: dict[str, Any],
    ) -> bool:
        if not stored:
            return False
        return all(
            stored.get(key) == expected.get(key)
            for key in (
                "parent_mandate_id",
                "delegate_agent_id",
                "scope_restriction",
                "budget_cents",
                "ttl_seconds",
                "delegated_by",
            )
        )

    @staticmethod
    def _delegation_response(
        child: dict[str, Any],
        delegation_info: dict[str, Any],
        parent_budget: dict[str, Any],
        *,
        replay: bool = False,
    ) -> dict[str, Any]:
        response = {
            "mandate_id": child["mandate_id"],
            "parent_mandate_id": delegation_info["parent_mandate_id"],
            "status": child["status"],
            "delegate_agent_id": delegation_info["delegate_agent_id"],
            "scope_restriction": delegation_info["scope_restriction"],
            "budget_cents": delegation_info["budget_cents"],
            "ttl_seconds": delegation_info["ttl_seconds"],
            "delegation_depth": delegation_info["depth"],
            "parent_budget_after_deduction": {
                "total_cents": parent_budget.get("total_cents", 0),
                "remaining_cents": parent_budget.get("remaining_cents", 0),
                "consumed_cents": parent_budget.get("consumed_cents", 0),
                "reserved_for_delegations_cents": parent_budget.get(
                    "reserved_for_delegations_cents", 0
                ),
            },
        }
        if replay:
            response["idempotent_replay"] = True
        return response

    @staticmethod
    def _delegation_outcome(status: str) -> str:
        if status == MandateStatus.PENDING_APPROVAL.value:
            return "APPROVAL_REQUIRED"
        if status == MandateStatus.DELETED.value:
            return "REJECTED"
        return "CREATED"

    def create_delegation(
        self,
        parent_mandate_id: str,
        delegate_agent_id: str,
        scope_restriction: dict[str, Any],
        budget_cents: int,
        ttl_seconds: int,
        delegated_by: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        if budget_cents <= 0 or ttl_seconds <= 0:
            raise ManagementError(
                ManagementErrorCode.SCHEMA_VALIDATION_FAILED,
                "Delegation budget and TTL must be greater than zero",
            )
        if not idempotency_key or len(idempotency_key) > 128:
            raise ManagementError(
                ManagementErrorCode.SCHEMA_VALIDATION_FAILED,
                "idempotency_key must contain 1 to 128 characters",
            )

        child_id = "mdt_" + hashlib.sha256(
            f"{parent_mandate_id}\0{idempotency_key}".encode("utf-8")
        ).hexdigest()[:32]
        expected_info = {
            "parent_mandate_id": parent_mandate_id,
            "delegate_agent_id": delegate_agent_id,
            "scope_restriction": scope_restriction,
            "budget_cents": budget_cents,
            "ttl_seconds": ttl_seconds,
            "delegated_by": delegated_by,
        }
        existing_child = self._repo.get(child_id)
        if existing_child:
            existing_chain = self._repo.get_delegation_chain(child_id)
            existing_info = existing_chain[-1] if existing_chain else None
            if not self._delegation_request_matches(existing_info, expected_info):
                raise ManagementError(
                    ManagementErrorCode.IDEMPOTENCY_KEY_REUSED,
                    "idempotency_key was already used for a different delegation",
                )
            parent = self._repo.get(parent_mandate_id)
            response = self._delegation_response(
                existing_child,
                existing_info,
                parent.get("budget_state", {}) if parent else {},
                replay=True,
            )
            response["outcome"] = self._delegation_outcome(existing_child["status"])
            return response

        parent = self._repo.get(parent_mandate_id)
        if not parent:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Parent {parent_mandate_id} not found")

        if parent["status"] != MandateStatus.ACTIVE.value:
            raise ManagementError(ManagementErrorCode.PARENT_MANDATE_NOT_ACTIVE, "Parent must be ACTIVE")

        profile_name = parent["scope"].get("governance_profile", "minimal")
        try:
            ceiling = get_ceiling(profile_name)
        except ValueError:
            raise ManagementError(ManagementErrorCode.PROFILE_NOT_FOUND, f"Unknown profile: {profile_name}")

        if not ceiling.agent_delegation:
            raise ManagementError(ManagementErrorCode.DELEGATION_DEPTH_EXCEEDED, "Profile does not allow delegation")

        chain = self._repo.get_delegation_chain(parent_mandate_id)
        current_depth = len(chain)
        if current_depth >= ceiling.max_delegation_depth:
            raise ManagementError(
                ManagementErrorCode.DELEGATION_DEPTH_EXCEEDED,
                f"Delegation depth {current_depth + 1} exceeds max {ceiling.max_delegation_depth}",
            )

        parent_ttl = parent.get("ttl_seconds", 0)
        if parent.get("expires_at"):
            exp = datetime.fromisoformat(parent["expires_at"]) if isinstance(parent["expires_at"], str) else parent["expires_at"]
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            remaining_parent_ttl = max(0, int((exp - self._now()).total_seconds()))
        else:
            remaining_parent_ttl = parent_ttl

        if ttl_seconds > remaining_parent_ttl:
            raise ManagementError(
                ManagementErrorCode.DELEGATION_TTL_EXCEEDED,
                f"Requested TTL {ttl_seconds}s exceeds parent remaining {remaining_parent_ttl}s",
            )

        now = self._now()
        expires_at = now + timedelta(seconds=ttl_seconds)

        child_scope = {**parent["scope"]}
        if scope_restriction:
            list_keys = {"allowed_paths", "allowed_sectors", "allowed_regions",
                         "allowed_transactions", "allowed_decisions"}
            additive_keys = {"denied_paths"}
            bool_restrict_keys = {"platform_permissions"}
            for key, value in scope_restriction.items():
                if key not in child_scope:
                    continue
                if key in list_keys:
                    parent_set = set(child_scope.get(key, []))
                    child_set = set(value) if isinstance(value, list) else {value}
                    if parent_set:
                        child_scope[key] = sorted(parent_set & child_set)
                    else:
                        child_scope[key] = sorted(child_set)
                elif key in additive_keys:
                    child_scope[key] = sorted(
                        set(child_scope.get(key, [])) | set(value if isinstance(value, list) else [value])
                    )
                elif key == "core_verbs":
                    parent_verbs = child_scope.get("core_verbs", {})
                    restricted_verbs = value if isinstance(value, dict) else {}
                    narrowed = {}
                    for k, v in parent_verbs.items():
                        if k in restricted_verbs:
                            parent_policy = v if isinstance(v, dict) else {"allowed": bool(v)}
                            child_policy = restricted_verbs[k] if isinstance(restricted_verbs[k], dict) else {"allowed": bool(restricted_verbs[k])}
                            merged = {**parent_policy}
                            if not parent_policy.get("allowed", True):
                                merged["allowed"] = False
                            elif not child_policy.get("allowed", True):
                                merged["allowed"] = False
                            else:
                                merged["allowed"] = True
                            if child_policy.get("requires_approval", False) or parent_policy.get("requires_approval", False):
                                merged["requires_approval"] = True
                            if "max_per_session" in child_policy and "max_per_session" in parent_policy:
                                p_max = parent_policy["max_per_session"]
                                c_max = child_policy["max_per_session"]
                                if p_max is not None and c_max is not None:
                                    merged["max_per_session"] = min(p_max, c_max)
                                elif p_max is not None:
                                    merged["max_per_session"] = p_max
                            parent_constraints = parent_policy.get("constraints", {})
                            child_constraints = child_policy.get("constraints", {})
                            if parent_constraints or child_constraints:
                                merged["constraints"] = _narrow_constraints(parent_constraints, child_constraints)
                            narrowed[k] = merged
                    child_scope["core_verbs"] = narrowed
                elif key in bool_restrict_keys and isinstance(value, dict):
                    parent_dict = child_scope.get(key, {})
                    if isinstance(parent_dict, dict):
                        narrowed_dict = {}
                        for dk, dv in parent_dict.items():
                            if dk in value:
                                if isinstance(dv, bool) and isinstance(value[dk], bool):
                                    narrowed_dict[dk] = dv and value[dk]
                                elif isinstance(dv, list) and isinstance(value[dk], list):
                                    narrowed_dict[dk] = sorted(set(dv) & set(value[dk]))
                                else:
                                    narrowed_dict[dk] = dv
                            else:
                                narrowed_dict[dk] = dv
                        child_scope[key] = narrowed_dict
                elif key in {"governance_profile", "phase"}:
                    pass

        approval_mode = parent["requirements"].get("approval_mode", "autonomous")
        requires_approval = ceiling.approval_required_for_delegation and approval_mode != "autonomous"

        initial_status = MandateStatus.PENDING_APPROVAL.value if requires_approval else MandateStatus.ACTIVE.value

        child_mandate = {
            "mandate_id": child_id,
            "status": initial_status,
            "parties": {
                "subject": delegate_agent_id,
                "customer_id": parent["parties"]["customer_id"],
                "project_id": parent["parties"]["project_id"],
                "issued_by": delegated_by,
            },
            "scope": child_scope,
            "requirements": {
                **parent["requirements"],
                "budget": {"total_cents": budget_cents},
                "ttl_seconds": ttl_seconds,
            },
            "scope_checksum": compute_scope_checksum(child_scope),
            "tool_permissions_hash": compute_tool_permissions_hash(child_scope.get("core_verbs", {})),
            "platform_permissions_hash": compute_platform_permissions_hash(
                child_scope.get("platform_permissions", {})
            ),
            "created_at": now.isoformat(),
            "activated_at": now.isoformat() if not requires_approval else None,
            "expires_at": expires_at.isoformat() if not requires_approval else None,
            "ttl_seconds": ttl_seconds,
            "budget_state": {
                "total_cents": budget_cents,
                "remaining_cents": budget_cents,
                "consumed_cents": 0,
                "reserved_for_delegations_cents": 0,
            },
            "parent_mandate_id": parent_mandate_id,
        }

        delegation_info = {
            **expected_info,
            "delegated_at": now.isoformat(),
            "depth": current_depth + 1,
        }
        atomic_result = self._repo.create_delegation_atomic(
            parent_mandate_id,
            child_mandate,
            delegation_info,
            budget_cents,
        )
        if atomic_result["status"] == "not_found":
            raise ManagementError(
                ManagementErrorCode.MANDATE_NOT_FOUND,
                f"Parent {parent_mandate_id} not found",
            )
        if atomic_result["status"] == "inactive":
            raise ManagementError(
                ManagementErrorCode.PARENT_MANDATE_NOT_ACTIVE,
                "Parent must be ACTIVE",
            )
        if atomic_result["status"] == "insufficient_budget":
            raise ManagementError(
                ManagementErrorCode.DELEGATION_BUDGET_EXCEEDED,
                (
                    f"Requested {budget_cents} cents exceeds available "
                    f"{atomic_result['available_cents']} cents"
                ),
            )
        if atomic_result["status"] == "idempotency_conflict":
            raise ManagementError(
                ManagementErrorCode.IDEMPOTENCY_KEY_REUSED,
                "idempotency_key was already used for a different delegation",
            )
        if atomic_result["status"] == "duplicate":
            response = self._delegation_response(
                atomic_result["mandate"],
                atomic_result["delegation_info"],
                atomic_result["parent_budget"],
                replay=True,
            )
            response["outcome"] = self._delegation_outcome(response["status"])
            return response

        audit = self._audit(
            OperationType.DELEGATE, delegated_by, child_id,
            parent_mandate_id=parent_mandate_id,
        )

        result = self._delegation_response(
            child_mandate,
            delegation_info,
            atomic_result["parent_budget"],
        )
        result["audit"] = audit

        if requires_approval:
            result["outcome"] = "APPROVAL_REQUIRED"
            result["approval_required"] = True
            required_approvers = 2 if approval_mode == "four-eyes" else 1
            result["required_approvers"] = required_approvers
            result["pending_approvals"] = []
        else:
            result["outcome"] = "CREATED"

        return result

    def get_delegation_chain(self, mandate_id: str) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        chain_raw = self._repo.get_delegation_chain(mandate_id)
        chain = []
        for i, entry in enumerate(chain_raw):
            parent = self._repo.get(entry.get("parent_mandate_id", ""))
            chain.append({
                "level": i,
                "mandate_id": entry.get("parent_mandate_id", ""),
                "agent_id": parent["parties"]["subject"] if parent else "",
                "role": "root" if i == 0 else "delegate",
                "status": parent["status"] if parent else "UNKNOWN",
            })

        chain.append({
            "level": len(chain),
            "mandate_id": mandate_id,
            "agent_id": mandate["parties"]["subject"],
            "role": "delegate" if chain else "root",
            "status": mandate["status"],
        })

        profile_name = mandate["scope"].get("governance_profile", "minimal")
        try:
            ceiling = get_ceiling(profile_name)
            max_depth = ceiling.max_delegation_depth
        except ValueError:
            max_depth = 0

        return {
            "mandate_id": mandate_id,
            "chain": chain,
            "effective_scope": mandate["scope"],
            "max_depth": max_depth,
            "remaining_depth": max(0, max_depth - len(chain_raw)),
        }

    def approve_delegation(
        self,
        mandate_id: str,
        approved_by: str,
    ) -> dict[str, Any]:
        mandate = self._repo.get(mandate_id)
        if not mandate:
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")

        parent_id = mandate.get("parent_mandate_id")
        parent = self._repo.get(parent_id) if parent_id else None
        approval_mode = "autonomous"
        if parent:
            approval_mode = parent.get("requirements", {}).get("approval_mode", "autonomous")
        required_approvers = 2 if approval_mode == "four-eyes" else 1
        now = self._now()
        ttl = mandate.get("ttl_seconds", 3600)
        expires_at = now + timedelta(seconds=ttl)
        result = self._repo.approve_delegation_atomic(
            mandate_id,
            approved_by,
            required_approvers,
            now.isoformat(),
            expires_at.isoformat(),
        )
        if result["status"] == "not_found":
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")
        if result["status"] == "not_pending":
            raise ManagementError(
                ManagementErrorCode.DELEGATION_NOT_PENDING,
                "Mandate is not in PENDING_APPROVAL state",
            )
        approvals = result["approvals"]
        if result["status"] == "duplicate":
            current = result["mandate"]
            return {
                "mandate_id": mandate_id,
                "status": current["status"],
                "activated_at": current.get("activated_at"),
                "expires_at": current.get("expires_at"),
                "approvals": approvals,
                "fully_approved": current["status"] == MandateStatus.ACTIVE.value,
                "idempotent_replay": True,
            }

        self._audit(OperationType.DELEGATION_APPROVE, approved_by, mandate_id)
        fully_approved = result["status"] == "approved"
        response = {
            "mandate_id": mandate_id,
            "status": result["mandate"]["status"],
            "approvals": approvals,
            "fully_approved": fully_approved,
        }
        if fully_approved:
            response["activated_at"] = result["mandate"].get("activated_at")
            response["expires_at"] = result["mandate"].get("expires_at")
        else:
            response["remaining_approvers"] = required_approvers - len(approvals)
        return response

    def reject_delegation(
        self,
        mandate_id: str,
        rejected_by: str,
        reason: str = "",
    ) -> dict[str, Any]:
        result = self._repo.reject_delegation_atomic(mandate_id, rejected_by, reason)
        if result["status"] == "not_found":
            raise ManagementError(ManagementErrorCode.MANDATE_NOT_FOUND, f"Mandate {mandate_id} not found")
        if result["status"] == "not_pending":
            raise ManagementError(
                ManagementErrorCode.DELEGATION_NOT_PENDING,
                "Mandate is not in PENDING_APPROVAL state",
            )
        if result["status"] != "duplicate":
            self._audit(OperationType.DELEGATION_REJECT, rejected_by, mandate_id, reason=reason)

        return {
            "mandate_id": mandate_id,
            "status": MandateStatus.DELETED.value,
            "rejected_by": rejected_by,
            "reason": reason,
            "idempotent_replay": result["status"] == "duplicate",
        }

    def get_profiles(self) -> list[dict[str, Any]]:
        return list_profiles()

    def get_profile_ceilings(self, profile_name: str) -> dict[str, Any]:
        try:
            ceiling = get_ceiling(profile_name)
        except ValueError:
            raise ManagementError(ManagementErrorCode.PROFILE_NOT_FOUND, f"Unknown profile: {profile_name}")

        return {
            "profile": profile_name,
            "ceilings": {
                "deployment_targets": sorted(ceiling.deployment_targets),
                "auto_deploy": ceiling.auto_deploy,
                "db_write": ceiling.db_write,
                "db_migration": ceiling.db_migration,
                "db_production": ceiling.db_production,
                "shell_mode": ceiling.shell_mode.value,
                "packages_audited_only": ceiling.packages_audited_only,
                "secrets_read": ceiling.secrets_read,
                "secrets_create": ceiling.secrets_create,
                "agent_delegation": ceiling.agent_delegation,
                "max_delegation_depth": ceiling.max_delegation_depth,
                "min_approval_mode": ceiling.min_approval_mode.value,
                "max_session_duration_minutes": ceiling.max_session_duration_minutes,
                "max_tool_calls": ceiling.max_tool_calls,
                "max_lines_per_commit": ceiling.max_lines_per_commit,
                "approval_required_for_delegation": ceiling.approval_required_for_delegation,
            },
        }

    def _cascade_status(
        self, parent_id: str, target_status: MandateStatus, performed_by: str, reason: str,
    ) -> list[str]:
        children = self._repo.get_children(parent_id)
        cascaded: list[str] = []
        for child in children:
            child_id = child["mandate_id"]
            if child["status"] in {s.value for s in TERMINAL_STATUSES}:
                continue
            self._repo.update_status(child_id, target_status.value)
            self._audit(
                OperationType.REVOKE if target_status == MandateStatus.REVOKED else OperationType.SUSPEND,
                performed_by,
                child_id,
                reason=reason,
            )
            cascaded.append(child_id)
            cascaded.extend(self._cascade_status(child_id, target_status, performed_by, reason))
        return cascaded

    def _cascade_resume(self, parent_id: str, resumed_by: str) -> None:
        children = self._repo.get_children(parent_id)
        for child in children:
            if child["status"] == MandateStatus.SUSPENDED.value:
                self._repo.update_status(child["mandate_id"], MandateStatus.ACTIVE.value)
                self._audit(OperationType.RESUME, resumed_by, child["mandate_id"], reason="PARENT_RESUMED")
                self._cascade_resume(child["mandate_id"], resumed_by)

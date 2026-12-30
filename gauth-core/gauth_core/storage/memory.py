"""In-memory mandate repository for testing and prototyping."""

from __future__ import annotations

import copy
import threading
from typing import Any


from gauth_core.storage.base import MandateRepository


class InMemoryMandateRepository(MandateRepository):

    def __init__(self) -> None:
        self._mandates: dict[str, dict[str, Any]] = {}
        self._audit_records: list[dict[str, Any]] = []
        self._consumption_ids: dict[str, tuple[str, int]] = {}
        self._budget_increase_ids: dict[str, tuple[str, int]] = {}
        self._delegations: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def create(self, mandate: dict[str, Any]) -> dict[str, Any]:
        mandate_id = mandate["mandate_id"]
        self._mandates[mandate_id] = copy.deepcopy(mandate)
        return copy.deepcopy(mandate)

    def get(self, mandate_id: str) -> dict[str, Any] | None:
        m = self._mandates.get(mandate_id)
        return copy.deepcopy(m) if m else None

    def list_mandates(
        self,
        status: str | None = None,
        agent_id: str | None = None,
        project_id: str | None = None,
        governance_profile: str | None = None,
        cursor: str | None = None,
        limit: int = 20,
    ) -> tuple[list[dict[str, Any]], str | None, int]:
        results = list(self._mandates.values())

        if status:
            results = [m for m in results if m.get("status") == status]
        if agent_id:
            results = [m for m in results if m.get("parties", {}).get("subject") == agent_id]
        if project_id:
            results = [m for m in results if m.get("parties", {}).get("project_id") == project_id]
        if governance_profile:
            results = [m for m in results if m.get("scope", {}).get("governance_profile") == governance_profile]

        results.sort(key=lambda m: m.get("created_at", ""), reverse=True)
        total = len(results)

        start = 0
        if cursor:
            for i, m in enumerate(results):
                if m["mandate_id"] == cursor:
                    start = i + 1
                    break

        page = results[start : start + limit]
        next_cursor = page[-1]["mandate_id"] if len(page) == limit and start + limit < total else None

        return [copy.deepcopy(m) for m in page], next_cursor, total

    def update_status(self, mandate_id: str, new_status: str, **kwargs: Any) -> dict[str, Any] | None:
        m = self._mandates.get(mandate_id)
        if not m:
            return None
        m["status"] = new_status
        for k, v in kwargs.items():
            m[k] = v
        return copy.deepcopy(m)

    def update_budget(self, mandate_id: str, new_total_cents: int, new_remaining_cents: int) -> dict[str, Any] | None:
        m = self._mandates.get(mandate_id)
        if not m:
            return None
        budget = m.setdefault("budget_state", {})
        budget["total_cents"] = new_total_cents
        budget["remaining_cents"] = new_remaining_cents
        budget["consumed_cents"] = new_total_cents - new_remaining_cents
        return copy.deepcopy(m)

    def increase_budget_atomic(
        self,
        mandate_id: str,
        additional_cents: int,
        idempotency_key: str,
    ) -> dict[str, Any]:
        with self._lock:
            prior = self._budget_increase_ids.get(idempotency_key)
            if prior is not None:
                if prior != (mandate_id, additional_cents):
                    return {"status": "idempotency_conflict"}
                mandate = self._mandates.get(mandate_id)
                budget = mandate.get("budget_state", {}) if mandate else {}
                return {
                    "status": "duplicate",
                    "total_cents": budget.get("total_cents", 0),
                    "remaining_cents": budget.get("remaining_cents", 0),
                }
            mandate = self._mandates.get(mandate_id)
            if mandate is None:
                return {"status": "not_found"}
            if mandate.get("status") not in {"ACTIVE", "SUSPENDED"}:
                return {"status": "inactive"}
            budget = mandate.setdefault("budget_state", {})
            previous_total = budget.get("total_cents", 0)
            previous_remaining = budget.get("remaining_cents", 0)
            budget["total_cents"] = previous_total + additional_cents
            budget["remaining_cents"] = previous_remaining + additional_cents
            self._budget_increase_ids[idempotency_key] = (mandate_id, additional_cents)
            return {
                "status": "updated",
                "previous_total_cents": previous_total,
                "total_cents": budget["total_cents"],
                "remaining_cents": budget["remaining_cents"],
            }

    def consume_budget_atomic(
        self,
        mandate_id: str,
        enforcement_request_id: str,
        consumed_cents: int,
    ) -> dict[str, Any]:
        with self._lock:
            mandate = self._mandates.get(mandate_id)
            if mandate is None:
                return {"status": "not_found"}
            prior = self._consumption_ids.get(enforcement_request_id)
            if prior is not None:
                if prior != (mandate_id, consumed_cents):
                    return {"status": "idempotency_conflict"}
                budget = mandate.get("budget_state", {})
                return {
                    "status": "duplicate",
                    "remaining_cents": budget.get("remaining_cents", 0),
                    "budget_exceeded": mandate.get("status") == "BUDGET_EXCEEDED",
                }
            if mandate.get("status") != "ACTIVE":
                return {"status": "inactive"}
            budget = mandate.setdefault("budget_state", {})
            remaining = budget.get("remaining_cents", 0)
            reserved = budget.get("reserved_for_delegations_cents", 0)
            available = max(0, remaining - reserved)
            if consumed_cents > available:
                return {"status": "insufficient_budget", "available_cents": available}

            new_remaining = remaining - consumed_cents
            budget["remaining_cents"] = new_remaining
            budget["consumed_cents"] = budget.get("consumed_cents", 0) + consumed_cents
            budget_exceeded = new_remaining == 0
            if budget_exceeded:
                mandate["status"] = "BUDGET_EXCEEDED"
            self._consumption_ids[enforcement_request_id] = (mandate_id, consumed_cents)
            return {
                "status": "consumed",
                "remaining_cents": new_remaining,
                "budget_exceeded": budget_exceeded,
            }

    def update_ttl(self, mandate_id: str, new_ttl_seconds: int, new_expires_at: str) -> dict[str, Any] | None:
        m = self._mandates.get(mandate_id)
        if not m:
            return None
        m["ttl_seconds"] = new_ttl_seconds
        m["expires_at"] = new_expires_at
        return copy.deepcopy(m)

    def store_audit_record(self, record: dict[str, Any]) -> None:
        self._audit_records.append(copy.deepcopy(record))

    def get_audit_trail(self, mandate_id: str) -> list[dict[str, Any]]:
        return [
            copy.deepcopy(r)
            for r in self._audit_records
            if r.get("mandate_id") == mandate_id
        ]

    def find_active_mandate(self, agent_id: str, project_id: str) -> dict[str, Any] | None:
        for m in self._mandates.values():
            if (
                m.get("status") == "ACTIVE"
                and m.get("parties", {}).get("subject") == agent_id
                and m.get("parties", {}).get("project_id") == project_id
            ):
                return copy.deepcopy(m)
        return None

    def get_children(self, parent_mandate_id: str) -> list[dict[str, Any]]:
        children = []
        for d in self._delegations.values():
            if d.get("parent_mandate_id") == parent_mandate_id:
                child = self._mandates.get(d.get("child_mandate_id", ""))
                if child:
                    children.append(copy.deepcopy(child))
        return children

    def check_consumption_idempotency(self, enforcement_request_id: str) -> bool:
        return enforcement_request_id in self._consumption_ids

    def record_consumption(self, mandate_id: str, enforcement_request_id: str, consumed_cents: int) -> None:
        result = self.consume_budget_atomic(mandate_id, enforcement_request_id, consumed_cents)
        if result["status"] not in {"consumed", "duplicate"}:
            raise ValueError(f"Budget consumption could not be recorded: {result['status']}")

    def update_reservation(self, mandate_id: str, reserved_cents: int) -> dict[str, Any] | None:
        m = self._mandates.get(mandate_id)
        if not m:
            return None
        budget = m.setdefault("budget_state", {})
        budget["reserved_for_delegations_cents"] = reserved_cents
        return copy.deepcopy(m)

    def store_delegation(self, parent_id: str, child_id: str, delegation_info: dict[str, Any]) -> None:
        key = f"{parent_id}:{child_id}"
        self._delegations[key] = {
            "parent_mandate_id": parent_id,
            "child_mandate_id": child_id,
            **delegation_info,
        }

    def create_delegation_atomic(
        self,
        parent_id: str,
        child_mandate: dict[str, Any],
        delegation_info: dict[str, Any],
        budget_cents: int,
    ) -> dict[str, Any]:
        with self._lock:
            child_id = child_mandate["mandate_id"]
            parent = self._mandates.get(parent_id)
            existing = self._mandates.get(child_id)
            delegation_key = f"{parent_id}:{child_id}"
            existing_info = self._delegations.get(delegation_key)
            if existing is not None:
                expected_keys = (
                    "parent_mandate_id",
                    "delegate_agent_id",
                    "scope_restriction",
                    "budget_cents",
                    "ttl_seconds",
                    "delegated_by",
                )
                if existing_info and all(
                    existing_info.get(key) == delegation_info.get(key)
                    for key in expected_keys
                ):
                    return {
                        "status": "duplicate",
                        "mandate": copy.deepcopy(existing),
                        "delegation_info": copy.deepcopy(existing_info),
                        "parent_budget": copy.deepcopy(
                            parent.get("budget_state", {}) if parent else {}
                        ),
                    }
                return {"status": "idempotency_conflict"}
            if parent is None:
                return {"status": "not_found"}
            if parent.get("status") != "ACTIVE":
                return {"status": "inactive"}

            parent_budget = parent.setdefault("budget_state", {})
            remaining = parent_budget.get("remaining_cents", 0)
            reserved = parent_budget.get("reserved_for_delegations_cents", 0)
            available = max(0, remaining - reserved)
            if budget_cents > available:
                return {"status": "insufficient_budget", "available_cents": available}

            new_reserved = reserved + budget_cents
            parent_budget["reserved_for_delegations_cents"] = new_reserved
            self._mandates[child_id] = copy.deepcopy(child_mandate)
            self._delegations[delegation_key] = {
                "parent_mandate_id": parent_id,
                "child_mandate_id": child_id,
                **copy.deepcopy(delegation_info),
            }
            return {
                "status": "created",
                "parent_budget": copy.deepcopy(parent_budget),
            }

    def approve_delegation_atomic(
        self,
        mandate_id: str,
        approved_by: str,
        required_approvers: int,
        approved_at: str,
        expires_at: str,
    ) -> dict[str, Any]:
        with self._lock:
            mandate = self._mandates.get(mandate_id)
            if mandate is None:
                return {"status": "not_found"}
            approvals = list(mandate.get("_approvals", []))
            if approved_by in {item.get("approved_by") for item in approvals}:
                return {
                    "status": "duplicate",
                    "mandate": copy.deepcopy(mandate),
                    "approvals": copy.deepcopy(approvals),
                }
            if mandate.get("status") != "PENDING_APPROVAL":
                return {"status": "not_pending"}
            approvals.append({"approved_by": approved_by, "approved_at": approved_at})
            mandate["_approvals"] = approvals
            if len(approvals) >= required_approvers:
                mandate["status"] = "ACTIVE"
                mandate["activated_at"] = approved_at
                mandate["expires_at"] = expires_at
                return {
                    "status": "approved",
                    "mandate": copy.deepcopy(mandate),
                    "approvals": copy.deepcopy(approvals),
                }
            return {
                "status": "pending",
                "mandate": copy.deepcopy(mandate),
                "approvals": copy.deepcopy(approvals),
            }

    def reject_delegation_atomic(
        self,
        mandate_id: str,
        rejected_by: str,
        reason: str,
    ) -> dict[str, Any]:
        with self._lock:
            mandate = self._mandates.get(mandate_id)
            if mandate is None:
                return {"status": "not_found"}
            if mandate.get("status") == "DELETED":
                if (
                    mandate.get("_rejected_by") == rejected_by
                    and mandate.get("_rejection_reason", "") == reason
                ):
                    return {"status": "duplicate"}
                return {"status": "not_pending"}
            if mandate.get("status") != "PENDING_APPROVAL":
                return {"status": "not_pending"}
            parent_id = mandate.get("parent_mandate_id")
            parent = self._mandates.get(parent_id) if parent_id else None
            if parent:
                parent_budget = parent.setdefault("budget_state", {})
                child_budget = mandate.get("budget_state", {}).get("total_cents", 0)
                parent_budget["reserved_for_delegations_cents"] = max(
                    0,
                    parent_budget.get("reserved_for_delegations_cents", 0)
                    - child_budget,
                )
            mandate["status"] = "DELETED"
            mandate["_rejected_by"] = rejected_by
            mandate["_rejection_reason"] = reason
            return {"status": "rejected"}

    def get_delegation_chain(self, mandate_id: str) -> list[dict[str, Any]]:
        chain: list[dict[str, Any]] = []
        current_id = mandate_id

        visited = set()
        while current_id and current_id not in visited:
            visited.add(current_id)
            found_parent = False
            for d in self._delegations.values():
                if d.get("child_mandate_id") == current_id:
                    chain.insert(0, copy.deepcopy(d))
                    current_id = d.get("parent_mandate_id", "")
                    found_parent = True
                    break
            if not found_parent:
                break

        return chain

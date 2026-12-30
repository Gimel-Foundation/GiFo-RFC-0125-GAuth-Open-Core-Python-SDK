"""Validation tests for the typed FastAPI request bodies."""

import pytest
from pydantic import ValidationError

from gauth_core.schema.http_requests import (
    BatchEnforcementBody,
    BudgetConsumptionBody,
    BudgetIncreaseBody,
    DelegationBody,
    MandateActivationBody,
)


def test_activation_body_does_not_accept_caller_controlled_actor_identity():
    body = MandateActivationBody.model_validate({"activated_by": "forged-admin"})

    assert not hasattr(body, "activated_by")


def test_budget_consumption_rejects_non_positive_amount():
    with pytest.raises(ValidationError):
        BudgetConsumptionBody.model_validate({
            "enforcement_request_id": "req-1",
            "consumed_cents": 0,
            "action_verb": "file.read",
            "resource": "README.md",
        })


def test_batch_enforcement_rejects_malformed_item():
    with pytest.raises(ValidationError):
        BatchEnforcementBody.model_validate({"requests": [{"request_id": "req-1"}]})


def test_delegation_requires_an_idempotency_key():
    payload = {
        "parent_mandate_id": "parent-1",
        "delegate_agent_id": "agent-2",
        "budget_cents": 100,
        "ttl_seconds": 300,
    }
    with pytest.raises(ValidationError):
        DelegationBody.model_validate(payload)

    body = DelegationBody.model_validate({**payload, "idempotency_key": "delegation-1"})
    assert body.idempotency_key == "delegation-1"


def test_budget_increase_requires_an_idempotency_key():
    with pytest.raises(ValidationError):
        BudgetIncreaseBody.model_validate({"additional_cents": 500})

    body = BudgetIncreaseBody.model_validate(
        {"additional_cents": 500, "idempotency_key": "increase-1"}
    )
    assert body.idempotency_key == "increase-1"

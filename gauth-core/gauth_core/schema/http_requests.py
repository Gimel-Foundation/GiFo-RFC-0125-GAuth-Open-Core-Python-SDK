"""Typed request bodies for the FastAPI HTTP binding."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from gauth_core.schema.pep import EnforcementRequest
from gauth_core.schema.poa import MandateRequirements, MandateScope


class MandateActivationBody(BaseModel):
    pass


class MandateRevocationBody(BaseModel):
    reason: str = Field(min_length=1)


class MandateSuspensionBody(BaseModel):
    reason: str = Field(min_length=1)


class MandateResumptionBody(BaseModel):
    reason: str = ""


class BudgetIncreaseBody(BaseModel):
    idempotency_key: str = Field(min_length=1, max_length=128)
    additional_cents: int = Field(gt=0)


class BudgetConsumptionBody(BaseModel):
    enforcement_request_id: str = Field(min_length=1)
    consumed_cents: int = Field(gt=0)
    action_verb: str = Field(min_length=1)
    resource: str = Field(min_length=1)


class TTLExtensionBody(BaseModel):
    additional_seconds: int = Field(gt=0)


class DelegationBody(BaseModel):
    idempotency_key: str = Field(min_length=1, max_length=128)
    parent_mandate_id: str = Field(min_length=1)
    delegate_agent_id: str = Field(min_length=1)
    scope_restriction: dict[str, Any] = Field(default_factory=dict)
    budget_cents: int = Field(ge=0)
    ttl_seconds: int = Field(ge=60)


class MandateCreationParties(BaseModel):
    subject: str = Field(min_length=1)
    customer_id: str = Field(min_length=1)
    project_id: str = Field(min_length=1)
    approval_chain: list[str] = Field(default_factory=list)


class MandateCreationBody(BaseModel):
    parties: MandateCreationParties
    scope: MandateScope
    requirements: MandateRequirements


class BatchEnforcementBody(BaseModel):
    requests: list[EnforcementRequest] = Field(default_factory=list, max_length=1_000)


class CredentialOfferBody(BaseModel):
    mandate_id: str = Field(min_length=1)
    credential_type: str = "GAuthPoACredential"


class TokenRequestBody(BaseModel):
    pre_authorized_code: str = Field(min_length=1)


class CredentialRequestBody(BaseModel):
    access_token: str = ""
    c_nonce: str = ""
    credential_type: str = ""
    proof: dict[str, Any] | None = None
    proofs: dict[str, list[str]] | None = None


class PresentationRequestBody(BaseModel):
    credential_types: list[str] | None = None
    purpose: str = "GAuth PoA verification"


class PresentationResponseBody(BaseModel):
    vp_token: Any
    presentation_submission: dict[str, Any] | None = None


class PrivacySubjectBody(BaseModel):
    subject_id: str = Field(min_length=1, max_length=256)


class PrivacyDeletionBody(PrivacySubjectBody):
    idempotency_key: str = Field(min_length=1, max_length=128)

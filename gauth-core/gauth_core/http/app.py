"""FastAPI application factory — creates mountable ASGI app with all GAuth routes."""

from __future__ import annotations

import asyncio
import inspect
import logging
import secrets
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

try:
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.encoders import jsonable_encoder
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False

from gauth_core.adapters.registry import AdapterRegistry
from gauth_core.http.security import AuditEvent, AuditSink, AuthenticatedPrincipal
from gauth_core.http.limits import (
    InMemoryRateLimiter,
    RateLimiter,
    RequestProtectionMiddleware,
)
from gauth_core.privacy import PrivacyDataStore, PrivacyRequestError, PrivacyService
from gauth_core.mgmt.service import MandateManagementService, ManagementError
from gauth_core.pep.engine import PEPEngine
from gauth_core.pep.policy import ActionPolicy
from gauth_core import __version__
from gauth_core.schema.enums import ERROR_CODE_HTTP_STATUS, ManagementErrorCode
from gauth_core.schema.http_requests import (
    BatchEnforcementBody,
    BudgetConsumptionBody,
    BudgetIncreaseBody,
    CredentialOfferBody,
    CredentialRequestBody,
    DelegationBody,
    MandateCreationBody,
    MandateActivationBody,
    MandateResumptionBody,
    MandateRevocationBody,
    MandateSuspensionBody,
    PresentationRequestBody,
    PresentationResponseBody,
    PrivacyDeletionBody,
    PrivacySubjectBody,
    TTLExtensionBody,
    TokenRequestBody,
)
from gauth_core.schema.pep import EnforcementRequest
from gauth_core.storage.base import MandateRepository
from gauth_core.storage.memory import InMemoryMandateRepository
from gauth_core.vc.openid import (
    CredentialMandateError,
    OpenID4VCIssuer,
    OpenID4VPVerifier,
    TrustedIssuerRegistry,
)
from gauth_core.vc.revocation import StatusListFetcher
from gauth_core.vc.key_provider import SigningKeyProvider
from gauth_core.vc.session_store import InMemorySessionStore, SessionStore
from gauth_core.vc.status_list import BitstringStatusList

_LOGGER = logging.getLogger("gauth_core.http")
DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576
DEFAULT_MAX_BATCH_ENFORCEMENT_REQUESTS = 100
DEFAULT_MAX_REQUESTS_PER_WINDOW = 60
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60


def create_app(
    repository: MandateRepository | None = None,
    adapter_registry: AdapterRegistry | None = None,
    signing_key: Any | None = None,
    signing_key_provider: SigningKeyProvider | None = None,
    issuer_url: str = "https://gauth.gimel.foundation",
    status_list: BitstringStatusList | None = None,
    *,
    api_authorizer: Callable[[Any, str], AuthenticatedPrincipal | None] | None = None,
    audit_sink: AuditSink | None = None,
    trusted_issuers: TrustedIssuerRegistry | Mapping[str, Any] | None = None,
    trusted_presenters: Mapping[str, Any] | None = None,
    stateless_actions: set[str] | frozenset[str] | None = None,
    action_policies: Mapping[str, ActionPolicy | Mapping[str, Any]] | None = None,
    status_list_hosts_by_issuer: Mapping[str, set[str] | frozenset[str]] | None = None,
    status_list_fetcher: StatusListFetcher | None = None,
    status_list_max_age_seconds: int = 300,
    status_list_cache_ttl_seconds: int = 30,
    require_revocation_status: bool = True,
    status_list_credential_url: str = "",
    status_index_allocator: Callable[[str, str], int] | None = None,
    enable_sd_jwt: bool = False,
    sd_jwt_redacted_claims: tuple[str, ...] | list[str] | None = None,
    session_store: SessionStore | None = None,
    rate_limiter: RateLimiter | None = None,
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
    max_batch_enforcement_requests: int = DEFAULT_MAX_BATCH_ENFORCEMENT_REQUESTS,
    max_requests_per_window: int = DEFAULT_MAX_REQUESTS_PER_WINDOW,
    rate_limit_window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
    privacy_store: PrivacyDataStore | None = None,
    production_mode: bool = True,
) -> Any:
    if not HAS_FASTAPI:
        raise ImportError(
            "FastAPI is required for the HTTP binding. "
            "Install with: pip install gauth-core[http]"
        )

    repo = repository or InMemoryMandateRepository()
    protocol_store = session_store or InMemorySessionStore()
    configured_rate_limiter = (
        rate_limiter if rate_limiter is not None else InMemoryRateLimiter()
    )
    _validate_request_limits(
        max_request_body_bytes=max_request_body_bytes,
        max_batch_enforcement_requests=max_batch_enforcement_requests,
        max_requests_per_window=max_requests_per_window,
        rate_limit_window_seconds=rate_limit_window_seconds,
    )
    if production_mode and not getattr(repo, "durable", False):
        raise ValueError(
            "Production GAuth requires a durable shared mandate repository"
        )
    if production_mode and not getattr(repo, "production_ready", False):
        raise ValueError(
            "Production GAuth requires a PostgreSQL-backed mandate repository"
        )
    if production_mode and not protocol_store.durable:
        raise ValueError(
            "Production GAuth requires a durable shared protocol session_store"
        )
    if production_mode and not protocol_store.production_ready:
        raise ValueError(
            "Production GAuth requires a PostgreSQL-backed protocol session_store"
        )
    if production_mode and not getattr(configured_rate_limiter, "production_ready", False):
        raise ValueError(
            "Production GAuth requires a shared production-ready rate_limiter"
        )
    mgmt_service = MandateManagementService(repo)
    pep_engine = PEPEngine(
        repository=repo,
        adapter_registry=adapter_registry,
        trusted_issuers=trusted_issuers,
        stateless_actions=stateless_actions,
        action_policies=action_policies,
    )
    vci_issuer = OpenID4VCIssuer(
        signing_key=signing_key,
        signing_key_provider=signing_key_provider,
        issuer_url=issuer_url,
        mandate_loader=repo.get,
        status_list_credential_url=status_list_credential_url,
        status_index_allocator=status_index_allocator,
        require_status_list=require_revocation_status,
        enable_sd_jwt=enable_sd_jwt,
        sd_jwt_redacted_claims=sd_jwt_redacted_claims,
        session_store=protocol_store,
        production_mode=production_mode,
    )
    vp_verifier = OpenID4VPVerifier(
        status_list=status_list,
        trusted_issuers=trusted_issuers,
        trusted_presenters=trusted_presenters,
        status_list_hosts_by_issuer=status_list_hosts_by_issuer,
        status_list_fetcher=status_list_fetcher,
        status_list_max_age_seconds=status_list_max_age_seconds,
        status_list_cache_ttl_seconds=status_list_cache_ttl_seconds,
        require_revocation_status=require_revocation_status,
        session_store=protocol_store,
        production_mode=production_mode,
    )
    vp_verifier.register_trusted_issuer(vci_issuer.issuer_did, vci_issuer.verification_key)

    app = FastAPI(
        title="GAuth Open Core",
        description="GAuth Protocol Suite — Management API & PEP (RFCs 0116, 0117, 0118)",
        version=__version__,
    )
    app.state.gauth_vci_issuer = vci_issuer
    app.state.gauth_vp_verifier = vp_verifier
    app.state.gauth_session_store = protocol_store
    app.state.gauth_rate_limiter = configured_rate_limiter
    app.state.gauth_privacy_service = (
        PrivacyService(privacy_store) if privacy_store is not None else None
    )
    app.add_middleware(
        RequestProtectionMiddleware,
        max_request_body_bytes=max_request_body_bytes,
        rate_limiter=configured_rate_limiter,
        max_requests_per_window=max_requests_per_window,
        rate_limit_window_seconds=rate_limit_window_seconds,
    )

    @app.middleware("http")
    async def require_api_authorization(request: Request, call_next: Callable[..., Any]) -> Any:
        permission = _required_api_permission(request.method, request.url.path)
        if permission is None:
            return await call_next(request)
        if api_authorizer is None or audit_sink is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "API authorization and protected audit storage must be configured"},
            )
        request_id = _request_id_for(request)
        request.state.gauth_request_id = request_id

        def response_with_request_id(status_code: int, detail: str) -> JSONResponse:
            response = JSONResponse(status_code=status_code, content={"detail": detail})
            response.headers["X-GAuth-Request-ID"] = request_id
            return response

        async def write_event(actor_id: str | None, decision: str) -> bool:
            try:
                result = audit_sink(
                    AuditEvent(
                        request_id=request_id,
                        occurred_at=datetime.now(timezone.utc).isoformat(),
                        actor_id=actor_id,
                        permission=permission,
                        method=request.method,
                        path=request.url.path,
                        decision=decision,
                    )
                )
                if inspect.isawaitable(result):
                    result = await result
                return result is not False
            except Exception:
                return False

        try:
            principal = api_authorizer(request, permission)
            if inspect.isawaitable(principal):
                principal = await principal
        except Exception:
            await write_event(None, "authorization_unavailable")
            return response_with_request_id(503, "API authorization could not be completed")
        if principal is None or principal is False:
            if not await write_event(None, "denied"):
                return response_with_request_id(503, "Audit storage is unavailable")
            return response_with_request_id(403, "Forbidden")
        if not isinstance(principal, AuthenticatedPrincipal):
            await write_event(None, "invalid_authorizer_response")
            return response_with_request_id(
                503,
                "Authorization integration must return a verified principal",
            )
        request.state.gauth_principal = principal
        if not await write_event(principal.subject, "authorized"):
            return response_with_request_id(503, "Audit storage is unavailable")
        response = await call_next(request)
        response.headers["X-GAuth-Request-ID"] = request_id
        return response

    def actor(request: Request) -> str:
        principal = getattr(request.state, "gauth_principal", None)
        if not isinstance(principal, AuthenticatedPrincipal):
            raise HTTPException(status_code=503, detail="Verified caller identity is unavailable")
        return principal.subject

    @app.exception_handler(ManagementError)
    async def management_error_handler(request: Request, exc: ManagementError) -> JSONResponse:
        status_code = ERROR_CODE_HTTP_STATUS.get(exc.code, 500)
        request_id = _request_id_for(request)
        return JSONResponse(
            status_code=status_code,
            content={
                "error_code": exc.code.value,
                "message": exc.message,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "details": exc.details,
                "request_id": request_id,
            },
            headers={"X-GAuth-Request-ID": request_id},
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_error_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        request_id = _request_id_for(request)
        safe_errors = [
            {
                "location": [str(part) for part in error.get("loc", ())],
                "code": str(error.get("type", "invalid_request")),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Request validation failed",
                "errors": safe_errors,
                "request_id": request_id,
            },
            headers={"X-GAuth-Request-ID": request_id},
        )

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = _request_id_for(request)
        _LOGGER.error(
            "Unhandled GAuth API error; request_id=%s exception_type=%s",
            request_id,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=500,
            content={
                "detail": "Internal server error",
                "request_id": request_id,
            },
            headers={"X-GAuth-Request-ID": request_id},
        )

    @app.post("/gauth/mgmt/v1/mandates")
    async def create_mandate(body: MandateCreationBody, request: Request) -> JSONResponse:
        mandate_data = body.model_dump(mode="json")
        mandate_data["parties"]["issued_by"] = actor(request)
        result = mgmt_service.create_mandate(mandate_data)
        return JSONResponse(status_code=201, content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/activate")
    async def activate_mandate(mandate_id: str, body: MandateActivationBody, request: Request) -> JSONResponse:
        result = mgmt_service.activate_mandate(mandate_id, actor(request))
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/revoke")
    async def revoke_mandate(mandate_id: str, body: MandateRevocationBody, request: Request) -> JSONResponse:
        result = mgmt_service.revoke_mandate(mandate_id, actor(request), body.reason)
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/suspend")
    async def suspend_mandate(mandate_id: str, body: MandateSuspensionBody, request: Request) -> JSONResponse:
        result = mgmt_service.suspend_mandate(mandate_id, actor(request), body.reason)
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/resume")
    async def resume_mandate(mandate_id: str, body: MandateResumptionBody, request: Request) -> JSONResponse:
        result = mgmt_service.resume_mandate(mandate_id, actor(request), body.reason)
        return JSONResponse(content=result)

    @app.delete("/gauth/mgmt/v1/mandates/{mandate_id}")
    async def delete_mandate(mandate_id: str, request: Request) -> JSONResponse:
        result = mgmt_service.delete_draft(mandate_id, actor(request))
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/mandates/{mandate_id}")
    async def get_mandate(mandate_id: str) -> JSONResponse:
        result = mgmt_service.get_mandate(mandate_id)
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/mandates")
    async def list_mandates(
        status: str | None = None,
        agent_id: str | None = None,
        project_id: str | None = None,
        governance_profile: str | None = None,
        cursor: str | None = None,
        limit: int = 20,
    ) -> JSONResponse:
        result = mgmt_service.list_mandates(
            status=status, agent_id=agent_id, project_id=project_id,
            governance_profile=governance_profile, cursor=cursor, limit=limit,
        )
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/mandates/{mandate_id}/history")
    async def get_history(mandate_id: str) -> JSONResponse:
        result = mgmt_service.get_history(mandate_id)
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/budget/increase")
    async def increase_budget(mandate_id: str, body: BudgetIncreaseBody, request: Request) -> JSONResponse:
        result = mgmt_service.increase_budget(
            mandate_id,
            body.additional_cents,
            actor(request),
            body.idempotency_key,
        )
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/budget/consume")
    async def consume_budget(mandate_id: str, body: BudgetConsumptionBody, request: Request) -> JSONResponse:
        result = mgmt_service.consume_budget(
            mandate_id,
            body.enforcement_request_id,
            body.consumed_cents,
            body.action_verb,
            body.resource,
            performed_by=actor(request),
        )
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/mandates/{mandate_id}/budget")
    async def get_budget(mandate_id: str) -> JSONResponse:
        result = mgmt_service.get_budget_state(mandate_id)
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/mandates/{mandate_id}/ttl/extend")
    async def extend_ttl(mandate_id: str, body: TTLExtensionBody, request: Request) -> JSONResponse:
        result = mgmt_service.extend_ttl(
            mandate_id, body.additional_seconds, actor(request),
        )
        return JSONResponse(content=result)

    @app.post("/gauth/mgmt/v1/delegations")
    async def create_delegation(body: DelegationBody, request: Request) -> JSONResponse:
        result = mgmt_service.create_delegation(
            body.parent_mandate_id,
            body.delegate_agent_id,
            body.scope_restriction,
            body.budget_cents,
            body.ttl_seconds,
            actor(request),
            body.idempotency_key,
        )
        return JSONResponse(
            status_code=200 if result.get("idempotent_replay") else 201,
            content=result,
        )

    @app.get("/gauth/mgmt/v1/mandates/{mandate_id}/delegation-chain")
    async def get_delegation_chain(mandate_id: str) -> JSONResponse:
        result = mgmt_service.get_delegation_chain(mandate_id)
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/mandates/{mandate_id}/poa-map")
    async def get_poa_map(mandate_id: str) -> JSONResponse:
        result = mgmt_service.generate_poa_map(mandate_id)
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/profiles")
    async def list_profiles() -> JSONResponse:
        result = mgmt_service.get_profiles()
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/profiles/{profile_name}/ceilings")
    async def get_ceilings(profile_name: str) -> JSONResponse:
        result = mgmt_service.get_profile_ceilings(profile_name)
        return JSONResponse(content=result)

    @app.get("/gauth/mgmt/v1/health")
    async def mgmt_health() -> JSONResponse:
        return JSONResponse(content={
            "status": "ok",
            "mgmt_version": "1.1.0",
            "interface_version": "1.1",
            "supported_schema_version": "0116.2.2",
            "features": {
                "suspension": True,
                "ttl_extension": True,
                "budget_consumption_reporting": True,
            },
        })

    @app.post("/gauth/privacy/v1/subject-data/export")
    async def export_subject_data(
        body: PrivacySubjectBody,
        request: Request,
    ) -> JSONResponse:
        if app.state.gauth_privacy_service is None:
            raise HTTPException(
                status_code=503,
                detail="Privacy data service is not configured",
            )
        try:
            requested_by = actor(request)
            result = await asyncio.to_thread(
                app.state.gauth_privacy_service.export_subject,
                body.subject_id,
                requested_by=requested_by,
            )
        except PrivacyRequestError:
            raise HTTPException(status_code=422, detail="Invalid subject identifier")
        except Exception:
            raise HTTPException(
                status_code=503,
                detail="Privacy data service is unavailable",
            )
        return JSONResponse(content=jsonable_encoder(result))

    @app.delete("/gauth/privacy/v1/subject-data")
    async def delete_subject_data(
        body: PrivacyDeletionBody,
        request: Request,
    ) -> JSONResponse:
        if app.state.gauth_privacy_service is None:
            raise HTTPException(
                status_code=503,
                detail="Privacy data service is not configured",
            )
        request_id = _request_id_for(request)
        try:
            requested_by = actor(request)
            result = await asyncio.to_thread(
                app.state.gauth_privacy_service.delete_subject,
                body.subject_id,
                requested_by=requested_by,
                idempotency_key=body.idempotency_key,
                request_id=request_id,
            )
        except PrivacyRequestError:
            raise HTTPException(status_code=422, detail="Invalid subject identifier")
        except Exception:
            raise HTTPException(
                status_code=503,
                detail="Privacy data service is unavailable",
            )
        return JSONResponse(
            content=jsonable_encoder(result),
            headers={"X-GAuth-Request-ID": request_id},
        )

    @app.post("/gauth/pep/v1/enforce")
    async def pep_enforce(body: EnforcementRequest, request: Request) -> JSONResponse:
        # Keep the signed JSON representation intact. Pydantic normalizes
        # datetimes (for example, +00:00 to Z), which would change signed bytes.
        result = pep_engine.enforce_action(request=await request.json())
        response = JSONResponse(content=result)
        response.headers["X-PEP-Interface-Version"] = "1.1"
        return response

    @app.post("/gauth/pep/v1/batch-enforce")
    async def pep_batch_enforce(body: BatchEnforcementBody, request: Request) -> JSONResponse:
        # Preserve signed JSON values exactly as received; Pydantic may
        # normalize timestamps when serializing the validated model.
        raw_body = await request.json()
        requests = raw_body.get("requests", [])
        if len(requests) > max_batch_enforcement_requests:
            request_id = _request_id_for(request)
            return JSONResponse(
                status_code=413,
                content={
                    "detail": "Batch exceeds the configured request limit",
                    "request_id": request_id,
                },
                headers={"X-GAuth-Request-ID": request_id},
            )
        results = pep_engine.batch_enforce(requests)
        response = JSONResponse(content={"results": results})
        response.headers["X-PEP-Interface-Version"] = "1.1"
        return response

    @app.get("/gauth/pep/v1/policy")
    async def pep_policy() -> JSONResponse:
        result = pep_engine.get_enforcement_policy()
        response = JSONResponse(content=result)
        response.headers["X-PEP-Interface-Version"] = "1.1"
        return response

    @app.get("/gauth/pep/v1/health")
    async def pep_health() -> JSONResponse:
        result = pep_engine.health()
        response = JSONResponse(content=result)
        response.headers["X-PEP-Interface-Version"] = "1.1"
        return response

    @app.get("/gauth/.well-known/openid-credential-issuer")
    async def vci_issuer_metadata() -> JSONResponse:
        return JSONResponse(content=vci_issuer.get_issuer_metadata())

    @app.post("/gauth/vci/v1/offers")
    async def vci_create_offer(body: CredentialOfferBody, request: Request) -> JSONResponse:
        if api_authorizer is None:
            raise HTTPException(status_code=503, detail="Issuer authorization is not configured")
        try:
            issuer_principal = api_authorizer(request, f"credentials:issue:{body.mandate_id}")
            if inspect.isawaitable(issuer_principal):
                issuer_principal = await issuer_principal
        except Exception:
            raise HTTPException(status_code=503, detail="Issuer authorization could not be completed")
        principal_id = actor(request)
        if issuer_principal is None or issuer_principal is False:
            try:
                result = audit_sink(
                    AuditEvent(
                        request_id=request.state.gauth_request_id,
                        occurred_at=datetime.now(timezone.utc).isoformat(),
                        actor_id=principal_id,
                        permission=f"credentials:issue:{body.mandate_id}",
                        method=request.method,
                        path=request.url.path,
                        decision="denied",
                    )
                )
                if inspect.isawaitable(result):
                    result = await result
                if result is False:
                    raise RuntimeError("Audit sink rejected the event")
            except Exception:
                raise HTTPException(status_code=503, detail="Audit storage is unavailable")
            raise HTTPException(status_code=403, detail="Issuer is not authorized for this mandate")
        if not isinstance(issuer_principal, AuthenticatedPrincipal):
            raise HTTPException(status_code=503, detail="Authorization integration must return a verified principal")
        if issuer_principal.subject != principal_id:
            raise HTTPException(status_code=403, detail="Issuer authorization identity changed")
        try:
            result = audit_sink(
                AuditEvent(
                    request_id=request.state.gauth_request_id,
                    occurred_at=datetime.now(timezone.utc).isoformat(),
                    actor_id=principal_id,
                    permission=f"credentials:issue:{body.mandate_id}",
                    method=request.method,
                    path=request.url.path,
                    decision="authorized",
                )
            )
            if inspect.isawaitable(result):
                await result
            if result is False:
                raise RuntimeError("Audit sink rejected the event")
        except Exception:
            raise HTTPException(status_code=503, detail="Audit storage is unavailable")

        try:
            result = vci_issuer.create_credential_offer(
                mandate_id=body.mandate_id,
                credential_type=body.credential_type,
            )
        except CredentialMandateError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
        return JSONResponse(status_code=201, content=result)

    @app.post("/gauth/vci/v1/token")
    async def vci_token(body: TokenRequestBody) -> JSONResponse:
        result = vci_issuer.token_endpoint(body.pre_authorized_code)
        if "error" in result:
            return JSONResponse(status_code=400, content=result)
        return JSONResponse(content=result)

    @app.post("/gauth/vci/v1/nonce")
    async def vci_nonce() -> JSONResponse:
        return JSONResponse(content=vci_issuer.nonce_endpoint())

    @app.post("/gauth/vci/v1/credentials")
    async def vci_credential(request: Request, body: CredentialRequestBody) -> JSONResponse:
        auth_header = request.headers.get("authorization", "")
        access_token = ""
        if auth_header.startswith("Bearer "):
            access_token = auth_header[7:]
        elif body.access_token:
            access_token = body.access_token
        result = vci_issuer.credential_endpoint(
            access_token=access_token,
            c_nonce=body.c_nonce,
            credential_type=body.credential_type,
            proof=body.proof,
            proofs=body.proofs,
        )
        if "error" in result:
            status_code = 503 if result["error"] == "temporarily_unavailable" else 400
            return JSONResponse(status_code=status_code, content=result)
        return JSONResponse(content=result)

    @app.post("/gauth/vp/v1/presentation-requests")
    async def vp_create_request(body: PresentationRequestBody) -> JSONResponse:
        result = vp_verifier.create_presentation_request(
            credential_types=body.credential_types,
            purpose=body.purpose,
        )
        return JSONResponse(status_code=201, content=result)

    @app.post("/gauth/vp/v1/presentation-requests/{session_id}/response")
    async def vp_submit_presentation(session_id: str, body: PresentationResponseBody) -> JSONResponse:
        result = vp_verifier.submit_presentation(
            session_id=session_id,
            vp_token=body.vp_token,
            presentation_submission=body.presentation_submission,
        )
        status_code = 200 if result.get("verified") else 400
        return JSONResponse(status_code=status_code, content=result)

    @app.get("/gauth/vp/v1/presentation-requests/{session_id}")
    async def vp_session_status(session_id: str) -> JSONResponse:
        result = vp_verifier.get_session_status(session_id)
        if "error" in result:
            return JSONResponse(status_code=404, content=result)
        return JSONResponse(content=result)

    return app


def _request_id_for(request: Any) -> str:
    request_id = getattr(getattr(request, "state", None), "gauth_request_id", None)
    if not isinstance(request_id, str) or not request_id:
        request_id = secrets.token_urlsafe(18)
        request.state.gauth_request_id = request_id
    return request_id


def _validate_request_limits(
    *,
    max_request_body_bytes: int,
    max_batch_enforcement_requests: int,
    max_requests_per_window: int,
    rate_limit_window_seconds: int,
) -> None:
    values = {
        "max_request_body_bytes": (max_request_body_bytes, 16 * 1024 * 1024),
        "max_batch_enforcement_requests": (max_batch_enforcement_requests, 1_000),
        "max_requests_per_window": (max_requests_per_window, 100_000),
        "rate_limit_window_seconds": (rate_limit_window_seconds, 86_400),
    }
    for name, (value, maximum) in values.items():
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
            raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def _required_api_permission(method: str, path: str) -> str | None:
    """Return a company permission name for sensitive routes; protocol endpoints use their own proofs."""
    if path.startswith("/gauth/mgmt/v1/"):
        if method == "GET" and path == "/gauth/mgmt/v1/health":
            return None
        return "mandates:read" if method == "GET" else "mandates:write"

    if path.startswith("/gauth/pep/v1/"):
        if method == "GET" and path == "/gauth/pep/v1/health":
            return None
        if method == "GET" and path == "/gauth/pep/v1/policy":
            return "pep:read"
        if method == "POST" and path in {
            "/gauth/pep/v1/enforce",
            "/gauth/pep/v1/batch-enforce",
        }:
            return "pep:enforce"
        return None

    if method == "POST" and path == "/gauth/vci/v1/offers":
        return "credentials:issue"

    if path == "/gauth/privacy/v1/subject-data/export" and method == "POST":
        return "privacy:export"
    if path == "/gauth/privacy/v1/subject-data" and method == "DELETE":
        return "privacy:delete"

    if path.startswith("/gauth/vp/v1/presentation-requests"):
        if method == "POST" and path == "/gauth/vp/v1/presentation-requests":
            return "presentations:create"
        if method == "GET":
            return "presentations:read"

    return None

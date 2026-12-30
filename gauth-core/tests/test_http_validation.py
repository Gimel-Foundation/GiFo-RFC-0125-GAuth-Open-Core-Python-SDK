"""HTTP request bodies are validated before reaching SDK services."""

import pytest
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric import ec

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from gauth_core import __version__
from gauth_core.pep import ActionPolicy
from gauth_core.http import AuthenticatedPrincipal, create_app as _create_app
from gauth_core.storage.memory import InMemoryMandateRepository
from gauth_core.utils.checksums import compute_scope_checksum
from gauth_core.vc.openid import (
    CredentialMandateError,
    OpenID4VCIssuer as _OpenID4VCIssuer,
    OpenID4VPVerifier as _OpenID4VPVerifier,
    SD_JWT_CREDENTIAL_CONFIGURATION_ID,
    create_verifiable_presentation,
)
from gauth_core.vc.sd_jwt import (
    create_openid4vci_proof,
    create_sd_jwt_key_binding_presentation,
)
from gauth_core.vc.serializer import create_data_integrity_proof


def create_app(*args, **kwargs):
    """Use explicit development mode for the test application's ephemeral stores."""
    kwargs.setdefault("production_mode", False)
    return _create_app(*args, **kwargs)


def OpenID4VCIssuer(*args, **kwargs):
    kwargs.setdefault("production_mode", False)
    return _OpenID4VCIssuer(*args, **kwargs)


def OpenID4VPVerifier(*args, **kwargs):
    kwargs.setdefault("production_mode", False)
    return _OpenID4VPVerifier(*args, **kwargs)


@pytest.fixture
def client():
    return TestClient(create_app(api_authorizer=_allow_access, audit_sink=_discard_audit))


def test_production_app_requires_a_durable_mandate_repository():
    with pytest.raises(ValueError, match="durable shared mandate repository"):
        _create_app()


def test_production_app_rejects_memory_protocol_sessions():
    class TestReadyRepository(InMemoryMandateRepository):
        durable = True
        production_ready = True

    with pytest.raises(ValueError, match="durable shared protocol session_store"):
        _create_app(
            repository=TestReadyRepository(),
            signing_key=ec.generate_private_key(ec.SECP256R1()),
        )


def _allow_access(_request, _permission):
    return AuthenticatedPrincipal("test-admin")


def _discard_audit(_event):
    return None


def _valid_mandate():
    return {
        "parties": {
            "subject": "agent_1",
            "customer_id": "customer_1",
            "project_id": "project_1",
            "issued_by": "issuer_1",
        },
        "scope": {
            "governance_profile": "minimal",
            "phase": "build",
        },
        "requirements": {
            "approval_mode": "autonomous",
            "budget": {"total_cents": 5000},
            "ttl_seconds": 3600,
        },
    }


def _stored_mandate(status="ACTIVE"):
    mandate = _valid_mandate()
    mandate.update(
        {
            "mandate_id": "mandate-approved",
            "status": status,
            "activated_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        }
    )
    mandate["scope_checksum"] = compute_scope_checksum(mandate["scope"])
    return mandate


def test_api_version_matches_sdk_package_version(client):
    assert client.app.version == __version__


def test_create_mandate_accepts_validated_request(client):
    response = client.post("/gauth/mgmt/v1/mandates", json=_valid_mandate())

    assert response.status_code == 201
    assert response.json()["status"] == "DRAFT"
    assert response.json()["mandate_id"]


def test_create_mandate_rejects_invalid_request_shape(client):
    response = client.post(
        "/gauth/mgmt/v1/mandates",
        json={"parties": [], "scope": {}, "requirements": {}},
    )

    assert response.status_code == 422


def test_pep_enforce_rejects_missing_required_fields(client):
    response = client.post("/gauth/pep/v1/enforce", json={"request_id": "req-1"})

    assert response.status_code == 422


def test_batch_enforce_rejects_invalid_items(client):
    response = client.post(
        "/gauth/pep/v1/batch-enforce",
        json={"requests": [{"request_id": "req-1"}]},
    )

    assert response.status_code == 422


def test_sensitive_routes_fail_closed_without_company_authorizer():
    client = TestClient(create_app(audit_sink=_discard_audit))

    response = client.post("/gauth/mgmt/v1/mandates", json=_valid_mandate())
    health = client.get("/gauth/mgmt/v1/health")

    assert response.status_code == 503
    assert health.status_code == 200


def test_sensitive_routes_use_company_authorizer():
    observed_permissions = []

    def deny_access(_request, permission):
        observed_permissions.append(permission)
        return None

    client = TestClient(create_app(api_authorizer=deny_access, audit_sink=_discard_audit))
    response = client.get("/gauth/mgmt/v1/mandates")

    assert response.status_code == 403
    assert observed_permissions == ["mandates:read"]


def test_authorizer_errors_fail_closed():
    def unavailable(_request, _permission):
        raise RuntimeError("identity service unavailable")

    client = TestClient(create_app(api_authorizer=unavailable, audit_sink=_discard_audit))
    response = client.post("/gauth/mgmt/v1/mandates", json=_valid_mandate())

    assert response.status_code == 503


def test_authorizer_must_return_a_verified_principal_not_a_boolean():
    repository = InMemoryMandateRepository()
    client = TestClient(
        create_app(
            repository=repository,
            api_authorizer=lambda _request, _permission: True,
            audit_sink=_discard_audit,
        )
    )

    response = client.post("/gauth/mgmt/v1/mandates", json=_valid_mandate())

    assert response.status_code == 503
    assert repository.list_mandates()[2] == 0


def test_audit_sink_is_required_for_sensitive_routes():
    repository = InMemoryMandateRepository()
    client = TestClient(create_app(repository=repository, api_authorizer=_allow_access))

    response = client.post("/gauth/mgmt/v1/mandates", json=_valid_mandate())

    assert response.status_code == 503
    assert repository.list_mandates()[2] == 0


def test_audit_storage_failure_blocks_sensitive_operation():
    repository = InMemoryMandateRepository()

    def unavailable(_event):
        raise RuntimeError("audit storage unavailable")

    client = TestClient(
        create_app(
            repository=repository,
            api_authorizer=_allow_access,
            audit_sink=unavailable,
        )
    )

    response = client.post("/gauth/mgmt/v1/mandates", json=_valid_mandate())

    assert response.status_code == 503
    assert repository.list_mandates()[2] == 0


def test_audit_actor_comes_from_verified_identity_not_request_body():
    repository = InMemoryMandateRepository()
    events = []
    client = TestClient(
        create_app(
            repository=repository,
            api_authorizer=lambda _request, _permission: AuthenticatedPrincipal("verified-user-17"),
            audit_sink=events.append,
        )
    )
    body = _valid_mandate()
    body["parties"]["issued_by"] = "forged-admin"

    response = client.post("/gauth/mgmt/v1/mandates", json=body)

    assert response.status_code == 201
    assert response.json()["audit"]["performed_by"] == "verified-user-17"
    assert events[0].actor_id == "verified-user-17"
    assert events[0].decision == "authorized"
    assert response.headers["X-GAuth-Request-ID"] == events[0].request_id
    assert not hasattr(events[0], "body")


def test_pep_http_verifies_signed_credential_without_rewriting_it():
    issuer = "did:web:issuer.example.test"
    signing_key = ec.generate_private_key(ec.SECP256R1())
    scope = {
        "governance_profile": "minimal",
        "phase": "build",
        "core_verbs": {"file.read": {"allowed": True}},
        "platform_permissions": {},
        "active_modules": [],
        "allowed_paths": ["src/"],
        "denied_paths": [],
        "allowed_sectors": [],
        "allowed_regions": [],
        "allowed_transactions": [],
        "transaction_matrix": {},
        "allowed_decisions": [],
    }
    credential = {
        "mandate_id": "mandate-test",
        "subject": "agent-test",
        "issuer": issuer,
        "governance_profile": "minimal",
        "phase": "build",
        "core_verbs": scope["core_verbs"],
        "platform_permissions": scope["platform_permissions"],
        "allowed_paths": scope["allowed_paths"],
        "denied_paths": scope["denied_paths"],
        "allowed_sectors": scope["allowed_sectors"],
        "allowed_regions": scope["allowed_regions"],
        "allowed_transactions": scope["allowed_transactions"],
        "transaction_matrix": scope["transaction_matrix"],
        "allowed_decisions": scope["allowed_decisions"],
        "active_modules": scope["active_modules"],
        "approval_mode": "autonomous",
        "budget_total_cents": 10000,
        "budget_remaining_cents": 10000,
        "ttl_seconds": 3600,
        "exp": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "nbf": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        "scope": scope,
        "scope_checksum": compute_scope_checksum(scope),
    }
    credential["proof"] = create_data_integrity_proof(
        credential,
        verification_method=f"{issuer}#key-1",
        signing_key=signing_key,
    )
    app = create_app(
        api_authorizer=_allow_access,
        audit_sink=_discard_audit,
        trusted_issuers={issuer: signing_key.public_key()},
        stateless_actions={"file.read"},
        action_policies={"file.read": ActionPolicy(allowed_parameters=frozenset())},
    )
    client = TestClient(app)

    response = client.post(
        "/gauth/pep/v1/enforce",
        json={
            "request_id": "signed-request",
            "credential": credential,
            "action": {"verb": "file.read", "resource": "src/main.py", "parameters": {}},
            "context": {
                "agent_id": "agent-test",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "enforcement_mode": "stateful",
            },
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "PERMIT"
    assert response.json()["audit"]["enforcement_mode"] == "stateless"

    rejected = client.post(
        "/gauth/pep/v1/enforce",
        json={
            "request_id": "request-with-unlisted-field",
            "credential": credential,
            "action": {
                "verb": "file.read",
                "resource": "src/main.py",
                "parameters": {"email": "person@example.test"},
            },
            "context": {
                "agent_id": "agent-test",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        },
    )
    assert rejected.status_code == 200
    assert rejected.json()["decision"] == "DENY"
    assert rejected.json()["violations"][0]["violation_code"] == "ACTION_PARAMETER_NOT_ALLOWED"
    assert "person@example.test" not in rejected.text


def test_credential_offer_requires_a_mandate_id_not_caller_supplied_mandate():
    client = TestClient(create_app(api_authorizer=_allow_access, audit_sink=_discard_audit))

    response = client.post(
        "/gauth/vci/v1/offers",
        json={"mandate": _stored_mandate()},
    )

    assert response.status_code == 422


def test_credential_offer_requires_mandate_specific_issuer_permission():
    permissions = []

    def authorize(_request, permission):
        permissions.append(permission)
        return AuthenticatedPrincipal("test-admin") if permission == "credentials:issue" else None

    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate())
    client = TestClient(
        create_app(repository=repository, api_authorizer=authorize, audit_sink=_discard_audit)
    )

    response = client.post(
        "/gauth/vci/v1/offers",
        json={"mandate_id": "mandate-approved"},
    )

    assert response.status_code == 403
    assert permissions == [
        "credentials:issue",
        "credentials:issue:mandate-approved",
    ]


def test_credential_offer_uses_only_active_mandate_from_repository():
    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate(status="DRAFT"))
    client = TestClient(
        create_app(
            repository=repository,
            api_authorizer=_allow_access,
            audit_sink=_discard_audit,
        )
    )

    response = client.post(
        "/gauth/vci/v1/offers",
        json={"mandate_id": "mandate-approved"},
    )

    assert response.status_code == 409
    assert "active" in response.json()["detail"].lower()


def test_credential_offer_uses_repository_record_after_authorization():
    permissions = []

    def authorize(_request, permission):
        permissions.append(permission)
        return AuthenticatedPrincipal("test-admin")

    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate())
    client = TestClient(
        create_app(repository=repository, api_authorizer=authorize, audit_sink=_discard_audit)
    )

    response = client.post(
        "/gauth/vci/v1/offers",
        json={"mandate_id": "mandate-approved"},
    )

    assert response.status_code == 201
    assert permissions == [
        "credentials:issue",
        "credentials:issue:mandate-approved",
    ]


def test_credential_issuance_rechecks_mandate_status_before_signing():
    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate())
    issuer = OpenID4VCIssuer(mandate_loader=repository.get)
    offer = issuer.create_credential_offer(mandate_id="mandate-approved")
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = issuer.token_endpoint(code)
    repository.update_status("mandate-approved", "SUSPENDED")

    result = issuer.credential_endpoint(
        token["access_token"],
        c_nonce=token["c_nonce"],
    )

    assert result["error"] == "invalid_grant"
    assert "active" in result["error_description"].lower()


def test_http_issuer_fails_closed_if_revocation_index_is_not_configured():
    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate())
    client = TestClient(
        create_app(
            repository=repository,
            api_authorizer=_allow_access,
            audit_sink=_discard_audit,
        )
    )
    offer = client.post(
        "/gauth/vci/v1/offers",
        json={"mandate_id": "mandate-approved"},
    ).json()
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = client.post("/gauth/vci/v1/token", json={"pre_authorized_code": code}).json()

    response = client.post(
        "/gauth/vci/v1/credentials",
        headers={"Authorization": f"Bearer {token['access_token']}"},
        json={"c_nonce": token["c_nonce"]},
    )

    assert response.status_code == 503
    assert response.json()["error"] == "temporarily_unavailable"


def test_http_issuer_embeds_company_allocated_revocation_index():
    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate())
    allocations = []

    def allocate_index(mandate_id, credential_id):
        allocations.append((mandate_id, credential_id))
        return 21

    client = TestClient(
        create_app(
            repository=repository,
            api_authorizer=_allow_access,
            audit_sink=_discard_audit,
            status_list_credential_url="https://status.example.test/lists/current.json",
            status_index_allocator=allocate_index,
        )
    )
    offer = client.post(
        "/gauth/vci/v1/offers",
        json={"mandate_id": "mandate-approved"},
    ).json()
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = client.post("/gauth/vci/v1/token", json={"pre_authorized_code": code}).json()

    response = client.post(
        "/gauth/vci/v1/credentials",
        headers={"Authorization": f"Bearer {token['access_token']}"},
        json={"c_nonce": token["c_nonce"]},
    )

    assert response.status_code == 200
    assert response.json()["credential"]["credentialStatus"] == {
        "id": "https://status.example.test/lists/current.json#21",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": 21,
        "statusListCredential": "https://status.example.test/lists/current.json",
    }
    assert allocations[0][0] == "mandate-approved"
    assert allocations[0][1].startswith("urn:uuid:")


def test_presentation_http_requires_trusted_holder_and_issuer_signatures():
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    issuer = OpenID4VCIssuer(
        issuer_url="https://issuer.example.test",
        signing_key=issuer_key,
        require_status_list=False,
    )
    offer = issuer.create_credential_offer(mandate=_stored_mandate())
    pre_authorized_code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = issuer.token_endpoint(pre_authorized_code)
    issued = issuer.credential_endpoint(
        token["access_token"],
        c_nonce=token["c_nonce"],
    )
    holder_did = "did:key:holder-example"
    holder_key = ec.generate_private_key(ec.SECP256R1())
    client = TestClient(
        create_app(
            api_authorizer=_allow_access,
            audit_sink=_discard_audit,
            trusted_issuers={issuer.issuer_did: issuer.verification_key},
            trusted_presenters={holder_did: holder_key.public_key()},
            require_revocation_status=False,
        )
    )

    presentation_request = client.post(
        "/gauth/vp/v1/presentation-requests",
        json={"credential_types": ["GAuthPoACredential"]},
    )
    assert presentation_request.status_code == 201
    request_data = presentation_request.json()
    vp = create_verifiable_presentation(
        issued["credential"],
        challenge=request_data["nonce"],
        holder_did=holder_did,
        signing_key=holder_key,
    )

    response = client.post(
        f"/gauth/vp/v1/presentation-requests/{request_data['session_id']}/response",
        json={"vp_token": vp},
    )

    assert response.status_code == 200
    assert response.json()["verified"] is True


def test_sd_jwt_http_issuance_and_holder_bound_presentation_roundtrip():
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    holder_key = ec.generate_private_key(ec.SECP256R1())
    repository = InMemoryMandateRepository()
    repository.create(_stored_mandate())
    client = TestClient(
        create_app(
            repository=repository,
            signing_key=issuer_key,
            api_authorizer=_allow_access,
            audit_sink=_discard_audit,
            require_revocation_status=False,
            enable_sd_jwt=True,
            sd_jwt_redacted_claims=["mandate_id", "budget_total_cents"],
        )
    )

    metadata = client.get("/gauth/.well-known/openid-credential-issuer").json()
    assert (
        metadata["credential_configurations_supported"][
            SD_JWT_CREDENTIAL_CONFIGURATION_ID
        ]["format"]
        == "dc+sd-jwt"
    )
    assert metadata["nonce_endpoint"] == "https://gauth.gimel.foundation/gauth/vci/v1/nonce"
    nonce_response = client.post("/gauth/vci/v1/nonce")
    assert nonce_response.status_code == 200
    assert nonce_response.json()["c_nonce"]

    offer_response = client.post(
        "/gauth/vci/v1/offers",
        json={
            "mandate_id": "mandate-approved",
            "credential_type": SD_JWT_CREDENTIAL_CONFIGURATION_ID,
        },
    )
    assert offer_response.status_code == 201
    pre_authorized_code = offer_response.json()["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = client.post(
        "/gauth/vci/v1/token",
        json={"pre_authorized_code": pre_authorized_code},
    ).json()
    holder_proof = create_openid4vci_proof(
        holder_key,
        nonce=token["c_nonce"],
        audience="https://gauth.gimel.foundation",
    )
    issued = client.post(
        "/gauth/vci/v1/credentials",
        headers={"Authorization": f"Bearer {token['access_token']}"},
        json={
            "credential_type": SD_JWT_CREDENTIAL_CONFIGURATION_ID,
            "c_nonce": token["c_nonce"],
            "proofs": {"jwt": [holder_proof]},
        },
    )
    assert issued.status_code == 200
    credential = issued.json()["credential"]
    assert issued.json()["format"] == "dc+sd-jwt"
    assert isinstance(credential, str)
    assert credential.endswith("~")

    presentation_request = client.post(
        "/gauth/vp/v1/presentation-requests",
        json={"credential_types": ["GAuthPoACredential"]},
    ).json()
    assert presentation_request["presentation_definition"]["format"]["dc+sd-jwt"] == {
        "sd-jwt_alg_values": ["ES256"],
        "kb-jwt_alg_values": ["ES256"],
    }
    disclosure_parts = credential.split("~")
    selected_disclosures = disclosure_parts[1:2]
    presentation = create_sd_jwt_key_binding_presentation(
        credential,
        holder_key,
        nonce=presentation_request["nonce"],
        audience="https://gauth.gimel.foundation/verify",
        disclosures=selected_disclosures,
    )
    verified = client.post(
        f"/gauth/vp/v1/presentation-requests/{presentation_request['session_id']}/response",
        json={"vp_token": presentation},
    )

    assert verified.status_code == 200
    assert verified.json()["verified"] is True
    assert verified.json()["holder_bound"] is True
    assert verified.json()["disclosures_verified"] == 1


def test_sd_jwt_issuance_is_opt_in_and_requires_an_explicit_issuer_key():
    default_issuer = OpenID4VCIssuer(require_status_list=False)
    metadata = default_issuer.get_issuer_metadata()
    assert SD_JWT_CREDENTIAL_CONFIGURATION_ID not in metadata[
        "credential_configurations_supported"
    ]
    with pytest.raises(CredentialMandateError, match="not enabled"):
        default_issuer.create_credential_offer(
            mandate=_stored_mandate(),
            credential_type=SD_JWT_CREDENTIAL_CONFIGURATION_ID,
        )

    with pytest.raises(ValueError, match="explicit issuer signing key"):
        OpenID4VCIssuer(enable_sd_jwt=True, require_status_list=False)


def test_untrusted_presenter_is_rejected_without_company_key_configuration():
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    holder_key = ec.generate_private_key(ec.SECP256R1())
    issuer = OpenID4VCIssuer(
        issuer_url="https://issuer.example.test",
        signing_key=issuer_key,
        require_status_list=False,
    )
    offer = issuer.create_credential_offer(mandate=_stored_mandate())
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = issuer.token_endpoint(code)
    credential = issuer.credential_endpoint(token["access_token"], c_nonce=token["c_nonce"])["credential"]
    instance = OpenID4VPVerifier(trusted_issuers={issuer.issuer_did: issuer.verification_key})
    request_data = instance.create_presentation_request()
    vp = create_verifiable_presentation(
        credential,
        challenge=request_data["nonce"],
        holder_did="did:key:untrusted-holder",
        signing_key=holder_key,
    )
    result = instance.submit_presentation(
        request_data["session_id"],
        vp_token=vp,
    )

    assert result["verified"] is False
    assert result["proof_error"] == "No trusted presenter key is configured"

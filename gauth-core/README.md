# GAuth Open Core — Python SDK

**Power of Attorney compliance monitoring for AI agents.**

**Public Preview — package version is defined in `gauth_core/__init__.py`.**

[![License](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)]()

GAuth Open Core is a Python SDK implementing the complete GAuth protocol suite (GiFo-RFCs 0110, 0111, 0116, 0117, 0118). It provides PoA credential management, runtime enforcement, and lifecycle operations for governing AI agent behavior.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  GAuth Open Core SDK                                     │
│                                                         │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────┐  │
│  │ Schema   │  │ Management   │  │ PEP Engine        │  │
│  │ Layer    │  │ Service      │  │ (16-check pipeline)│  │
│  │ (Pydantic│  │ (RFC 0118)   │  │ (RFC 0117)        │  │
│  │  models) │  │              │  │                   │  │
│  └──────────┘  └──────────────┘  └───────────────────┘  │
│                                                         │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────┐  │
│  │ Profiles │  │ Validation   │  │ Adapter System    │  │
│  │ (5 gov.  │  │ Pipeline     │  │ (Protected ext.   │  │
│  │ profiles)│  │ (3-stage)    │  │  points)          │  │
│  └──────────┘  └──────────────┘  └───────────────────┘  │
│                                                         │
│  ┌──────────┐  ┌──────────────────────────────────────┐  │
│  │ Storage  │  │ HTTP Binding (FastAPI, optional)     │  │
│  │ (Abstract│  │ 17 Mgmt + 4 PEP endpoints           │  │
│  │ + Memory)│  │                                      │  │
│  └──────────┘  └──────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

## Installation

```bash
pip install gauth-core
```

With optional HTTP binding (FastAPI):

```bash
pip install gauth-core[http]
```

For HTTP production deployments using the SQLAlchemy mandate and protocol-session stores:

```bash
pip install "gauth-core[http,sql]"
```

For direct credential signing and verification:

```bash
pip install gauth-core[vc]
```

For Ed25519 manifest verification:

```bash
pip install gauth-core[manifest]
```

## Quick Start

### Create and activate a mandate

```python
from gauth_core.mgmt import MandateManagementService
from gauth_core.storage import InMemoryMandateRepository

repo = InMemoryMandateRepository()
service = MandateManagementService(repo)

mandate = service.create_mandate({
    "parties": {
        "subject": "agent-001",
        "customer_id": "cust-123",
        "project_id": "proj-456",
        "issued_by": "admin@example.com",
    },
    "scope": {
        "governance_profile": "standard",
        "phase": "build",
        "core_verbs": {
            "file.read": {"allowed": True},
            "file.write": {"allowed": True, "requires_approval": True},
        },
        "allowed_paths": ["src/", "tests/"],
        "denied_paths": [".env", "secrets/"],
    },
    "requirements": {
        "approval_mode": "supervised",
        "budget": {"total_cents": 10000},
        "ttl_seconds": 43200,
    },
})

activated = service.activate_mandate(mandate["mandate_id"], "admin@example.com")
print(f"Mandate {activated['mandate_id']} active until {activated['expires_at']}")
```

### Enforce an action

PEP enforcement now fails closed unless the application supplies trusted issuer
keys and an explicit policy for each action it wants to authorize. Every action
uses a current mandate lookup by default. The caller-provided
`context.enforcement_mode` does not select the mode; stateless checks are
available only for action names explicitly configured by the trusted server.
PEP credential signatures use the SDK's `ecdsa-rdfc-2019` proof verifier; install
the `vc` extra for direct PEP use with trusted keys.
Pass these settings when the company application constructs `PEPEngine` or
`create_app`, after installing the package and before serving requests. Package
installation itself does not prompt interactively for company settings.
Each action policy also has an `allowed_parameters` list. Only listed action
fields are accepted; an empty list means the action accepts no parameter fields.
The product/privacy owner decides which fields are needed, and the SDK integrator
adds those approved fields to the policy. Unlisted fields are denied.
The allowlist checks top-level parameter names; it does not recursively inspect
fields inside an allowed nested object, so those objects need their own schema
validation before use.

```python
from gauth_core.pep import ActionPolicy, PEPEngine
from gauth_core.utils.checksums import compute_scope_checksum
from gauth_core.vc.serializer import create_data_integrity_proof

issuer_did = "did:web:issuer.company.example"
issuer_private_key = company_key_service.load_signing_key()
issuer_public_key = company_key_service.load_verification_key()
scope = repo.get(activated["mandate_id"])["scope"]

credential = {
    "mandate_id": activated["mandate_id"],
    "subject": "agent-001",
    "issuer": issuer_did,
    "governance_profile": scope["governance_profile"],
    "phase": scope["phase"],
    "core_verbs": scope.get("core_verbs", {}),
    "platform_permissions": scope.get("platform_permissions", {}),
    "allowed_paths": scope.get("allowed_paths", []),
    "denied_paths": scope.get("denied_paths", []),
    "allowed_sectors": scope.get("allowed_sectors", []),
    "allowed_regions": scope.get("allowed_regions", []),
    "allowed_transactions": scope.get("allowed_transactions", []),
    "transaction_matrix": scope.get("transaction_matrix", {}),
    "allowed_decisions": scope.get("allowed_decisions", []),
    "active_modules": scope.get("active_modules", []),
    "approval_mode": "supervised",
    "budget_total_cents": 10000,
    "budget_remaining_cents": 10000,
    "ttl_seconds": 43200,
    "session_limits": {"max_tool_calls": 500, "max_session_duration_minutes": 240},
    "scope": scope,
    "scope_checksum": compute_scope_checksum(scope),
}
credential["proof"] = create_data_integrity_proof(
    credential,
    verification_method=f"{issuer_did}#key-1",
    signing_key=issuer_private_key,
)

engine = PEPEngine(
    repository=repo,
    trusted_issuers={issuer_did: issuer_public_key},
    action_policies={
        "file.read": ActionPolicy(allowed_parameters=frozenset()),
        "file.write": ActionPolicy(
            required_parameters=frozenset({"approval_id"}),
            allowed_parameters=frozenset({"approval_id"}),
        ),
    },
    # No stateless exceptions: all actions check the latest mandate.
)

decision = engine.enforce_action(
    credential=credential,
    action={"verb": "file.read", "resource": "src/main.py"},
    context={"agent_id": "agent-001", "timestamp": "2026-04-09T12:00:00Z"},
)

print(f"Decision: {decision['decision']}")  # PERMIT, DENY, or CONSTRAIN
print(f"Checks evaluated: {decision['audit']['checks_evaluated']}")
```

### Run as HTTP server

Sensitive management, PEP, credential-issuance, and presentation-request
management routes require an application-supplied authorizer. The callback must verify the
company's sign-in proof and the caller's role for the permission it receives.
It must return `AuthenticatedPrincipal(subject=...)` when allowed and `None`
when denied; returning `True` is not enough because it does not identify the
verified caller. Protected routes also require an `audit_sink` callback to
receive `AuditEvent` records. The SDK cannot make the company's audit database
immutable; the sink must use storage and access controls that prevent ordinary
users from silently changing records. Routes return `503` if either integration
is missing, invalid, or unavailable; they return `403` when authorization denies
access.
Permission names passed to the callback are `mandates:read`, `mandates:write`,
`pep:read`, `pep:enforce`, `credentials:issue`, `presentations:create`, and
`presentations:read`. Credential offers also require a mandate-specific grant:
`credentials:issue:<mandate_id>`. The offer route loads the mandate from the
configured repository and rejects missing, inactive, expired, incomplete, or
checksum-mismatched records; it ignores mandate data supplied in the request.
The SDK reloads the mandate immediately before signing the credential, so a
mandate suspended after the offer was created cannot be issued. Public health and
issuer-metadata routes, and protocol token/credential/presentation-response
routes, use their protocol checks instead.
Presentation verification requires a revocation status entry by default.
Configure the allowed HTTPS status-list hosts for each trusted issuer. The SDK
fetches and verifies the issuer-signed list, rejects stale or invalid lists, and
denies revoked credentials. The default fetcher uses a timeout, response-size
limit, and no redirects. A company may provide `status_list_fetcher` to use its
approved network proxy. The verifier caches a checked list for 30 seconds by
default; choose `status_list_cache_ttl_seconds` and
`status_list_max_age_seconds` to match the issuer's update schedule.

```python
import os

from gauth_core.pep import ActionPolicy
from gauth_core.http import (
    AuthenticatedPrincipal,
    PrivacyDataStore,
    SQLAlchemyRateLimiter,
    create_app,
)
from gauth_core.privacy import RetentionPolicy
from gauth_core.vc import SQLAlchemySessionStore

# Inject this environment variable from the company's secret manager.
protocol_database_url = os.environ["GAUTH_PROTOCOL_DATABASE_URL"]
company_protocol_session_store = SQLAlchemySessionStore(protocol_database_url)
company_rate_limiter = SQLAlchemyRateLimiter(protocol_database_url)
company_privacy_store: PrivacyDataStore = company_privacy_adapter
issuer_private_key = company_key_service.load_signing_key()
issuer_public_key = company_key_service.load_verification_key()
holder_public_keys = {
    "did:key:agent-001": company_identity_provider.load_agent_verification_key("agent-001")
}

def authorize_company_request(request, permission):
    identity = company_identity_provider.verify_request(request)
    if identity is None or not identity.has_permission(permission):
        return None
    return AuthenticatedPrincipal(subject=identity.subject)

def store_audit_event(event):
    # Send the event to company-controlled append-only audit storage.
    immutable_audit_backend.append(event)

def allocate_status_index(mandate_id, credential_id):
    # Reserve a unique list index in the issuer's durable status-list store.
    return company_status_store.reserve_index(mandate_id, credential_id)

app = create_app(
    repository=approved_company_mandate_repository,
    signing_key=issuer_private_key,
    session_store=company_protocol_session_store,
    rate_limiter=company_rate_limiter,
    privacy_store=company_privacy_store,
    production_mode=True,
    issuer_url="https://issuer.company.example",
    api_authorizer=authorize_company_request,
    audit_sink=store_audit_event,
    trusted_issuers={"did:web:issuer.company.example": issuer_public_key},
    trusted_presenters=holder_public_keys,
    status_list_hosts_by_issuer={
        "did:web:issuer.company.example": {"issuer.company.example"},
    },
    status_list_credential_url="https://issuer.company.example/status/current",
    status_index_allocator=allocate_status_index,
    action_policies={
        "file.read": ActionPolicy(allowed_parameters=frozenset()),
        "file.write": ActionPolicy(
            required_parameters=frozenset({"approval_id"}),
            allowed_parameters=frozenset({"approval_id"}),
        ),
    },
)
# Mount in any ASGI application, or run directly:
# uvicorn main:app --host 0.0.0.0 --port 8000
```

`create_app()` uses production-safe settings by default. Production startup
requires PostgreSQL-backed mandate and protocol-session stores, a shared
production-ready `rate_limiter`, plus an explicit signing key or
`signing_key_provider`. `SQLAlchemySessionStore` stores
OpenID nonces, pre-authorized codes, tokens, and presentation sessions in a
shared database; its atomic one-time consume prevents one nonce or code from
being accepted by two workers. The company must protect that database with
appropriate access controls, encryption, backups, and retention settings. For
local-only demos and tests, pass
`production_mode=False`; this explicitly allows in-memory sessions and a
temporary signing key. Do not use that mode in production.
Applications can schedule
`app.state.gauth_vci_issuer.cleanup_expired()` and
`app.state.gauth_vp_verifier.cleanup_expired()` to remove expired protocol
records from the shared store, and
`app.state.gauth_rate_limiter.cleanup_expired()` to remove old hashed client
rate-limit rows.

The HTTP binding defaults to a maximum request body of 1 MiB, 100 actions per
PEP batch, and 60 requests per network peer per 60-second window. The limits
can be adjusted with `max_request_body_bytes`,
`max_batch_enforcement_requests`, `max_requests_per_window`, and
`rate_limit_window_seconds`, within hard SDK ceilings. Production requires a
shared rate-limiter implementation; `SQLAlchemyRateLimiter` uses PostgreSQL so
workers share counters. The SDK uses the direct ASGI peer address and does not
trust `X-Forwarded-For`. If the app is behind a proxy, apply suitable limits at
the trusted gateway as well.

Privacy endpoints are available only when the integrator supplies a
`privacy_store`:

- `POST /gauth/privacy/v1/subject-data/export` requires `privacy:export`.
- `DELETE /gauth/privacy/v1/subject-data` requires `privacy:delete`.

The export body is `{"subject_id": "..."}`. The deletion body also requires a
stable `idempotency_key`, for example
`{"subject_id": "...", "idempotency_key": "delete-request-123"}`. The SDK
passes the verified caller identity to the adapter. The company adapter must
check which records belong to that subject, include only records in scope,
make deletion safe to retry using the idempotency key, and follow approved
holds or retention rules. Do not log these request bodies at the company
gateway.

The SDK does not choose retention periods. A scheduled host-application job
can call `app.state.gauth_privacy_service.apply_retention(RetentionPolicy(...))`
with the company-approved policy. The adapter must cover its configured
databases and services; company logs, backups, and other external stores still
need separate handling.

`api_authorizer` is an integration point, not a sign-in provider. The company
must connect it to its identity system and configure route permissions. Do not
trust caller-supplied identity or role headers unless a trusted gateway has
verified and protected them. For credential offers, the callback must approve
both the general `credentials:issue` permission and the
`credentials:issue:<mandate_id>` permission for that specific mandate. The
repository should be the company's authoritative mandate store; the default
in-memory repository is for local development and tests. Configure
`trusted_presenters` with the public keys of holders allowed to submit signed
presentations. `audit_sink` must write the SDK's `AuditEvent` to storage that
ordinary application users cannot silently edit; the SDK rejects protected
requests if no sink is configured or it fails. The event records the verified
caller, route permission, method, path, time, and decision, but not request
bodies or credentials. The company still controls audit access and retention.

The issuer must publish refreshed, signed status-list credentials at the
configured URL. To create a signed snapshot after updating a list:

```python
from gauth_core.vc import BitstringStatusList

status_list = BitstringStatusList()
status_list.set_status(21, revoked=True)
signed_list = status_list.create_signed_status_list_credential(
    credential_id="https://issuer.company.example/status/current",
    issuer_did="did:web:issuer.company.example",
    signing_key=issuer_private_key,
    verification_method="did:web:issuer.company.example#key-1",
    valid_for_seconds=300,
)
company_status_store.publish(signed_list)
```

`allocate_status_index` must reserve a unique index in durable company storage,
and the issuer must publish a fresh signed snapshot after revocations. The SDK
does not provide the company's sign-in provider, append-only audit backend, or
status-list hosting. Older credentials with no `credentialStatus` entry are
rejected by default; an application can explicitly set
`require_revocation_status=False` only when its approved policy permits that.
PEP requests without a trusted issuer key, valid signature, matching scope
checksum, or configured action policy are denied; presentations without trusted
issuer and presenter keys or a current revocation check are rejected.

## Governance Profiles

| Profile | Approval | Session | Tool Calls | Delegation |
|---------|----------|---------|------------|------------|
| minimal | autonomous | unlimited | unlimited | yes (unlimited) |
| standard | supervised | 240 min | 500 | yes (depth 1) |
| strict | supervised | 120 min | 200 | yes (depth 1) |
| enterprise | supervised | 60 min | 100 | no |
| behoerde | four-eyes | 30 min | 100 | no |

## PEP Evaluation Pipeline

The PEP executes 16 checks in order for every enforcement request:

| Check | Name | Stateless | Stateful |
|-------|------|-----------|----------|
| CHK-01 | Credential Validation | Full | Full |
| CHK-02 | Temporal & Status | Partial | Full |
| CHK-03 | Governance Profile | Stateless attrs | Full |
| CHK-04 | Phase | Full | Full |
| CHK-05 | Sector | Full | Full |
| CHK-06 | Region | Full | Full |
| CHK-07 | Path (denied > allowed) | Full | Full |
| CHK-08 | Verb Authorization | Hash-only | Full |
| CHK-09 | Verb Constraints | No | Full |
| CHK-10 | Platform Permissions | Hash-only | Full |
| CHK-11 | Transaction | Full | Full |
| CHK-12 | Decision Type | Full | Full |
| CHK-13 | Budget | Stale | Live |
| CHK-14 | Session Limits | If provided | Full |
| CHK-15 | Approval | No | Full |
| CHK-16 | Delegation Chain | Partial | Full |

## Adapter System

The SDK includes a protected adapter system for plugging in proprietary services:

```python
from gauth_core.adapters import AdapterRegistry

registry = AdapterRegistry(
    trusted_namespaces=frozenset({"gauth_adapters_gimel"}),
)
# Only adapters from trusted namespaces can be registered
# Default no-op adapters are used for all slots
```

**Adapter slots:**
- `AIEnrichmentAdapter` — Pre-evaluation AI enrichment
- `RiskScoringAdapter` — Composite risk assessment
- `RegulatoryReasoningAdapter` — Regulatory interpretation
- `ComplianceEnrichmentAdapter` — Post-evaluation compliance

## RFC Coverage

| RFC | Title | Coverage |
|-----|-------|----------|
| 0110 | Protocol Engine | Architecture model |
| 0111 | Authorization Framework | Roles and flows |
| 0116 | Interoperability Layer | Schema types (Pydantic) |
| 0117 | PEP Interface | 16-check pipeline, two-pass delegation |
| 0118 | Management API | 17 endpoints, lifecycle, budget, delegation |

## Safe Budget and Delegation Retries

Budget consumption, budget increases, and delegation reservation now use
atomic repository operations. The SQLAlchemy repository locks the relevant
mandate row while it checks and changes the budget. A request that would spend
more than the remaining unreserved budget is rejected.

Budget increases and delegation creation require an `idempotency_key`.
Consumption already uses `enforcement_request_id` for this purpose. If the
client retries the same operation after a timeout, it must send the same key
and the same values. The SDK then returns the original result without applying
the budget change twice. Reusing a key with different values is rejected.

Example budget increase:

```json
{
  "idempotency_key": "increase-2026-001",
  "additional_cents": 5000
}
```

Example delegation request:

```json
{
  "idempotency_key": "delegate-2026-001",
  "parent_mandate_id": "mdt_parent",
  "delegate_agent_id": "agent_child",
  "budget_cents": 2500,
  "ttl_seconds": 3600
}
```

The in-memory repository serializes these operations only inside one process;
it is not a substitute for shared production storage. For multiple workers,
production mode requires the PostgreSQL SQLAlchemy repository and a
PostgreSQL-backed session store. The PostgreSQL concurrency test is opt-in and must
be run against a dedicated disposable test database before claiming
multi-worker production verification.

## SD-JWT Signing and Verification

Install the VC extra to use the SD-JWT helper:

```bash
pip install "gauth-core[vc]"
```

The issuer must provide a P-256 private key. The verifier must separately be
configured with the public key for each trusted issuer. The helper never
creates placeholder signatures or treats an unknown issuer as trusted.

```python
import time
from cryptography.hazmat.primitives.asymmetric import ec
from gauth_core.vc.sd_jwt import create_sd_jwt, verify_sd_jwt_disclosures

issuer = "did:web:issuer.example"
signing_key = ec.generate_private_key(ec.SECP256R1())  # demo only; load a managed key in production

issued = create_sd_jwt(
    {
        "iss": issuer,
        "exp": int(time.time()) + 600,
        "credentialSubject": {
            "mandate_id": "mandate-42",
            "email": "agent@example.test",
        },
    },
    redacted_claims=["email"],
    signing_key=signing_key,
    key_id=f"{issuer}#key-1",
)

verified = verify_sd_jwt_disclosures(
    issued["compact"],
    trusted_issuers={issuer: signing_key.public_key()},
)
assert verified["valid"]
```

The OpenID4VCI issuer can issue this format when explicitly enabled. Existing
`jwt_vc_json` issuance remains the default. For SD-JWT issuance, the wallet
must send a signed JWT proof using the returned nonce. The credential includes
the wallet's public key in `cnf.jwk`. During presentation, the wallet creates a
`kb+jwt` that proves possession of that key and binds the proof to the
verifier's nonce and audience.

```python
from gauth_core.vc.openid import (
    OpenID4VCIssuer,
    SD_JWT_CREDENTIAL_CONFIGURATION_ID,
    OpenID4VPVerifier,
)
from gauth_core.vc.sd_jwt import (
    create_openid4vci_proof,
    create_sd_jwt_key_binding_presentation,
)

issuer = OpenID4VCIssuer(
    issuer_url="https://issuer.example",
    signing_key=issuer_private_key,  # Load this from approved key storage
    enable_sd_jwt=True,
    sd_jwt_redacted_claims=["mandate_id", "budget_total_cents"],
    require_status_list=False,  # Demo only; configure revocation status in production
)
offer = issuer.create_credential_offer(
    mandate=approved_mandate,
    credential_type=SD_JWT_CREDENTIAL_CONFIGURATION_ID,
)
token = issuer.token_endpoint(
    offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"][
        "pre-authorized_code"
    ]
)
proof_jwt = create_openid4vci_proof(
    holder_private_key,
    nonce=token["c_nonce"],
    audience="https://issuer.example",
)
issued = issuer.credential_endpoint(
    token["access_token"],
    c_nonce=token["c_nonce"],
    credential_type=SD_JWT_CREDENTIAL_CONFIGURATION_ID,
    proofs={"jwt": [proof_jwt]},
)

verifier = OpenID4VPVerifier(
    verifier_url="https://verifier.example",
    trusted_issuers={issuer.issuer_did: issuer.verification_key},
    require_revocation_status=False,
)
request = verifier.create_presentation_request()
presentation = create_sd_jwt_key_binding_presentation(
    issued["credential"],
    holder_private_key,
    nonce=request["nonce"],
    audience="https://verifier.example",
)
verified = verifier.submit_presentation(request["session_id"], presentation)
```

This implements issuer signatures, OpenID4VCI JWT proof-of-possession, SD-JWT
key binding, disclosure selection, and verifier nonce/audience checks. It does
not implement HAIP wallet key attestations or a remote KMS/HSM signer. Use
interoperability tests before claiming complete HAIP support.

## DID Resolution

`did:web` resolution fetches the issuer's real DID document over HTTPS. The
resolver checks that the document names the requested DID and contains a
supported public key. It rejects non-public DNS addresses, does not follow
redirects, and limits requests to three seconds and one MiB by default. A
failed lookup returns `_resolution.resolved == False`; callers must treat that
as unverified and must not continue as if the identity were trusted.

```python
from gauth_core.vc.did import resolve_did

did_document = resolve_did("did:web:issuer.example")
if not did_document.get("_resolution", {}).get("resolved"):
    raise ValueError("The issuer DID could not be verified")

key_document = resolve_did(
    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
)
if not key_document.get("_resolution", {}).get("resolved"):
    raise ValueError("The did:key fingerprint is invalid or unsupported")
```

The issuer must publish a correct DID document, and the application host must
allow outbound HTTPS to its public server. The SDK supports `did:web` public
keys in EC P-256, P-384, secp256k1, or Ed25519 form. `did:key` decoding supports
Ed25519, secp256k1, P-256, and P-384 Multikey fingerprints. DID resolution does
not itself make an issuer trusted; the application must still apply its
configured issuer and key trust policy.

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run with HTTP binding
pip install -e ".[http]"
# Configure an API authorizer, issuer keys, and action policies before serving;
# see "Run as HTTP server" above. Without them, sensitive routes fail closed.
```

## License

Mozilla Public License 2.0 — see [LICENSE](LICENSE).

See [ADDITIONAL-TERMS.md](ADDITIONAL-TERMS.md) for the three proprietary exclusions (AI-Enabled Governance, Web3 Integration, DNA-Based Identities/PQC).

Copyright 2026 Gimel Foundation gGmbH i.G.

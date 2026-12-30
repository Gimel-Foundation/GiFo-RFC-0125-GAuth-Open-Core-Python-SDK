"""Tests for the PEP evaluation engine."""

import pytest
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric import ec

from gauth_core.pep.engine import PEPEngine
from gauth_core.pep.policy import ActionPolicy
from gauth_core.storage.memory import InMemoryMandateRepository
from gauth_core.utils.checksums import compute_scope_checksum
from gauth_core.vc.serializer import create_data_integrity_proof


_TEST_ISSUER = "did:web:issuer.example.test"
_TEST_SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())


def _valid_credential(**overrides):
    base = {
        "mandate_id": "mdt_test123",
        "subject": "agent_1",
        "governance_profile": "minimal",
        "phase": "build",
        "core_verbs": {
            "file.read": {"allowed": True},
            "file.write": {"allowed": True},
            "shell.execute": {"allowed": False},
        },
        "platform_permissions": {"auto_deploy": False, "db_write": True},
        "allowed_paths": ["src/", "tests/"],
        "denied_paths": [".env", "secrets/"],
        "allowed_sectors": [],
        "allowed_regions": [],
        "allowed_transactions": [],
        "allowed_decisions": [],
        "transaction_matrix": {},
        "active_modules": [],
        "approval_mode": "autonomous",
        "budget_total_cents": 10000,
        "budget_remaining_cents": 5000,
        "ttl_seconds": 43200,
        "scope_checksum": "sha256:abc123",
        "tool_permissions_hash": "sha256:def456",
        "platform_permissions_hash": "sha256:ghi789",
        "exp": (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat(),
        "nbf": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
        "status": "ACTIVE",
        "delegation_chain": [],
        "session_limits": {"max_tool_calls": 500, "max_session_duration_minutes": 240},
    }
    base.update(overrides)
    scope = {
        "governance_profile": base["governance_profile"],
        "phase": base["phase"],
        "core_verbs": base["core_verbs"],
        "platform_permissions": base["platform_permissions"],
        "active_modules": base["active_modules"],
        "allowed_paths": base["allowed_paths"],
        "denied_paths": base["denied_paths"],
        "allowed_sectors": base["allowed_sectors"],
        "allowed_regions": base["allowed_regions"],
        "allowed_transactions": base["allowed_transactions"],
        "transaction_matrix": base["transaction_matrix"],
        "allowed_decisions": base["allowed_decisions"],
    }
    issuer = base.get("issuer") or _TEST_ISSUER
    base["issuer"] = issuer
    base["scope"] = scope
    if "scope_checksum" not in overrides:
        base["scope_checksum"] = compute_scope_checksum(scope)
    base["proof"] = create_data_integrity_proof(
        base,
        verification_method=f"{issuer}#key-1",
        signing_key=_TEST_SIGNING_KEY,
    )
    return base


def _action(verb="file.read", resource="src/main.py", **params):
    return {"verb": verb, "resource": resource, "parameters": params}


def _context(agent_id="agent_1", **kwargs):
    return {"agent_id": agent_id, "timestamp": datetime.now(timezone.utc).isoformat(), **kwargs}


def _engine(
    repository=None,
    adapter_registry=None,
    auth_pep_client=None,
    stateless_actions=frozenset({"file.read"}),
):
    return PEPEngine(
        repository=repository,
        adapter_registry=adapter_registry,
        auth_pep_client=auth_pep_client,
        trusted_issuers={_TEST_ISSUER: _TEST_SIGNING_KEY.public_key()},
        stateless_actions=stateless_actions,
        action_policies={
            "file.read": ActionPolicy(allowed_parameters=frozenset()),
            "file.write": ActionPolicy(allowed_parameters=frozenset()),
            "shell.execute": ActionPolicy(allowed_parameters=frozenset()),
        },
    )


@pytest.fixture
def engine():
    return _engine()


class TestPermitDecision:
    def test_basic_permit(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.read", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "PERMIT"
        assert len(result["checks"]) >= 16
        assert result["audit"]["pep_interface_version"] == "1.1"

    def test_permit_includes_audit(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action(),
            context=_context(),
        )
        audit = result["audit"]
        assert "processing_time_ms" in audit
        assert audit["enforcement_mode"] in ("stateless", "stateful")
        assert audit["checks_evaluated"] >= 16


class TestDenyDecision:
    def test_denied_path(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.read", ".env"),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        violations = result["violations"]
        assert any(v["violation_code"] == "PATH_DENIED" for v in violations)

    def test_denied_verb(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("shell.execute", "src/script.sh"),
            context=_context(),
        )
        assert result["decision"] == "DENY"

    def test_expired_credential(self, engine):
        cred = _valid_credential(
            exp=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        )
        result = engine.enforce_action(
            credential=cred,
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"

    def test_agent_mismatch(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action(),
            context=_context(agent_id="wrong_agent"),
        )
        assert result["decision"] == "DENY"

    def test_path_not_allowed(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.read", "config/database.yml"),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert any(v["violation_code"] == "PATH_NOT_ALLOWED" for v in result["violations"])

    def test_budget_exhausted(self, engine):
        cred = _valid_credential(budget_remaining_cents=0)
        result = engine.enforce_action(
            credential=cred,
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"

    def test_session_tool_calls_exceeded(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action(),
            context=_context(session_tool_calls=500),
        )
        assert result["decision"] == "DENY"

    def test_unknown_profile(self, engine):
        cred = _valid_credential(governance_profile="nonexistent")
        result = engine.enforce_action(
            credential=cred,
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"

    def test_missing_credential_fields(self, engine):
        result = engine.enforce_action(
            credential={},
            action=_action(),
            context=_context(agent_id=""),
        )
        assert result["decision"] == "DENY"


class TestConstrainDecision:
    def test_approval_required_becomes_constrain(self):
        repo = InMemoryMandateRepository()
        repo.create({
            "mandate_id": "mdt_test123",
            "status": "ACTIVE",
            "parties": {"subject": "agent_1", "customer_id": "c", "project_id": "p", "issued_by": "u"},
            "scope": {
                "governance_profile": "standard",
                "core_verbs": {"file.write": {"allowed": True, "requires_approval": True}},
            },
            "requirements": {},
            "budget_state": {"total_cents": 10000, "remaining_cents": 5000, "consumed_cents": 5000},
        })
        engine = _engine(repository=repo, stateless_actions=frozenset())
        cred = _valid_credential(
            approval_mode="supervised",
            core_verbs={
                "file.write": {"allowed": True, "requires_approval": True},
            },
        )
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.write", "src/main.py"),
            context=_context(enforcement_mode="stateful"),
        )
        assert result["decision"] in ("CONSTRAIN", "PERMIT")


class TestAllChecksExecuted:
    def test_all_16_checks_run_even_after_failure(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.read", ".env"),
            context=_context(),
        )
        check_ids = {c["check_id"] for c in result["checks"]}
        for i in range(1, 17):
            assert f"CHK-{i:02d}" in check_ids


class TestDelegationTwoPass:
    def test_delegation_chain_narrowing(self, engine):
        cred = _valid_credential(
            delegation_chain=[
                {
                    "delegator": "root_agent",
                    "delegate": "agent_1",
                    "scope_restriction": {
                        "allowed_paths": ["src/"],
                    },
                    "delegated_at": datetime.now(timezone.utc).isoformat(),
                    "max_depth_remaining": 0,
                },
            ],
        )
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.read", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "PERMIT"
        assert result.get("effective_scope") is not None

    def test_delegation_depth_violation(self, engine):
        cred = _valid_credential(
            delegation_chain=[
                {
                    "delegator": "a",
                    "delegate": "b",
                    "scope_restriction": {},
                    "delegated_at": datetime.now(timezone.utc).isoformat(),
                    "max_depth_remaining": 1,
                },
                {
                    "delegator": "b",
                    "delegate": "agent_1",
                    "scope_restriction": {},
                    "delegated_at": datetime.now(timezone.utc).isoformat(),
                    "max_depth_remaining": 5,
                },
            ],
        )
        result = engine.enforce_action(
            credential=cred,
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"


class TestFailClosed:
    def test_stateful_no_repo_denies(self):
        engine = _engine(repository=None, stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.write"),
            context=_context(enforcement_mode="stateful"),
        )
        assert result["decision"] == "DENY"
        assert any(v["violation_code"] == "STATEFUL_MANDATE_NOT_FOUND" for v in result["violations"])

    def test_stateful_missing_mandate_denies(self):
        repo = InMemoryMandateRepository()
        engine = _engine(repository=repo, stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=_valid_credential(mandate_id="mdt_nonexistent"),
            action=_action("file.write"),
            context=_context(enforcement_mode="stateful"),
        )
        assert result["decision"] == "DENY"
        assert any(v["violation_code"] == "STATEFUL_MANDATE_NOT_FOUND" for v in result["violations"])

    def test_stateful_empty_mandate_id_denies(self):
        repo = InMemoryMandateRepository()
        engine = _engine(repository=repo, stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=_valid_credential(mandate_id=""),
            action=_action("file.write"),
            context=_context(enforcement_mode="stateful"),
        )
        assert result["decision"] == "DENY"


class TestModeSelection:
    def test_read_action_stateless(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.read", "src/main.py"),
            context=_context(),
        )
        assert result["audit"]["enforcement_mode"] == "stateless"

    def test_behoerde_always_stateful(self, engine):
        cred = _valid_credential(governance_profile="behoerde")
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.read", "src/main.py"),
            context=_context(),
        )
        assert result["audit"]["enforcement_mode"] == "stateful"

    def test_request_mode_cannot_override_trusted_policy(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action(),
            context=_context(enforcement_mode="stateful"),
        )
        assert result["audit"]["enforcement_mode"] == "stateless"

    def test_request_cannot_select_stateless_for_unlisted_action(self):
        repo = InMemoryMandateRepository()
        engine = _engine(repository=repo, stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("file.read"),
            context=_context(enforcement_mode="stateless"),
        )
        assert result["decision"] == "DENY"
        assert result["audit"]["enforcement_mode"] == "stateful"
        assert any(
            check["violation_code"] == "STATEFUL_MANDATE_NOT_FOUND"
            for check in result["violations"]
        )

    def test_request_cannot_bypass_suspended_mandate(self):
        credential = _valid_credential()
        mandate = _make_live_mandate(credential)
        mandate["status"] = "SUSPENDED"
        repo = InMemoryMandateRepository()
        repo.create(mandate)
        engine = _engine(repository=repo, stateless_actions=frozenset())

        result = engine.enforce_action(
            credential=credential,
            action=_action("file.read"),
            context=_context(enforcement_mode="stateless"),
        )

        assert result["decision"] == "DENY"
        assert result["audit"]["enforcement_mode"] == "stateful"
        assert any(check["violation_code"] == "MANDATE_NOT_ACTIVE" for check in result["violations"])


class TestTrustedRequestConfiguration:
    def test_missing_signature_is_denied(self, engine):
        credential = _valid_credential()
        credential.pop("proof")
        result = engine.enforce_action(
            credential=credential,
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "CREDENTIAL_PROOF_MISSING"

    def test_unknown_issuer_is_denied(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(issuer="did:web:unknown.example"),
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "CREDENTIAL_ISSUER_UNTRUSTED"

    def test_changed_permission_after_signing_is_denied(self, engine):
        credential = _valid_credential()
        credential["core_verbs"]["file.read"] = {"allowed": False}
        result = engine.enforce_action(
            credential=credential,
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "CREDENTIAL_PROOF_INVALID"

    def test_checksum_mismatch_is_denied(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(scope_checksum="sha256:wrong"),
            action=_action(),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "CREDENTIAL_CHECKSUM_MISMATCH"

    def test_unknown_action_is_denied_without_policy(self, engine):
        result = engine.enforce_action(
            credential=_valid_credential(),
            action=_action("database.delete", "customers"),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "ACTION_POLICY_NOT_CONFIGURED"

    def test_required_action_details_are_enforced(self):
        engine = PEPEngine(
            trusted_issuers={_TEST_ISSUER: _TEST_SIGNING_KEY.public_key()},
            action_policies={
                "purchase": ActionPolicy(
                    required_parameters=frozenset({"amount_cents", "region"}),
                    allowed_values={"region": frozenset({"US", "CA"})},
                    allowed_parameters=frozenset({"amount_cents", "region"}),
                ),
            },
        )
        result = engine.enforce_action(
            credential=_valid_credential(),
            action={"verb": "purchase", "resource": "cart", "parameters": {"region": "US"}},
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "ACTION_DETAILS_MISSING"

    def test_unlisted_action_parameter_is_denied_by_engine(self):
        engine = PEPEngine(
            trusted_issuers={_TEST_ISSUER: _TEST_SIGNING_KEY.public_key()},
            action_policies={
                "purchase": {
                    "allowed_parameters": ["amount_cents", "region"],
                    "required_parameters": ["amount_cents", "region"],
                },
            },
        )
        result = engine.enforce_action(
            credential=_valid_credential(),
            action={
                "verb": "purchase",
                "resource": "cart",
                "parameters": {
                    "amount_cents": 1200,
                    "region": "US",
                    "email": "person@example.test",
                },
            },
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "ACTION_PARAMETER_NOT_ALLOWED"

    def test_unapproved_region_is_denied(self):
        engine = PEPEngine(
            trusted_issuers={_TEST_ISSUER: _TEST_SIGNING_KEY.public_key()},
            action_policies={
                "purchase": ActionPolicy(
                    required_parameters=frozenset({"amount_cents", "region"}),
                    allowed_values={"region": frozenset({"US", "CA"})},
                    allowed_parameters=frozenset({"amount_cents", "region"}),
                ),
            },
        )
        result = engine.enforce_action(
            credential=_valid_credential(),
            action={
                "verb": "purchase",
                "resource": "cart",
                "parameters": {"amount_cents": 1200, "region": "XX"},
            },
            context=_context(),
        )
        assert result["decision"] == "DENY"
        assert result["violations"][0]["violation_code"] == "ACTION_DETAIL_NOT_ALLOWED"

    def test_action_policy_accepts_a_single_string_allowlist_value(self):
        policy = ActionPolicy(
            allowed_values={"region": "US"},
            allowed_parameters=frozenset({"region"}),
        )
        assert policy.validate({"region": "US"}) == []
        assert policy.validate({"region": "U"})[0][0] == "ACTION_DETAIL_NOT_ALLOWED"

    def test_action_policy_rejects_unlisted_parameters(self):
        policy = ActionPolicy(allowed_parameters=frozenset({"region"}))
        assert policy.validate({"region": "US"}) == []
        assert policy.validate({"region": "US", "email": "person@example.test"}) == [
            ("ACTION_PARAMETER_NOT_ALLOWED", "email")
        ]

    def test_action_policy_requires_required_parameters_to_be_allowlisted(self):
        with pytest.raises(ValueError, match="explicitly allowed"):
            ActionPolicy(required_parameters=frozenset({"amount_cents"}))


class TestBatchEnforce:
    def test_batch(self, engine):
        requests = [
            {
                "request_id": "r1",
                "credential": _valid_credential(),
                "action": _action("file.read", "src/a.py"),
                "context": _context(),
            },
            {
                "request_id": "r2",
                "credential": _valid_credential(),
                "action": _action("file.read", ".env"),
                "context": _context(),
            },
        ]
        results = engine.batch_enforce(requests)
        assert len(results) == 2
        assert results[0]["decision"] == "PERMIT"
        assert results[1]["decision"] == "DENY"


class TestEnforcementPolicy:
    def test_policy(self, engine):
        policy = engine.get_enforcement_policy()
        assert len(policy["supported_checks"]) == 16
        assert policy["fail_mode"] == "closed"
        assert policy["delegation_evaluation"] == "two_pass"
        assert policy["hybrid_cascade"] is False

    def test_policy_with_auth_pep(self):
        class FakeAuthPEP:
            def escalate(self, request):
                return {"decision": "PERMIT"}

        engine = _engine(auth_pep_client=FakeAuthPEP(), stateless_actions=frozenset())
        policy = engine.get_enforcement_policy()
        assert policy["hybrid_cascade"] is True


class TestHealth:
    def test_health(self, engine):
        health = engine.health()
        assert health["status"] == "ok"
        assert health["pep_interface_version"] == "1.1"


def _make_live_mandate(cred):
    return {
        "mandate_id": cred["mandate_id"],
        "status": "ACTIVE",
        "scope": {
            "governance_profile": cred["governance_profile"],
            "phase": cred["phase"],
            "core_verbs": cred["core_verbs"],
            "platform_permissions": cred["platform_permissions"],
            "allowed_paths": cred["allowed_paths"],
            "denied_paths": cred["denied_paths"],
            "allowed_sectors": cred.get("allowed_sectors", []),
            "allowed_regions": cred.get("allowed_regions", []),
            "allowed_transactions": cred.get("allowed_transactions", []),
            "allowed_decisions": cred.get("allowed_decisions", []),
        },
        "requirements": {
            "approval_mode": cred["approval_mode"],
            "budget": {"total_cents": cred["budget_total_cents"], "remaining_cents": cred["budget_remaining_cents"]},
            "ttl_seconds": cred["ttl_seconds"],
            "session_limits": cred.get("session_limits", {}),
        },
        "budget_state": {
            "total_cents": cred["budget_total_cents"],
            "remaining_cents": cred["budget_remaining_cents"],
        },
    }


def _repo_with_mandate(cred):
    repo = InMemoryMandateRepository()
    repo.create(_make_live_mandate(cred))
    return repo


def _constrain_credential():
    return _valid_credential(
        approval_mode="supervised",
        core_verbs={
            "file.read": {"allowed": True},
            "file.write": {"allowed": True, "requires_approval": True},
            "shell.execute": {"allowed": False},
        },
    )


class TestHybridCascadeEscalation:
    def test_constrain_escalated_to_permit(self):
        class FakeAuthPEP:
            def escalate(self, request):
                return {"decision": "PERMIT"}

        cred = _constrain_credential()
        repo = _repo_with_mandate(cred)
        engine = _engine(repository=repo, auth_pep_client=FakeAuthPEP(), stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.write", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "PERMIT"
        esc_checks = [c for c in result["checks"] if c["check_id"] == "CHK-ESC"]
        assert len(esc_checks) == 1
        assert esc_checks[0]["details"]["escalation"] is True

    def test_constrain_escalated_to_deny(self):
        class FakeAuthPEP:
            def escalate(self, request):
                return {"decision": "DENY"}

        cred = _constrain_credential()
        repo = _repo_with_mandate(cred)
        engine = _engine(repository=repo, auth_pep_client=FakeAuthPEP(), stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.write", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "DENY"
        esc_checks = [c for c in result["checks"] if c["check_id"] == "CHK-ESC"]
        assert len(esc_checks) == 1
        assert esc_checks[0]["result"] == "fail"

    def test_auth_pep_unreachable_rule_based_fallback(self):
        class FailingAuthPEP:
            def escalate(self, request):
                raise ConnectionError("Auth PEP unreachable")

        cred = _constrain_credential()
        repo = _repo_with_mandate(cred)
        engine = _engine(repository=repo, auth_pep_client=FailingAuthPEP(), stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.write", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "CONSTRAIN"
        esc_checks = [c for c in result["checks"] if c["check_id"] == "CHK-ESC"]
        assert len(esc_checks) == 1
        assert esc_checks[0]["violation_code"] == "AUTH_PEP_UNREACHABLE"
        assert esc_checks[0]["severity"] == "warning"

    def test_no_escalation_without_auth_pep(self):
        cred = _constrain_credential()
        repo = _repo_with_mandate(cred)
        engine = _engine(repository=repo, stateless_actions=frozenset())
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.write", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "CONSTRAIN"
        esc_checks = [c for c in result["checks"] if c["check_id"] == "CHK-ESC"]
        assert len(esc_checks) == 0

    def test_no_escalation_on_permit(self):
        class ShouldNotBeCalled:
            def escalate(self, request):
                raise AssertionError("Should not be called for PERMIT")

        cred = _valid_credential()
        repo = _repo_with_mandate(cred)
        engine = _engine(repository=repo, auth_pep_client=ShouldNotBeCalled())
        result = engine.enforce_action(
            credential=cred,
            action=_action("file.read", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "PERMIT"

    def test_no_escalation_on_deny(self):
        class ShouldNotBeCalled:
            def escalate(self, request):
                raise AssertionError("Should not be called for DENY")

        cred = _valid_credential()
        repo = _repo_with_mandate(cred)
        engine = _engine(repository=repo, auth_pep_client=ShouldNotBeCalled())
        result = engine.enforce_action(
            credential=cred,
            action=_action("shell.execute", "src/main.py"),
            context=_context(),
        )
        assert result["decision"] == "DENY"

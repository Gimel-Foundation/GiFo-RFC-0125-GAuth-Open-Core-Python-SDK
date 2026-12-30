"""Acceptance checks mapped to the 22 SDK audit gaps.

Run separately from the regular unit suite:
    python -m pytest -q gap_acceptance/test_gap_acceptance.py

Some tests intentionally fail while a code gap remains or external evidence is
not available. Those failures are acceptance blockers, not simulated passes.
"""

from __future__ import annotations

import base64
import os
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from gauth_core.pep.policy import ActionPolicy
from gauth_core.mgmt.service import MandateManagementService
from gauth_core.storage.memory import InMemoryMandateRepository
from gauth_core.vc.sd_jwt import create_sd_jwt, verify_sd_jwt_disclosures
from tests import (
    test_did_resolution,
    test_http_validation,
    test_mgmt,
    test_pep,
    test_privacy,
    test_request_limits,
    test_revocation,
    test_session_store,
)
from tests.test_package_metadata import (
    test_optional_extras_declare_runtime_crypto_dependencies as _test_optional_extras_declare_runtime_crypto_dependencies,
    test_package_version_uses_sdk_module_as_single_source as _test_package_version_uses_sdk_module_as_single_source,
)
from tests.test_http_request_schemas import (
    test_batch_enforcement_rejects_malformed_item as _test_batch_enforcement_rejects_malformed_item,
    test_budget_consumption_rejects_non_positive_amount as _test_budget_consumption_rejects_non_positive_amount,
)
from tests.test_validation import TestSchemaValidation as _TestSchemaValidation

SDK_ROOT = Path(__file__).resolve().parents[1]


def test_gap_01_request_cannot_skip_a_suspended_mandate():
    test_pep.TestModeSelection().test_request_cannot_bypass_suspended_mandate()
    test_pep.TestModeSelection().test_request_cannot_select_stateless_for_unlisted_action()


def test_gap_02_signed_credential_must_match_trusted_issuer_and_scope():
    engine = test_pep._engine()
    trusted = test_pep.TestTrustedRequestConfiguration()
    trusted.test_missing_signature_is_denied(engine)
    trusted.test_unknown_issuer_is_denied(engine)
    trusted.test_changed_permission_after_signing_is_denied(engine)
    trusted.test_checksum_mismatch_is_denied(engine)


def test_gap_03_sensitive_routes_require_verified_authorization():
    test_http_validation.test_sensitive_routes_fail_closed_without_company_authorizer()
    test_http_validation.test_sensitive_routes_use_company_authorizer()
    test_http_validation.test_authorizer_errors_fail_closed()
    test_http_validation.test_authorizer_must_return_a_verified_principal_not_a_boolean()


def test_gap_04_action_policy_requires_and_limits_action_details():
    trusted = test_pep.TestTrustedRequestConfiguration()
    trusted.test_required_action_details_are_enforced()
    trusted.test_unlisted_action_parameter_is_denied_by_engine()
    trusted.test_unapproved_region_is_denied()


def test_gap_05_credential_offer_uses_authorized_active_stored_mandate():
    test_http_validation.test_credential_offer_requires_a_mandate_id_not_caller_supplied_mandate()
    test_http_validation.test_credential_offer_requires_mandate_specific_issuer_permission()
    test_http_validation.test_credential_offer_uses_only_active_mandate_from_repository()
    test_http_validation.test_credential_issuance_rechecks_mandate_status_before_signing()


def test_gap_06_credential_and_presentation_signatures_are_verified():
    test_http_validation.test_pep_http_verifies_signed_credential_without_rewriting_it()
    test_http_validation.test_presentation_http_requires_trusted_holder_and_issuer_signatures()
    test_http_validation.test_untrusted_presenter_is_rejected_without_company_key_configuration()


def test_gap_07_sd_jwt_output_must_not_use_placeholder_signature():
    issuer = "did:web:issuer.example.test"
    signing_key = ec.generate_private_key(ec.SECP256R1())
    payload = {
        "iss": issuer,
        "exp": int(time.time()) + 600,
        "credentialSubject": {
            "mandate_id": "mandate-acceptance-1",
            "budget_cents": 500,
        },
    }
    issued = create_sd_jwt(
        payload,
        redacted_claims=["budget_cents"],
        signing_key=signing_key,
        key_id=f"{issuer}#key-1",
    )
    compact = issued["compact"].split("~", 1)[0]
    signature = compact.split(".")[2]
    signature += "=" * ((4 - len(signature) % 4) % 4)
    signature_bytes = base64.urlsafe_b64decode(signature)

    verified = verify_sd_jwt_disclosures(
        issued["compact"],
        trusted_issuers={issuer: signing_key.public_key()},
    )

    assert signature_bytes != b"stub-signature", (
        "GAP-07 remains open: SD-JWT output contains placeholder signature text."
    )
    assert len(signature_bytes) == 64, (
        "GAP-07 remains open: ES256 JWT signature must be a 64-byte JWS signature."
    )
    assert verified["valid"] is True, (
        "GAP-07 remains open: trusted issuer signature, expiry, or disclosures did not verify."
    )
    assert verified["revealed_claims"] == {"budget_cents": 500}
    test_http_validation.test_sd_jwt_http_issuance_and_holder_bound_presentation_roundtrip()


def test_gap_08_did_web_result_contains_a_real_checked_public_key():
    test_did_resolution.test_did_web_fetches_real_document_and_checks_identity_and_public_key()
    test_did_resolution.test_did_web_blocks_private_dns_addresses_before_fetching()
    test_did_resolution.test_did_key_decodes_a_known_ed25519_fingerprint_as_multikey()
    test_did_resolution.test_did_key_decodes_a_p256_multicodec_public_key()


def test_gap_09_revocation_list_is_signed_fresh_and_enforced():
    test_revocation.test_remote_status_list_verifies_signature_and_accepts_active_index()
    test_revocation.test_remote_status_list_rejects_revoked_index()
    test_revocation.test_remote_status_list_rejects_tampered_signed_data()
    test_revocation.test_remote_status_list_rejects_stale_snapshot()
    test_revocation.test_remote_status_list_rejects_unapproved_host_before_fetching()
    test_revocation.test_verifier_requires_status_entry_by_default()
    test_revocation.test_verifier_uses_remote_list_and_rejects_revoked_credential()


def test_gap_10_audit_uses_verified_identity_and_fails_closed():
    test_http_validation.test_audit_sink_is_required_for_sensitive_routes()
    test_http_validation.test_audit_storage_failure_blocks_sensitive_operation()
    test_http_validation.test_audit_actor_comes_from_verified_identity_not_request_body()


def test_gap_11_production_state_requires_durable_shared_storage_and_keys():
    test_session_store.test_openid_components_are_production_safe_by_default()
    test_http_validation.test_production_app_requires_a_durable_mandate_repository()
    test_http_validation.test_production_app_rejects_memory_protocol_sessions()
    if (
        os.getenv("GAUTH_RUN_POSTGRES_INTEGRATION") != "1"
        or not os.getenv("GAUTH_TEST_POSTGRES_URL")
    ):
        pytest.fail(
            "GAP-11 SDK safeguards pass, but production persistence and multi-worker "
            "behavior still need the company's PostgreSQL test database and key source."
        )
    test_session_store.test_postgres_session_store_consumes_a_nonce_only_once()


def test_gap_12_budget_updates_are_atomic_under_real_concurrency():
    test_service = MandateManagementService(InMemoryMandateRepository())
    test_mgmt.TestBudget().test_parallel_budget_spends_never_overspend(test_service)
    test_mgmt.TestDelegation().test_parallel_delegations_cannot_reserve_more_than_parent_budget(
        test_service
    )
    if (
        os.getenv("GAUTH_RUN_POSTGRES_INTEGRATION") != "1"
        or not os.getenv("GAUTH_TEST_POSTGRES_URL")
    ):
        pytest.fail(
            "GAP-12 SDK safeguards and local concurrency tests pass, but a real "
            "PostgreSQL parallel test is still required. Set "
            "GAUTH_TEST_POSTGRES_URL to a dedicated disposable test database and "
            "GAUTH_RUN_POSTGRES_INTEGRATION=1."
        )


def test_gap_13_request_and_batch_limits_are_configured_and_enforced():
    test_request_limits.test_declared_large_body_is_rejected_before_route_processing()
    test_request_limits.test_chunked_large_body_is_rejected_even_without_content_length()
    test_request_limits.test_batch_enforcement_limit_rejects_before_pep_is_called()
    test_request_limits.test_rate_limit_returns_429_and_retry_after()
    test_request_limits.test_invalid_request_response_does_not_echo_submitted_values()
    test_request_limits.test_production_startup_rejects_process_local_rate_limiter()


def test_gap_14_production_backup_monitoring_and_restore_evidence_exists():
    pytest.fail(
        "GAP-14 needs external evidence: production backup, monitoring, and a "
        "successful restore were not provided or tested."
    )


def test_gap_15_package_and_api_version_share_one_source():
    _test_package_version_uses_sdk_module_as_single_source()


def test_gap_16_optional_install_extras_declare_feature_dependencies():
    _test_optional_extras_declare_runtime_crypto_dependencies()


def test_gap_17_http_inputs_are_validated_before_processing():
    test_http_validation.test_create_mandate_rejects_invalid_request_shape(
        test_http_validation.TestClient(
            test_http_validation.create_app(
                api_authorizer=test_http_validation._allow_access,
                audit_sink=test_http_validation._discard_audit,
            )
        )
    )
    test_http_validation.test_pep_enforce_rejects_missing_required_fields(
        test_http_validation.TestClient(
            test_http_validation.create_app(
                api_authorizer=test_http_validation._allow_access,
                audit_sink=test_http_validation._discard_audit,
            )
        )
    )
    _test_budget_consumption_rejects_non_positive_amount()
    _test_batch_enforcement_rejects_malformed_item()
    _TestSchemaValidation().test_missing_parties()


def test_gap_18_repository_release_gates_are_present():
    workflow_dir = SDK_ROOT / ".github" / "workflows"
    changelog = SDK_ROOT / "CHANGELOG.md"
    workflow_files = (
        [*workflow_dir.glob("*.yml"), *workflow_dir.glob("*.yaml")]
        if workflow_dir.is_dir()
        else []
    )
    assert workflow_files, "GAP-18 remains open: no repository CI workflow was found."
    assert changelog.is_file(), "GAP-18 remains open: CHANGELOG.md was not found."


def test_gap_19_independent_interoperability_evidence_exists():
    pytest.fail(
        "GAP-19 remains open: no run against an independent SD-JWT, DID, or wallet "
        "implementation is available. Local-only tests are not external evidence."
    )


def test_gap_20_nested_action_fields_are_validated():
    policy = ActionPolicy(allowed_parameters=frozenset({"profile"}))
    errors = policy.validate(
        {"profile": {"display_name": "Agent", "email": "private@example.test"}}
    )
    assert errors, (
        "GAP-20 remains partly open: the top-level field is allowed, but its nested "
        "fields are not checked against an approved nested schema."
    )


def test_gap_21_data_access_export_deletion_and_retention_are_supported():
    test_privacy.test_privacy_service_exports_and_deletes_scoped_subject_data()
    test_privacy.test_privacy_service_applies_only_an_explicit_timezone_aware_policy()
    test_privacy.test_privacy_routes_require_permissions_and_use_verified_actor()
    test_privacy.test_privacy_routes_fail_closed_when_store_is_not_configured()
    test_privacy.test_privacy_routes_do_not_reveal_store_errors()
    pytest.fail(
        "GAP-21 SDK privacy interfaces and routes pass locally, but end-to-end coverage "
        "still needs the company's data-store adapter, approved retention policy, and "
        "tests across its databases, logs, backups, and external systems."
    )


def test_gap_22_legal_applicability_has_been_confirmed_by_owners():
    pytest.fail(
        "GAP-22 needs external confirmation from business/legal owners; a code test "
        "cannot determine which laws apply."
    )

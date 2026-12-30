"""Durable protocol-session and production-startup safeguards for GAP-11."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from gauth_core.vc.openid import OpenID4VCIssuer, OpenID4VPVerifier
from gauth_core.vc.session_store import InMemorySessionStore, SQLAlchemySessionStore


def test_in_memory_session_store_consumes_a_value_only_once():
    store = InMemorySessionStore()
    store.put("test", "nonce-1", {"purpose": "proof"}, expires_at=9999999999)

    status, value = store.consume_once("test", "nonce-1")
    replay_status, replay_value = store.consume_once("test", "nonce-1")

    assert (status, value) == ("consumed", {"purpose": "proof"})
    assert (replay_status, replay_value) == ("missing", None)


def test_in_memory_store_expires_records():
    store = InMemorySessionStore()
    store.put("test", "expired", {"purpose": "proof"}, expires_at=1)

    assert store.get("test", "expired") is None
    assert store.purge_expired("test", now=2) == 0


def test_protocol_state_is_shared_between_issuer_instances():
    store = InMemorySessionStore()
    issuer_one = OpenID4VCIssuer(
        session_store=store,
        require_status_list=False,
        production_mode=False,
    )
    issuer_two = OpenID4VCIssuer(
        session_store=store,
        require_status_list=False,
        production_mode=False,
    )
    mandate = {
        "mandate_id": "mandate-shared",
        "status": "ACTIVE",
        "parties": {"subject": "agent-1", "issued_by": "company"},
        "scope": {"governance_profile": "minimal", "phase": "build"},
        "requirements": {},
    }

    offer = issuer_one.create_credential_offer(mandate=mandate)
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = issuer_two.token_endpoint(code)
    credential = issuer_two.credential_endpoint(
        token["access_token"],
        c_nonce=token["c_nonce"],
    )

    assert "access_token" in token
    assert credential["format"] == "jwt_vc_json"
    assert "credential" in credential


def test_presentation_sessions_are_visible_to_another_verifier_instance():
    store = InMemorySessionStore()
    verifier_one = OpenID4VPVerifier(
        session_store=store,
        require_revocation_status=False,
        production_mode=False,
    )
    verifier_two = OpenID4VPVerifier(
        session_store=store,
        require_revocation_status=False,
        production_mode=False,
    )

    request = verifier_one.create_presentation_request()

    status = verifier_two.get_session_status(request["session_id"])
    assert status["status"] == "pending"
    assert status["session_id"] == request["session_id"]


def test_production_issuer_rejects_process_local_session_storage():
    with pytest.raises(ValueError, match="durable shared session_store"):
        OpenID4VCIssuer(
            production_mode=True,
            session_store=InMemorySessionStore(),
            signing_key=object(),
        )


def test_openid_components_are_production_safe_by_default():
    with pytest.raises(ValueError, match="durable shared session_store"):
        OpenID4VCIssuer()
    with pytest.raises(ValueError, match="durable shared session_store"):
        OpenID4VPVerifier()


def test_signing_key_provider_is_used_by_the_issuer():
    from cryptography.hazmat.primitives.asymmetric import ec

    class CompanyKeyProvider:
        def __init__(self):
            self.key = ec.generate_private_key(ec.SECP256R1())
            self.calls = []

        def get_signing_key(self, issuer_url, verification_method):
            self.calls.append((issuer_url, verification_method))
            return self.key

    class ApprovedTestSessionStore(InMemorySessionStore):
        durable = True
        production_ready = True

    provider = CompanyKeyProvider()
    issuer = OpenID4VCIssuer(
        issuer_url="https://issuer.example",
        verification_method="did:web:issuer.example#key-1",
        signing_key_provider=provider,
        session_store=ApprovedTestSessionStore(),
        production_mode=True,
    )
    assert issuer.verification_key.public_numbers() == provider.key.public_key().public_numbers()
    assert provider.calls == [
        ("https://issuer.example", "did:web:issuer.example#key-1")
    ]


def test_sqlalchemy_store_persists_records_between_instances(tmp_path):
    pytest.importorskip("sqlalchemy")
    database_url = f"sqlite:///{tmp_path / 'protocol-sessions.sqlite'}"
    first = SQLAlchemySessionStore(database_url)
    second = SQLAlchemySessionStore(database_url)
    try:
        first.put("issuer", "code-1", {"mandate_id": "mandate-1"}, expires_at=9999999999)
        assert second.get("issuer", "code-1") == {"mandate_id": "mandate-1"}
        assert second.merge("issuer", "code-1", {"consumed": True}) is True
        status, payload = first.consume_once("issuer", "code-1")
        assert status == "consumed"
        assert payload == {"mandate_id": "mandate-1", "consumed": True}
        assert second.get("issuer", "code-1") is None
    finally:
        first.close()
        second.close()


def test_sql_store_preserves_openid_flow_across_component_instances(tmp_path):
    pytest.importorskip("sqlalchemy")
    database_url = f"sqlite:///{tmp_path / 'openid-flow.sqlite'}"
    first_store = SQLAlchemySessionStore(database_url)
    second_store = SQLAlchemySessionStore(database_url)
    try:
        first_issuer = OpenID4VCIssuer(
            session_store=first_store,
            require_status_list=False,
            production_mode=False,
        )
        restarted_issuer = OpenID4VCIssuer(
            session_store=second_store,
            require_status_list=False,
            production_mode=False,
        )
        mandate = {
            "mandate_id": "mandate-persisted",
            "status": "ACTIVE",
            "parties": {"subject": "agent-1", "issued_by": "company"},
            "scope": {"governance_profile": "minimal", "phase": "build"},
            "requirements": {},
        }
        offer = first_issuer.create_credential_offer(mandate=mandate)
        code = offer["grants"][
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        ]["pre-authorized_code"]
        token = restarted_issuer.token_endpoint(code)
        issued = restarted_issuer.credential_endpoint(
            token["access_token"],
            c_nonce=token["c_nonce"],
        )
        assert "credential" in issued

        first_verifier = OpenID4VPVerifier(
            session_store=first_store,
            require_revocation_status=False,
            production_mode=False,
        )
        restarted_verifier = OpenID4VPVerifier(
            session_store=second_store,
            require_revocation_status=False,
            production_mode=False,
        )
        request = first_verifier.create_presentation_request()
        assert (
            restarted_verifier.get_session_status(request["session_id"])["status"]
            == "pending"
        )
    finally:
        first_store.close()
        second_store.close()


def test_production_app_rejects_sqlite_for_multi_worker_storage(tmp_path):
    pytest.importorskip("sqlalchemy")
    pytest.importorskip("fastapi")
    from cryptography.hazmat.primitives.asymmetric import ec

    from gauth_core.http.app import create_app
    from gauth_core.storage.sqlalchemy import SQLAlchemyMandateRepository

    database_url = f"sqlite:///{tmp_path / 'production-config.sqlite'}"
    repository = SQLAlchemyMandateRepository(database_url)
    session_store = SQLAlchemySessionStore(database_url)
    try:
        with pytest.raises(ValueError, match="PostgreSQL-backed mandate repository"):
            create_app(
                repository=repository,
                signing_key=ec.generate_private_key(ec.SECP256R1()),
                session_store=session_store,
            )
    finally:
        repository._engine.dispose()
        session_store.close()


@pytest.mark.skipif(
    not os.getenv("GAUTH_TEST_POSTGRES_URL")
    or os.getenv("GAUTH_RUN_POSTGRES_INTEGRATION") != "1",
    reason="A dedicated PostgreSQL test database is required for this concurrency check.",
)
def test_postgres_session_store_consumes_a_nonce_only_once():
    pytest.importorskip("sqlalchemy")
    database_url = os.environ["GAUTH_TEST_POSTGRES_URL"]
    if not database_url.startswith(("postgresql://", "postgresql+")):
        pytest.fail("GAUTH_TEST_POSTGRES_URL must use PostgreSQL.")
    store = SQLAlchemySessionStore(database_url)
    try:
        store.put(
            "gap11-postgres-test",
            "single-use-nonce",
            {"purpose": "test"},
            expires_at=9999999999,
        )
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(
                    lambda _: store.consume_once(
                        "gap11-postgres-test",
                        "single-use-nonce",
                    )[0],
                    range(8),
                )
            )
        assert results.count("consumed") == 1
        assert results.count("missing") == 7
    finally:
        store.close()

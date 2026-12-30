"""Remote issuer-signed revocation-list verification tests."""

from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from gauth_core.vc.openid import (
    OpenID4VCIssuer as _OpenID4VCIssuer,
    OpenID4VPVerifier as _OpenID4VPVerifier,
    TrustedIssuerRegistry,
)
from gauth_core.vc.revocation import RemoteStatusListVerifier, RevocationCheckError
from gauth_core.vc.serializer import create_data_integrity_proof
from gauth_core.vc.status_list import BitstringStatusList

ISSUER = "did:web:issuer.example.test"
STATUS_URL = "https://status.example.test/lists/current.json"


def OpenID4VCIssuer(*args, **kwargs):
    kwargs.setdefault("production_mode", False)
    return _OpenID4VCIssuer(*args, **kwargs)


def OpenID4VPVerifier(*args, **kwargs):
    kwargs.setdefault("production_mode", False)
    return _OpenID4VPVerifier(*args, **kwargs)


def _signed_status_list(
    status_list: BitstringStatusList,
    signing_key,
    *,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
) -> dict:
    now = datetime.now(timezone.utc)
    credential = status_list.to_status_list_credential(STATUS_URL, ISSUER)
    credential["validFrom"] = (valid_from or now).isoformat()
    credential["validUntil"] = (valid_until or now + timedelta(minutes=5)).isoformat()
    credential["proof"] = create_data_integrity_proof(
        credential,
        verification_method=f"{ISSUER}#key-1",
        signing_key=signing_key,
    )
    return credential


def _verifier(signing_key, document, *, fetch_count=None, max_age=300):
    registry = TrustedIssuerRegistry()
    registry.register(ISSUER, signing_key.public_key())

    def fetch(url):
        assert url == STATUS_URL
        if fetch_count is not None:
            fetch_count.append(url)
        return document

    return RemoteStatusListVerifier(
        resolve_public_key=registry.resolve,
        allowed_hosts_by_issuer={ISSUER: {"status.example.test"}},
        max_age_seconds=max_age,
        cache_ttl_seconds=30,
        fetcher=fetch,
    )


def _status_entry(index=5):
    return {
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": index,
        "statusListCredential": STATUS_URL,
    }


def test_remote_status_list_verifies_signature_and_accepts_active_index():
    key = ec.generate_private_key(ec.SECP256R1())
    status_list = BitstringStatusList(size=128)
    document = _signed_status_list(status_list, key)
    verifier = _verifier(key, document)

    result = verifier.check(_status_entry(), ISSUER)

    assert result["revoked"] is False
    assert result["cached"] is False
    assert verifier.check(_status_entry(), ISSUER)["cached"] is True


def test_cached_status_list_cannot_be_reused_for_a_different_issuer():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    different_issuer = "did:web:other-issuer.example.test"
    registry = TrustedIssuerRegistry()
    registry.register(ISSUER, signing_key.public_key())
    other_key = ec.generate_private_key(ec.SECP256R1())
    registry.register(different_issuer, other_key.public_key())
    document = _signed_status_list(BitstringStatusList(size=128), signing_key)
    verifier = RemoteStatusListVerifier(
        resolve_public_key=registry.resolve,
        allowed_hosts_by_issuer={
            ISSUER: {"status.example.test"},
            different_issuer: {"status.example.test"},
        },
        fetcher=lambda _url: document,
    )

    assert verifier.check(_status_entry(), ISSUER)["revoked"] is False
    with pytest.raises(RevocationCheckError, match="issuer does not match"):
        verifier.check(_status_entry(), different_issuer)


def test_remote_status_list_rejects_revoked_index():
    key = ec.generate_private_key(ec.SECP256R1())
    status_list = BitstringStatusList(size=128)
    status_list.set_status(5, True)
    document = _signed_status_list(status_list, key)

    result = _verifier(key, document).check(_status_entry(), ISSUER)

    assert result["revoked"] is True


def test_remote_status_list_rejects_tampered_signed_data():
    key = ec.generate_private_key(ec.SECP256R1())
    document = _signed_status_list(BitstringStatusList(size=128), key)
    document["credentialSubject"]["encodedList"] = BitstringStatusList(size=128).encode()
    document["credentialSubject"]["encodedList"] += "A"

    with pytest.raises(RevocationCheckError, match="signature verification failed"):
        _verifier(key, document).check(_status_entry(), ISSUER)


def test_remote_status_list_rejects_stale_snapshot():
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    document = _signed_status_list(
        BitstringStatusList(size=128),
        key,
        valid_from=now - timedelta(minutes=10),
        valid_until=now + timedelta(minutes=10),
    )

    with pytest.raises(RevocationCheckError, match="too old"):
        _verifier(key, document, max_age=60).check(_status_entry(), ISSUER)


def test_remote_status_list_rejects_unapproved_host_before_fetching():
    key = ec.generate_private_key(ec.SECP256R1())
    fetched = []
    verifier = _verifier(key, {}, fetch_count=fetched)
    entry = {**_status_entry(), "statusListCredential": "https://not-approved.example/list"}

    with pytest.raises(RevocationCheckError, match="approved HTTPS"):
        verifier.check(entry, ISSUER)

    assert fetched == []


def test_remote_status_list_rejects_unknown_issuer_key():
    key = ec.generate_private_key(ec.SECP256R1())
    document = _signed_status_list(BitstringStatusList(size=128), key)
    verifier = RemoteStatusListVerifier(
        resolve_public_key=lambda _method: None,
        allowed_hosts_by_issuer={ISSUER: {"status.example.test"}},
        fetcher=lambda _url: document,
    )

    with pytest.raises(RevocationCheckError, match="No trusted key"):
        verifier.check(_status_entry(), ISSUER)


def test_verifier_requires_status_entry_by_default():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    issuer = OpenID4VCIssuer(
        issuer_url="https://issuer.example.test",
        signing_key=signing_key,
        require_status_list=False,
    )
    offer = issuer.create_credential_offer(
        mandate={
            "mandate_id": "mandate-1",
            "parties": {"subject": "agent-1"},
            "scope": {"governance_profile": "minimal", "phase": "build"},
            "requirements": {},
            "budget_state": {},
        }
    )
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = issuer.token_endpoint(code)
    credential = issuer.credential_endpoint(
        token["access_token"],
        c_nonce=token["c_nonce"],
    )["credential"]
    verifier = OpenID4VPVerifier(
        trusted_issuers={issuer.issuer_did: issuer.verification_key},
    )
    request = verifier.create_presentation_request()

    result = verifier.submit_presentation(request["session_id"], credential)

    assert result["error"] == "revocation_status_missing"


def test_verifier_uses_remote_list_and_rejects_revoked_credential():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    issuer = OpenID4VCIssuer(
        issuer_url="https://issuer.example.test",
        signing_key=signing_key,
    )
    offer = issuer.create_credential_offer(
        mandate={
            "mandate_id": "mandate-2",
            "parties": {"subject": "agent-2"},
            "scope": {"governance_profile": "minimal", "phase": "build"},
            "requirements": {},
            "budget_state": {},
        }
    )
    code = offer["grants"][
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"]
    token = issuer.token_endpoint(code)
    credential = issuer.credential_endpoint(
        token["access_token"],
        c_nonce=token["c_nonce"],
        status_list_credential=STATUS_URL,
        status_list_index=5,
    )["credential"]
    status_list = BitstringStatusList(size=128)
    status_list.set_status(5, True)
    document = _signed_status_list(status_list, signing_key)
    verifier = OpenID4VPVerifier(
        trusted_issuers={issuer.issuer_did: issuer.verification_key},
        status_list_hosts_by_issuer={issuer.issuer_did: {"status.example.test"}},
        status_list_fetcher=lambda _url: document,
    )
    request = verifier.create_presentation_request()

    result = verifier.submit_presentation(request["session_id"], credential)

    assert result["verified"] is False
    assert result["error"] == "credential_revoked"


def test_local_unsigned_status_list_is_not_accepted_as_verifier_configuration():
    with pytest.raises(ValueError, match="Local status lists cannot establish"):
        OpenID4VPVerifier(status_list=BitstringStatusList(size=128))

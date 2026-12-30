"""Security tests for Gap 07 SD-JWT signing and verification."""

from __future__ import annotations

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from gauth_core.vc.sd_jwt import (
    create_openid4vci_proof,
    create_sd_jwt,
    create_sd_jwt_key_binding_presentation,
    verify_openid4vci_proof,
    verify_sd_jwt_disclosures,
)


ISSUER = "did:web:issuer.example.test"
KEY_ID = f"{ISSUER}#key-1"


def _payload(*, exp: int | None = None, issuer: str = ISSUER) -> dict:
    return {
        "iss": issuer,
        "exp": exp if exp is not None else int(time.time()) + 600,
        "credentialSubject": {
            "mandate_id": "mandate-42",
            "budget_cents": 5000,
            "profile": "standard",
        },
    }


def _issue(key, payload=None, **kwargs):
    return create_sd_jwt(
        payload or _payload(),
        redacted_claims=kwargs.pop("redacted_claims", ["budget_cents"]),
        signing_key=key,
        key_id=KEY_ID,
        **kwargs,
    )


def _verify(compact: str, key, *, now: int | None = None):
    return verify_sd_jwt_disclosures(
        compact,
        trusted_issuers={ISSUER: key.public_key()},
        now=now,
    )


def test_ct_g07_01_es256_signature_issuer_expiry_and_disclosure_verify():
    """A trusted, current credential with a valid disclosure verifies."""
    signing_key = ec.generate_private_key(ec.SECP256R1())
    issued = _issue(signing_key)
    jwt_header = issued["compact"].split("~", 1)[0].split(".", 1)[0]
    header = json.loads(
        base64.urlsafe_b64decode(jwt_header + "=" * ((4 - len(jwt_header) % 4) % 4))
    )

    result = _verify(issued["compact"], signing_key)

    assert header["typ"] == "dc+sd-jwt"
    assert result["valid"] is True
    assert result["issuer"] == ISSUER
    assert result["revealed_claims"] == {"budget_cents": 5000}
    assert result["disclosure_count"] == 1


def test_ct_g07_02_missing_signing_key_is_rejected():
    """The helper must never fall back to a placeholder or unsigned token."""
    with pytest.raises(ValueError, match="signing key is required"):
        create_sd_jwt(_payload(), redacted_claims=["budget_cents"])


def test_ct_g07_03_unknown_issuer_is_rejected():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    issued = _issue(signing_key, payload=_payload(issuer="did:web:unknown.example"))

    result = _verify(issued["compact"], signing_key)

    assert result["valid"] is False
    assert result["reason"] == "Issuer is not trusted"


def test_ct_g07_04_wrong_trusted_key_is_rejected():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    wrong_key = ec.generate_private_key(ec.SECP256R1())
    issued = _issue(signing_key)

    result = verify_sd_jwt_disclosures(
        issued["compact"],
        trusted_issuers={ISSUER: wrong_key.public_key()},
    )

    assert result["valid"] is False
    assert "signature" in result["reason"].lower()


def test_ct_g07_05_expired_credential_is_rejected():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    issued = _issue(signing_key, payload=_payload(exp=int(time.time()) + 5))

    result = _verify(issued["compact"], signing_key, now=int(time.time()) + 10)

    assert result["valid"] is False
    assert result["reason"] == "SD-JWT has expired"


def test_ct_g07_06_tampered_payload_is_rejected():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    compact = _issue(signing_key)["compact"]
    jwt_part, disclosures_part = compact.split("~", 1)
    header_part, payload_part, signature_part = jwt_part.split(".")
    payload = json.loads(base64.urlsafe_b64decode(payload_part + "=="))
    payload["credentialSubject"]["mandate_id"] = "changed-mandate"
    changed_payload = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode()
    ).rstrip(b"=").decode()
    tampered = f"{header_part}.{changed_payload}.{signature_part}~{disclosures_part}"

    result = _verify(tampered, signing_key)

    assert result["valid"] is False


def test_ct_g07_07_tampered_disclosure_is_rejected():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    compact = _issue(signing_key)["compact"]
    jwt_part, disclosure_part, _ = compact.split("~")
    altered_disclosure = base64.urlsafe_b64encode(
        json.dumps(["different-salt", "budget_cents", 1], separators=(",", ":")).encode()
    ).rstrip(b"=").decode()

    result = _verify(f"{jwt_part}~{altered_disclosure}~", signing_key)

    assert result["valid"] is False
    assert "digest" in result["reason"].lower()


def test_ct_g07_08_signed_credential_can_hide_all_disclosures():
    """An undisclosed claim remains hidden while the signed credential verifies."""
    signing_key = ec.generate_private_key(ec.SECP256R1())
    issued = _issue(signing_key, disclosed_claims=[])

    result = _verify(issued["compact"], signing_key)

    assert result["valid"] is True
    assert result["disclosure_count"] == 0
    assert result["revealed_claims"] == {}


def test_ct_g07_09_expired_credential_cannot_be_created():
    signing_key = ec.generate_private_key(ec.SECP256R1())

    with pytest.raises(ValueError, match="expiry must be in the future"):
        _issue(signing_key, payload=_payload(exp=int(time.time()) - 10))


def test_ct_g07_10_openid4vci_holder_proof_checks_key_nonce_audience_and_age():
    holder_key = ec.generate_private_key(ec.SECP256R1())
    now = int(time.time())
    compact = create_openid4vci_proof(
        holder_key,
        nonce="nonce-123",
        audience="https://issuer.example.test",
        issued_at=now,
    )

    public_jwk = verify_openid4vci_proof(
        {"proof_type": "jwt", "jwt": compact},
        expected_nonce="nonce-123",
        expected_audience="https://issuer.example.test",
        now=now,
    )

    assert public_jwk["kty"] == "EC"
    assert public_jwk["crv"] == "P-256"
    assert "d" not in public_jwk
    with pytest.raises(ValueError, match="nonce does not match"):
        verify_openid4vci_proof(
            {"proof_type": "jwt", "jwt": compact},
            expected_nonce="wrong",
            expected_audience="https://issuer.example.test",
            now=now,
        )


def test_ct_g07_11_key_binding_presentation_checks_holder_and_selective_claims():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    holder_key = ec.generate_private_key(ec.SECP256R1())
    issued = create_sd_jwt(
        _payload(),
        redacted_claims=["budget_cents", "profile"],
        signing_key=signing_key,
        key_id=KEY_ID,
        holder_public_key=holder_key.public_key(),
    )
    now = int(time.time())
    presentation = create_sd_jwt_key_binding_presentation(
        issued["compact"],
        holder_key,
        nonce="verifier-nonce",
        audience="https://verifier.example.test",
        disclosures=[issued["disclosures"][0]],
        issued_at=now,
    )

    result = verify_sd_jwt_disclosures(
        presentation,
        trusted_issuers={ISSUER: signing_key.public_key()},
        expected_nonce="verifier-nonce",
        expected_audience="https://verifier.example.test",
        require_key_binding=True,
        now=now,
    )

    assert result["valid"] is True
    assert result["holder_bound"] is True
    assert result["revealed_claims"] == {"budget_cents": 5000}
    assert result["disclosure_count"] == 1


def test_ct_g07_12_holder_binding_rejects_wrong_nonce_audience_and_missing_proof():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    holder_key = ec.generate_private_key(ec.SECP256R1())
    issued = create_sd_jwt(
        _payload(),
        redacted_claims=["budget_cents"],
        signing_key=signing_key,
        holder_public_key=holder_key.public_key(),
    )
    presentation = create_sd_jwt_key_binding_presentation(
        issued["compact"],
        holder_key,
        nonce="correct-nonce",
        audience="https://verifier.example.test",
    )

    wrong_nonce = verify_sd_jwt_disclosures(
        presentation,
        trusted_issuers={ISSUER: signing_key.public_key()},
        expected_nonce="wrong-nonce",
        expected_audience="https://verifier.example.test",
    )
    wrong_audience = verify_sd_jwt_disclosures(
        presentation,
        trusted_issuers={ISSUER: signing_key.public_key()},
        expected_nonce="correct-nonce",
        expected_audience="https://other-verifier.example.test",
    )
    no_proof = verify_sd_jwt_disclosures(
        issued["compact"],
        trusted_issuers={ISSUER: signing_key.public_key()},
        require_key_binding=True,
    )

    assert wrong_nonce["valid"] is False
    assert wrong_audience["valid"] is False
    assert no_proof["valid"] is False


def test_ct_g07_13_holder_cannot_bind_with_a_different_private_key():
    signing_key = ec.generate_private_key(ec.SECP256R1())
    bound_holder_key = ec.generate_private_key(ec.SECP256R1())
    other_key = ec.generate_private_key(ec.SECP256R1())
    issued = create_sd_jwt(
        _payload(),
        signing_key=signing_key,
        holder_public_key=bound_holder_key.public_key(),
    )

    with pytest.raises(ValueError, match="does not match"):
        create_sd_jwt_key_binding_presentation(
            issued["compact"],
            other_key,
            nonce="nonce",
            audience="https://verifier.example.test",
        )

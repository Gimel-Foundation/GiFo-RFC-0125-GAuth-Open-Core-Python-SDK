"""SD-JWT creation and verification using RFC 9901 disclosures and JWS ES256."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import time
from collections.abc import Mapping
from typing import Any


def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _base64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("base64url value must be a non-empty string")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("base64url value must contain ASCII characters") from exc
    if any(byte not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for byte in encoded):
        raise ValueError("invalid base64url characters")
    padded = encoded + b"=" * ((4 - len(encoded) % 4) % 4)
    return base64.b64decode(padded, altchars=b"-_", validate=True)


def _jose_modules() -> tuple[Any, Any]:
    try:
        from joserfc import jws
        from joserfc.jwk import ECKey
    except ImportError as exc:
        raise ImportError(
            "SD-JWT signing requires the VC extra: install gauth-core[vc]"
        ) from exc
    return jws, ECKey


def _as_p256_key(value: Any, *, private: bool) -> Any:
    _, ECKey = _jose_modules()
    try:
        key = value if isinstance(value, ECKey) else ECKey.import_key(value)
        public_parameters = key.as_dict(private=False)
    except Exception as exc:
        raise ValueError("SD-JWT requires a valid P-256 EC key") from exc

    if public_parameters.get("crv") != "P-256":
        raise ValueError("SD-JWT ES256 requires a P-256 EC key")
    if private:
        try:
            private_parameters = key.as_dict(private=True)
        except Exception as exc:
            raise ValueError("SD-JWT signing requires an EC private key") from exc
        if not private_parameters.get("d"):
            raise ValueError("SD-JWT signing requires an EC private key")
    return key


def _numeric_date(value: Any, claim_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{claim_name} must be a finite JWT NumericDate")
    return float(value)


def _create_disclosure(claim_name: str, claim_value: Any) -> tuple[str, str]:
    disclosure = json.dumps(
        [secrets.token_urlsafe(16), claim_name, claim_value],
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    encoded = _base64url_encode(disclosure.encode("utf-8"))
    digest = _base64url_encode(hashlib.sha256(encoded.encode("ascii")).digest())
    return encoded, digest


def _find_credential_subject(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    subject = payload.get("credentialSubject")
    if isinstance(subject, dict):
        return "credentialSubject", subject
    vc = payload.get("vc")
    if isinstance(vc, dict) and isinstance(vc.get("credentialSubject"), dict):
        return "vc", vc["credentialSubject"]
    raise ValueError("credentialSubject must be an object")


def create_sd_jwt(
    vc_payload: dict[str, Any],
    disclosed_claims: list[str] | None = None,
    redacted_claims: list[str] | None = None,
    *,
    signing_key: Any | None = None,
    key_id: str | None = None,
    holder_public_key: Any | None = None,
) -> dict[str, Any]:
    """Create an ES256-signed SD-JWT.

    The issuer claim ``iss``, a future ``exp`` NumericDate, and an explicit
    P-256 private signing key are required. There is no unsigned or placeholder
    signature mode. ``disclosed_claims`` selects which redacted claims appear
    in the returned compact presentation; all disclosure strings are also
    returned so a holder can create another presentation.
    """
    if not isinstance(vc_payload, dict):
        raise ValueError("SD-JWT payload must be an object")
    if signing_key is None:
        raise ValueError("SD-JWT signing key is required")
    issuer = vc_payload.get("iss")
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("SD-JWT issuer claim 'iss' is required")
    expiry = _numeric_date(vc_payload.get("exp"), "exp")
    if expiry <= time.time():
        raise ValueError("SD-JWT expiry must be in the future")
    if "nbf" in vc_payload:
        not_before = _numeric_date(vc_payload["nbf"], "nbf")
        if not_before > time.time():
            raise ValueError("SD-JWT is not valid before its nbf time")
    if key_id is not None and (not isinstance(key_id, str) or not key_id):
        raise ValueError("key_id must be a non-empty string when provided")

    redacted = redacted_claims or []
    if not isinstance(redacted, list) or any(not isinstance(name, str) or not name for name in redacted):
        raise ValueError("redacted_claims must be a list of non-empty claim names")
    if len(set(redacted)) != len(redacted):
        raise ValueError("redacted_claims cannot contain duplicates")

    subject_location, original_subject = _find_credential_subject(vc_payload)
    if "_sd" in original_subject:
        raise ValueError("credentialSubject already contains the reserved _sd claim")
    if "_sd_alg" in vc_payload:
        raise ValueError("payload already contains the reserved _sd_alg claim")
    if "cnf" in vc_payload:
        raise ValueError("pass holder_public_key instead of supplying cnf directly")

    issuer_payload = dict(vc_payload)
    if holder_public_key is not None:
        holder_key = _as_p256_key(holder_public_key, private=False)
        issuer_payload["cnf"] = {"jwk": holder_key.as_dict(private=False)}

    missing_claims = [name for name in redacted if name not in original_subject]
    if missing_claims:
        raise ValueError(f"cannot redact missing credentialSubject claim: {missing_claims[0]}")

    disclosures_by_claim: dict[str, str] = {}
    digest_by_claim: dict[str, str] = {}
    for name in redacted:
        disclosure, digest = _create_disclosure(name, original_subject[name])
        disclosures_by_claim[name] = disclosure
        digest_by_claim[name] = digest

    subject = {
        name: value for name, value in original_subject.items()
        if name not in disclosures_by_claim
    }
    if disclosures_by_claim:
        subject["_sd"] = list(digest_by_claim.values())
        issuer_payload["_sd_alg"] = "sha-256"
    if subject_location == "credentialSubject":
        issuer_payload["credentialSubject"] = subject
    else:
        updated_vc = dict(vc_payload["vc"])
        updated_vc["credentialSubject"] = subject
        issuer_payload["vc"] = updated_vc

    if disclosed_claims is None:
        selected_claims = list(redacted)
    else:
        if not isinstance(disclosed_claims, list) or any(
            not isinstance(name, str) or not name for name in disclosed_claims
        ):
            raise ValueError("disclosed_claims must be a list of non-empty claim names")
        if len(set(disclosed_claims)) != len(disclosed_claims):
            raise ValueError("disclosed_claims cannot contain duplicates")
        if not set(disclosed_claims).issubset(disclosures_by_claim):
            raise ValueError("disclosed_claims must be selected from redacted_claims")
        selected_claims = disclosed_claims

    try:
        payload_bytes = json.dumps(
            issuer_payload,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("SD-JWT payload must contain only JSON-compatible values") from exc

    jws, _ = _jose_modules()
    jose_key = _as_p256_key(signing_key, private=True)
    protected: dict[str, str] = {"alg": "ES256", "typ": "dc+sd-jwt"}
    if key_id:
        protected["kid"] = key_id
    compact_jwt = jws.serialize_compact(protected, payload_bytes, jose_key)

    all_disclosures = [disclosures_by_claim[name] for name in redacted]
    selected_disclosures = [disclosures_by_claim[name] for name in selected_claims]
    compact = compact_jwt + "".join(f"~{disclosure}" for disclosure in selected_disclosures) + "~"
    return {
        "compact": compact,
        "disclosures": all_disclosures,
        "sd_digests": [digest_by_claim[name] for name in redacted],
        "holder_binding": "jwk" if holder_public_key is not None else None,
    }


def create_sd_jwt_key_binding_presentation(
    sd_jwt: str,
    holder_signing_key: Any,
    *,
    nonce: str,
    audience: str,
    disclosures: list[str] | None = None,
    issued_at: int | None = None,
) -> str:
    """Attach an RFC 9901 KB-JWT to a credential bound to the holder key."""
    if not isinstance(sd_jwt, str) or not sd_jwt.endswith("~"):
        raise ValueError("SD-JWT must end with '~' before adding key binding")
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("key-binding nonce is required")
    if not isinstance(audience, str) or not audience:
        raise ValueError("key-binding audience is required")

    sd_parts = sd_jwt.split("~")
    jwt_part = sd_parts[0]
    available_disclosures = [part for part in sd_parts[1:-1] if part]
    if disclosures is None:
        selected_disclosures = available_disclosures
    else:
        if not isinstance(disclosures, list) or any(
            not isinstance(item, str) or not item for item in disclosures
        ):
            raise ValueError("disclosures must be a list of encoded disclosure strings")
        if len(set(disclosures)) != len(disclosures):
            raise ValueError("disclosures cannot contain duplicates")
        if not set(disclosures).issubset(available_disclosures):
            raise ValueError("selected disclosure was not issued in this SD-JWT")
        selected_disclosures = disclosures
    holder_key = _as_p256_key(holder_signing_key, private=True)
    jwt_parts = jwt_part.split(".")
    if len(jwt_parts) != 3:
        raise ValueError("SD-JWT contains a malformed issuer JWS")
    try:
        issuer_payload = json.loads(_base64url_decode(jwt_parts[1]).decode("utf-8"))
        holder_jwk = issuer_payload["cnf"]["jwk"]
    except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("SD-JWT is not bound to a holder key") from exc

    actual_jwk = holder_key.as_dict(private=False)
    if not isinstance(holder_jwk, dict) or any(
        holder_jwk.get(name) != actual_jwk.get(name)
        for name in ("kty", "crv", "x", "y")
    ):
        raise ValueError("Holder signing key does not match the SD-JWT cnf key")

    known_digests: set[str] = set()
    if not _collect_sd_digests(issuer_payload, known_digests):
        raise ValueError("SD-JWT has malformed disclosure digests")
    for disclosure in selected_disclosures:
        digest = _base64url_encode(hashlib.sha256(disclosure.encode("ascii")).digest())
        if digest not in known_digests:
            raise ValueError("Selected disclosure does not match a signed digest")

    selective_sd_jwt = jwt_part + "".join(
        f"~{disclosure}" for disclosure in selected_disclosures
    ) + "~"
    jws, _ = _jose_modules()
    binding_iat = int(time.time()) if issued_at is None else issued_at
    if isinstance(binding_iat, bool) or not isinstance(binding_iat, int):
        raise ValueError("issued_at must be an integer JWT NumericDate")
    payload = {
        "iat": binding_iat,
        "aud": audience,
        "nonce": nonce,
        "sd_hash": _base64url_encode(
            hashlib.sha256(selective_sd_jwt.encode("ascii")).digest()
        ),
    }
    compact_kb_jwt = jws.serialize_compact(
        {"alg": "ES256", "typ": "kb+jwt"},
        json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        holder_key,
    )
    return f"{selective_sd_jwt}{compact_kb_jwt}"


def create_openid4vci_proof(
    holder_signing_key: Any,
    *,
    nonce: str,
    audience: str,
    issued_at: int | None = None,
) -> str:
    """Create an ES256 OpenID4VCI JWT proof for a holder key."""
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("OpenID4VCI proof nonce is required")
    if not isinstance(audience, str) or not audience:
        raise ValueError("OpenID4VCI proof audience is required")
    proof_iat = int(time.time()) if issued_at is None else issued_at
    if isinstance(proof_iat, bool) or not isinstance(proof_iat, int):
        raise ValueError("issued_at must be an integer JWT NumericDate")
    holder_key = _as_p256_key(holder_signing_key, private=True)
    jws, _ = _jose_modules()
    return jws.serialize_compact(
        {
            "alg": "ES256",
            "typ": "openid4vci-proof+jwt",
            "jwk": holder_key.as_dict(private=False),
        },
        json.dumps(
            {"aud": audience, "iat": proof_iat, "nonce": nonce},
            separators=(",", ":"),
        ).encode("utf-8"),
        holder_key,
    )


def verify_openid4vci_proof(
    proof: dict[str, Any] | None,
    *,
    expected_nonce: str,
    expected_audience: str,
    now: int | float | None = None,
    max_age_seconds: int = 300,
) -> dict[str, str]:
    """Verify an OpenID4VCI JWT proof and return its public holder JWK."""
    if not isinstance(proof, dict) or proof.get("proof_type") != "jwt":
        raise ValueError("A JWT holder proof is required")
    compact = proof.get("jwt")
    if not isinstance(compact, str) or not compact:
        raise ValueError("JWT holder proof is missing")
    if not expected_nonce or not expected_audience:
        raise ValueError("Expected nonce and issuer audience are required")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds <= 0:
        raise ValueError("Proof maximum age must be a positive integer")

    parts = compact.split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("Malformed JWT holder proof")
    try:
        header = json.loads(_base64url_decode(parts[0]).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("Malformed JWT holder-proof header") from exc
    if (
        not isinstance(header, dict)
        or header.get("typ") != "openid4vci-proof+jwt"
        or header.get("alg") != "ES256"
    ):
        raise ValueError("Only ES256 openid4vci-proof+jwt proofs are accepted")
    holder_jwk = header.get("jwk")
    if not isinstance(holder_jwk, dict) or "d" in holder_jwk:
        raise ValueError("JWT holder proof must contain a public JWK")

    try:
        jws, _ = _jose_modules()
        holder_key = _as_p256_key(holder_jwk, private=False)
        verified = jws.deserialize_compact(compact, holder_key, algorithms=["ES256"])
        payload = json.loads(verified.payload.decode("utf-8"))
    except ImportError:
        raise
    except Exception as exc:
        raise ValueError("JWT holder-proof signature is invalid") from exc
    if not isinstance(payload, dict):
        raise ValueError("JWT holder-proof payload must be an object")
    if payload.get("nonce") != expected_nonce:
        raise ValueError("JWT holder-proof nonce does not match")
    if payload.get("aud") != expected_audience:
        raise ValueError("JWT holder-proof audience does not match")
    issued_at = _numeric_date(payload.get("iat"), "holder-proof iat")
    current_time = time.time() if now is None else _numeric_date(now, "now")
    if issued_at > current_time + 60 or current_time - issued_at > max_age_seconds:
        raise ValueError("JWT holder proof is outside the accepted time window")
    return holder_key.as_dict(private=False)


def _collect_sd_digests(value: Any, digests: set[str]) -> bool:
    if isinstance(value, dict):
        if "_sd" in value:
            entries = value["_sd"]
            if not isinstance(entries, list) or any(
                not isinstance(digest, str) or not digest for digest in entries
            ):
                return False
            if len(set(entries)) != len(entries):
                return False
            digests.update(entries)
        return all(_collect_sd_digests(child, digests) for child in value.values())
    if isinstance(value, list):
        return all(_collect_sd_digests(child, digests) for child in value)
    return True


def _invalid(reason: str) -> dict[str, Any]:
    return {
        "valid": False,
        "reason": reason,
        "claims": {},
        "revealed_claims": {},
        "disclosure_count": 0,
        "verified_disclosures": [],
        "holder_bound": False,
    }


def verify_sd_jwt_disclosures(
    sd_jwt_compact: str,
    trusted_issuers: Mapping[str, Any] | None = None,
    *,
    now: int | float | None = None,
    expected_nonce: str | None = None,
    expected_audience: str | None = None,
    require_key_binding: bool = False,
    max_key_binding_age_seconds: int = 300,
) -> dict[str, Any]:
    """Verify the ES256 issuer signature, issuer trust, expiry, and disclosures.

    ``trusted_issuers`` maps an exact JWT ``iss`` value to its configured
    public key. Signature validity alone does not make an issuer trusted.
    """
    if not isinstance(sd_jwt_compact, str) or not sd_jwt_compact:
        return _invalid("Empty SD-JWT")
    if not isinstance(trusted_issuers, Mapping) or not trusted_issuers:
        return _invalid("Trusted issuer keys are required")

    parts = sd_jwt_compact.split("~")
    jwt_part = parts[0]
    has_key_binding = not sd_jwt_compact.endswith("~")
    key_binding_jwt = parts[-1] if has_key_binding else None
    disclosures = [part for part in parts[1:-1] if part]
    jwt_parts = jwt_part.split(".")
    if len(jwt_parts) != 3 or not all(jwt_parts):
        return _invalid("Malformed compact JWS")

    try:
        untrusted_header = json.loads(_base64url_decode(jwt_parts[0]).decode("utf-8"))
        untrusted_payload = json.loads(_base64url_decode(jwt_parts[1]).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _invalid("Malformed JWS header or payload")
    if not isinstance(untrusted_header, dict) or not isinstance(untrusted_payload, dict):
        return _invalid("JWS header and payload must be objects")
    if untrusted_header.get("alg") != "ES256" or untrusted_header.get("typ") != "dc+sd-jwt":
        return _invalid("Only ES256 dc+sd-jwt tokens are accepted")

    issuer = untrusted_payload.get("iss")
    if not isinstance(issuer, str) or not issuer:
        return _invalid("Issuer claim 'iss' is missing")
    public_key = trusted_issuers.get(issuer)
    if public_key is None:
        return _invalid("Issuer is not trusted")

    try:
        jws, _ = _jose_modules()
        jose_key = _as_p256_key(public_key, private=False)
        verified_jws = jws.deserialize_compact(
            jwt_part,
            jose_key,
            algorithms=["ES256"],
        )
        payload = json.loads(verified_jws.payload.decode("utf-8"))
    except ImportError:
        raise
    except Exception:
        return _invalid("JWS signature is invalid")
    if not isinstance(payload, dict) or payload.get("iss") != issuer:
        return _invalid("Signed issuer does not match the trusted issuer")

    try:
        expiry = _numeric_date(payload.get("exp"), "exp")
        current_time = time.time() if now is None else _numeric_date(now, "now")
        if current_time >= expiry:
            return _invalid("SD-JWT has expired")
        if "nbf" in payload and current_time < _numeric_date(payload["nbf"], "nbf"):
            return _invalid("SD-JWT is not yet valid")
    except ValueError as exc:
        return _invalid(str(exc))

    sd_digests: set[str] = set()
    if not _collect_sd_digests(payload, sd_digests):
        return _invalid("Malformed _sd digest list")
    if sd_digests and payload.get("_sd_alg") != "sha-256":
        return _invalid("Unsupported or missing _sd_alg")
    if disclosures and not sd_digests:
        return _invalid("Disclosures were supplied but the signed payload has no _sd digests")

    if (
        isinstance(max_key_binding_age_seconds, bool)
        or not isinstance(max_key_binding_age_seconds, int)
        or max_key_binding_age_seconds <= 0
    ):
        return _invalid("Key-binding maximum age must be a positive integer")

    revealed_claims: dict[str, Any] = {}
    verified_disclosures: list[dict[str, Any]] = []
    seen_disclosures: set[str] = set()
    for disclosure in disclosures:
        if disclosure in seen_disclosures:
            return _invalid("Duplicate disclosure")
        seen_disclosures.add(disclosure)
        digest = _base64url_encode(hashlib.sha256(disclosure.encode("ascii")).digest())
        if digest not in sd_digests:
            return _invalid("Disclosure digest is not present in the signed payload")
        try:
            disclosure_data = json.loads(_base64url_decode(disclosure).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return _invalid("Disclosure is not valid base64url-encoded JSON")
        if (
            not isinstance(disclosure_data, list)
            or len(disclosure_data) != 3
            or not isinstance(disclosure_data[0], str)
            or not disclosure_data[0]
            or not isinstance(disclosure_data[1], str)
            or not disclosure_data[1]
        ):
            return _invalid("Disclosure must be a [salt, claim name, claim value] array")
        _, claim_name, claim_value = disclosure_data
        if claim_name in revealed_claims:
            return _invalid("Duplicate disclosed claim name")
        revealed_claims[claim_name] = claim_value
        verified_disclosures.append(
            {
                "disclosure": disclosure,
                "digest": digest,
                "in_sd": True,
                "claim_name": claim_name,
            }
        )

    holder_bound = False
    confirmation = payload.get("cnf")
    holder_jwk = confirmation.get("jwk") if isinstance(confirmation, dict) else None
    if has_key_binding:
        if not isinstance(holder_jwk, dict) or "d" in holder_jwk:
            return _invalid("Key-binding JWT requires a public cnf.jwk holder key")
        if not expected_nonce or not expected_audience:
            return _invalid("Expected nonce and audience are required to verify holder binding")
        try:
            kb_parts = key_binding_jwt.split(".") if isinstance(key_binding_jwt, str) else []
            if len(kb_parts) != 3 or not all(kb_parts):
                return _invalid("Malformed key-binding JWT")
            kb_header = json.loads(_base64url_decode(kb_parts[0]).decode("utf-8"))
            if (
                not isinstance(kb_header, dict)
                or kb_header.get("typ") != "kb+jwt"
                or kb_header.get("alg") != "ES256"
            ):
                return _invalid("Only ES256 kb+jwt holder proofs are accepted")
            holder_key = _as_p256_key(holder_jwk, private=False)
            verified_kb = jws.deserialize_compact(
                key_binding_jwt,
                holder_key,
                algorithms=["ES256"],
            )
            kb_payload = json.loads(verified_kb.payload.decode("utf-8"))
            if not isinstance(kb_payload, dict):
                return _invalid("Key-binding JWT payload must be an object")
            kb_iat = _numeric_date(kb_payload.get("iat"), "key-binding iat")
            current_time = time.time() if now is None else _numeric_date(now, "now")
            if kb_iat > current_time + 60 or current_time - kb_iat > max_key_binding_age_seconds:
                return _invalid("Key-binding JWT is outside the accepted time window")
            if kb_payload.get("aud") != expected_audience:
                return _invalid("Key-binding JWT audience does not match")
            if kb_payload.get("nonce") != expected_nonce:
                return _invalid("Key-binding JWT nonce does not match")
            sd_jwt_without_kb = "~".join(parts[:-1]) + "~"
            expected_sd_hash = _base64url_encode(
                hashlib.sha256(sd_jwt_without_kb.encode("ascii")).digest()
            )
            if kb_payload.get("sd_hash") != expected_sd_hash:
                return _invalid("Key-binding JWT sd_hash does not match the presentation")
            holder_bound = True
        except ImportError:
            raise
        except Exception:
            return _invalid("Key-binding JWT signature or claims are invalid")
    elif holder_jwk is not None or require_key_binding:
        return _invalid("This credential requires a valid holder key-binding JWT")

    return {
        "valid": True,
        "issuer": issuer,
        "expires_at": expiry,
        "claims": payload,
        "revealed_claims": revealed_claims,
        "disclosure_count": len(disclosures),
        "verified_disclosures": verified_disclosures,
        "sd_alg": payload.get("_sd_alg", "sha-256"),
        "holder_bound": holder_bound,
    }

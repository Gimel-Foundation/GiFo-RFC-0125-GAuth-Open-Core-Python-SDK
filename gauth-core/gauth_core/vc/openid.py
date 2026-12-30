"""OpenID4VCI/VP credential exchange — RFC 0116 §7 interoperability."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from gauth_core.vc.serializer import (
    create_data_integrity_proof,
    poa_to_vc,
    verify_data_integrity_proof,
)
from gauth_core.vc.status_list import BitstringStatusList
from gauth_core.utils.checksums import compute_scope_checksum
from gauth_core.vc.revocation import RemoteStatusListVerifier, RevocationCheckError, StatusListFetcher
from gauth_core.vc.key_provider import SigningKeyProvider
from gauth_core.vc.session_store import (
    InMemorySessionStore,
    SessionStore,
    SessionStoreMapping,
)
from gauth_core.vc.sd_jwt import (
    create_sd_jwt,
    verify_openid4vci_proof,
    verify_sd_jwt_disclosures,
)


SD_JWT_CREDENTIAL_CONFIGURATION_ID = "GAuthPoACredential-SDJWT"
SD_JWT_CREDENTIAL_TYPE = "GAuthPoACredential"


class _NonceStore:

    def __init__(
        self,
        default_ttl: int = 300,
        session_store: SessionStore | None = None,
        namespace: str = "gauth:nonce",
    ) -> None:
        self._store = session_store or InMemorySessionStore()
        self._namespace = namespace
        self._used_namespace = f"{namespace}:used"
        self._default_ttl = default_ttl

    def issue(self, ttl: int | None = None) -> tuple[str, int]:
        nonce = f"c_nonce_{secrets.token_urlsafe(24)}"
        effective_ttl = ttl or self._default_ttl
        expires_at = time.time() + effective_ttl
        self._store.put(
            self._namespace,
            nonce,
            {"issued_at": time.time(), "expires_at": expires_at},
            expires_at=expires_at,
        )
        return nonce, effective_ttl

    def validate_and_consume(self, nonce: str) -> dict[str, Any]:
        status, value = self._store.consume_once(self._namespace, nonce)
        if status == "consumed":
            expires_at = value.get("expires_at") if value else None
            self._store.put(
                self._used_namespace,
                nonce,
                {"used": True},
                expires_at=expires_at,
            )
            return {"valid": True}
        if status == "expired":
            return {"valid": False, "reason": "nonce_expired"}
        if self._store.get(self._used_namespace, nonce) is not None:
            return {"valid": False, "reason": "nonce_replay"}
        return {"valid": False, "reason": "nonce_unknown"}

    def cleanup_expired(self) -> int:
        return (
            self._store.purge_expired(self._namespace)
            + self._store.purge_expired(self._used_namespace)
        )


class TrustedIssuerRegistry:

    def __init__(self) -> None:
        self._keys: dict[str, Any] = {}

    def register(self, issuer_did: str, public_key: Any) -> None:
        self._keys[issuer_did] = public_key

    def resolve(self, verification_method: str) -> Any | None:
        did = verification_method.split("#")[0] if "#" in verification_method else verification_method
        return self._keys.get(did)


class CredentialMandateError(ValueError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def _validate_issuable_mandate(mandate: Any, expected_id: str = "") -> str | None:
    if not isinstance(mandate, dict):
        return "Mandate was not found in the configured repository"
    if expected_id and mandate.get("mandate_id") != expected_id:
        return "Mandate record does not match the requested ID"
    if mandate.get("status") != "ACTIVE":
        return "Mandate must be active before credential issuance"

    expires_at = mandate.get("expires_at")
    if isinstance(expires_at, str):
        try:
            expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError:
            return "Mandate expiry is invalid"
    if not isinstance(expires_at, datetime):
        return "Mandate expiry is missing or invalid"
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= datetime.now(timezone.utc):
        return "Mandate has expired"

    scope = mandate.get("scope")
    checksum = mandate.get("scope_checksum", "")
    if (
        not isinstance(scope, dict)
        or not scope.get("governance_profile")
        or not scope.get("phase")
        or not checksum
    ):
        return "Mandate has no valid permission scope"
    try:
        if compute_scope_checksum(scope) != checksum:
            return "Mandate permission scope checksum is invalid"
    except (TypeError, ValueError):
        return "Mandate permission scope is invalid"
    return None


class OpenID4VCIssuer:

    def __init__(
        self,
        issuer_url: str = "https://gauth.gimel.foundation",
        signing_key: Any | None = None,
        verification_method: str = "",
        nonce_ttl: int = 300,
        mandate_loader: Any | None = None,
        status_list_credential_url: str = "",
        status_index_allocator: Callable[[str, str], int] | None = None,
        require_status_list: bool = True,
        enable_sd_jwt: bool = False,
        sd_jwt_redacted_claims: tuple[str, ...] | list[str] | None = None,
        proof_max_age_seconds: int = 300,
        session_store: SessionStore | None = None,
        signing_key_provider: SigningKeyProvider | None = None,
        production_mode: bool = True,
    ) -> None:
        self._issuer_url = issuer_url
        self._session_store = session_store or InMemorySessionStore()
        if production_mode and not self._session_store.durable:
            raise ValueError(
                "Production OpenID4VCI requires a durable shared session_store"
            )
        if production_mode and not getattr(self._session_store, "production_ready", False):
            raise ValueError(
                "Production OpenID4VCI requires a PostgreSQL-backed session_store"
            )
        if signing_key is not None and signing_key_provider is not None:
            raise ValueError("Provide signing_key or signing_key_provider, not both")
        if signing_key_provider is not None:
            signing_key = signing_key_provider.get_signing_key(
                issuer_url,
                verification_method,
            )
        if production_mode and signing_key is None:
            raise ValueError(
                "Production OpenID4VCI requires a signing key from approved key storage"
            )
        if enable_sd_jwt and signing_key is None:
            raise ValueError(
                "SD-JWT issuance requires an explicit issuer signing key; "
                "temporary keys are not accepted for this format"
            )
        if isinstance(proof_max_age_seconds, bool) or not isinstance(proof_max_age_seconds, int) or proof_max_age_seconds <= 0:
            raise ValueError("proof_max_age_seconds must be a positive integer")
        if sd_jwt_redacted_claims is not None and (
            not isinstance(sd_jwt_redacted_claims, (tuple, list))
            or any(not isinstance(name, str) or not name for name in sd_jwt_redacted_claims)
            or len(set(sd_jwt_redacted_claims)) != len(sd_jwt_redacted_claims)
        ):
            raise ValueError("sd_jwt_redacted_claims must contain unique non-empty claim names")
        if signing_key is None:
            from cryptography.hazmat.primitives.asymmetric import ec
            self._signing_key = ec.generate_private_key(ec.SECP256R1())
        else:
            self._signing_key = signing_key
        self._verification_method = verification_method
        self._mandate_loader = mandate_loader
        self._status_list_credential_url = status_list_credential_url
        self._status_index_allocator = status_index_allocator
        self._require_status_list = require_status_list
        self._sd_jwt_enabled = enable_sd_jwt
        self._sd_jwt_redacted_claims = (
            tuple(sd_jwt_redacted_claims)
            if sd_jwt_redacted_claims is not None
            else None
        )
        self._proof_max_age_seconds = proof_max_age_seconds
        self._sd_jwt_vct = f"{issuer_url.rstrip('/')}/vct/{SD_JWT_CREDENTIAL_TYPE}"
        self._nonces = _NonceStore(
            default_ttl=nonce_ttl,
            session_store=self._session_store,
            namespace="gauth:vci:nonce",
        )
        self._codes = SessionStoreMapping(self._session_store, "gauth:vci:code")
        self._tokens = SessionStoreMapping(self._session_store, "gauth:vci:token")

    @property
    def verification_key(self) -> Any:
        return self._signing_key.public_key()

    @property
    def issuer_did(self) -> str:
        return f"did:web:{self._issuer_url.replace('https://', '').replace('http://', '')}"

    def create_credential_offer(
        self,
        mandate: dict[str, Any] | None = None,
        credential_type: str = "GAuthPoACredential",
        grant_type: str = "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        mandate_id: str = "",
    ) -> dict[str, Any]:
        if credential_type == SD_JWT_CREDENTIAL_CONFIGURATION_ID and not self._sd_jwt_enabled:
            raise CredentialMandateError(
                409,
                "SD-JWT credential issuance is not enabled by trusted issuer configuration",
            )
        mandate_id = mandate_id or (mandate or {}).get("mandate_id", "")
        if self._mandate_loader is not None:
            if not mandate_id:
                raise CredentialMandateError(422, "A mandate ID is required")
            mandate = self._load_current_mandate(mandate_id)
        elif not isinstance(mandate, dict):
            raise CredentialMandateError(422, "A mandate record is required")

        offer_id = f"offer_{uuid.uuid4().hex[:12]}"
        pre_auth_code = f"code_{secrets.token_urlsafe(24)}"

        code_expires_at = time.time() + 600
        self._codes[pre_auth_code] = {
            "mandate_id": mandate_id,
            "mandate": mandate if self._mandate_loader is None else None,
            "credential_type": credential_type,
            "created_at": time.time(),
            "expires_at": code_expires_at,
        }

        offer = {
            "credential_issuer": self._issuer_url,
            "credential_configuration_ids": [credential_type],
            "grants": {
                grant_type: {
                    "pre-authorized_code": pre_auth_code,
                },
            },
        }
        return {"offer_id": offer_id, **offer}

    def cleanup_expired(self) -> int:
        """Remove expired issuer-side protocol records from the configured store."""
        return (
            self._nonces.cleanup_expired()
            + self._codes.cleanup_expired()
            + self._tokens.cleanup_expired()
        )

    def get_issuer_metadata(self) -> dict[str, Any]:
        configurations = {
            "GAuthPoACredential": {
                "format": "jwt_vc_json",
                "scope": "gauth_poa",
                "cryptographic_binding_methods_supported": ["did:key", "did:web"],
                "credential_signing_alg_values_supported": ["ES256"],
                "credential_definition": {
                    "type": ["VerifiableCredential", "GAuthPoACredential"],
                },
            },
        }
        if self._sd_jwt_enabled:
            configurations[SD_JWT_CREDENTIAL_CONFIGURATION_ID] = {
                "format": "dc+sd-jwt",
                "scope": "gauth_poa_sd_jwt",
                "vct": self._sd_jwt_vct,
                "cryptographic_binding_methods_supported": ["jwk"],
                "credential_signing_alg_values_supported": ["ES256"],
                "proof_types_supported": {
                    "jwt": {
                        "proof_signing_alg_values_supported": ["ES256"],
                    },
                },
            }
        metadata = {
            "credential_issuer": self._issuer_url,
            "credential_endpoint": f"{self._issuer_url}/gauth/vci/v1/credentials",
            "token_endpoint": f"{self._issuer_url}/gauth/vci/v1/token",
            "credential_configurations_supported": configurations,
            "display": [{"name": "GAuth Open Core", "locale": "en-US"}],
        }
        if self._sd_jwt_enabled:
            metadata["nonce_endpoint"] = f"{self._issuer_url}/gauth/vci/v1/nonce"
        return metadata

    def nonce_endpoint(self) -> dict[str, Any]:
        nonce, nonce_ttl = self._nonces.issue()
        return {"c_nonce": nonce, "c_nonce_expires_in": nonce_ttl}

    def token_endpoint(self, pre_authorized_code: str) -> dict[str, Any]:
        code_entry = self._codes.consume_once(pre_authorized_code)
        if not code_entry:
            return {"error": "invalid_grant", "error_description": "Unknown pre-authorized code"}

        access_token = f"tok_{secrets.token_urlsafe(24)}"
        c_nonce, c_nonce_ttl = self._nonces.issue()

        self._tokens[access_token] = {
            "mandate_id": code_entry.get("mandate_id", ""),
            "mandate": code_entry["mandate"],
            "credential_type": code_entry["credential_type"],
            "created_at": time.time(),
            "expires_at": time.time() + 3600,
        }

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "c_nonce": c_nonce,
            "c_nonce_expires_in": c_nonce_ttl,
        }

    def credential_endpoint(
        self,
        access_token: str,
        c_nonce: str = "",
        credential_type: str = "",
        proof: dict[str, Any] | None = None,
        issuer_did: str = "",
        status_list_credential: str = "",
        status_list_index: int = 0,
        proofs: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        token_entry = self._tokens.get(access_token)
        if not token_entry:
            return {"error": "invalid_token", "error_description": "Unknown or expired access token"}
        if time.time() > token_entry["expires_at"]:
            self._tokens.pop(access_token, None)
            return {"error": "invalid_token", "error_description": "Access token expired"}
        issued_configuration = token_entry.get("credential_type", "GAuthPoACredential")
        if credential_type and credential_type != issued_configuration:
            return {
                "error": "invalid_request",
                "error_description": "Credential request does not match the approved offer",
            }
        if (
            issued_configuration == SD_JWT_CREDENTIAL_CONFIGURATION_ID
            and not self._sd_jwt_enabled
        ):
            return {
                "error": "invalid_request",
                "error_description": "SD-JWT credential issuance is not enabled",
            }
        if (
            issued_configuration == SD_JWT_CREDENTIAL_CONFIGURATION_ID
            and issuer_did
            and issuer_did != self.issuer_did
        ):
            return {
                "error": "invalid_request",
                "error_description": "SD-JWT issuer identity is fixed by trusted issuer configuration",
            }

        if not c_nonce:
            return {
                "error": "invalid_proof",
                "error_description": "c_nonce is required for credential issuance",
                "c_nonce_error": "nonce_missing",
            }
        holder_public_jwk: dict[str, str] | None = None
        if issued_configuration == SD_JWT_CREDENTIAL_CONFIGURATION_ID:
            effective_proof = proof
            if proofs is not None:
                if proof is not None:
                    return {
                        "error": "invalid_request",
                        "error_description": "Use either proof or proofs, not both",
                    }
                if not isinstance(proofs, dict) or set(proofs) != {"jwt"}:
                    return {
                        "error": "invalid_proof",
                        "error_description": "Only the JWT holder-proof type is supported",
                    }
                jwt_proofs = proofs.get("jwt")
                if not isinstance(jwt_proofs, list) or len(jwt_proofs) != 1:
                    return {
                        "error": "invalid_proof",
                        "error_description": "Exactly one JWT proof is required",
                    }
                effective_proof = {"proof_type": "jwt", "jwt": jwt_proofs[0]}
            try:
                holder_public_jwk = verify_openid4vci_proof(
                    effective_proof,
                    expected_nonce=c_nonce,
                    expected_audience=self._issuer_url,
                    max_age_seconds=self._proof_max_age_seconds,
                )
            except ValueError as exc:
                return {
                    "error": "invalid_proof",
                    "error_description": str(exc),
                }

        nonce_result = self._nonces.validate_and_consume(c_nonce)
        if not nonce_result["valid"]:
            return {
                "error": "invalid_proof",
                "error_description": f"Nonce validation failed: {nonce_result['reason']}",
                "c_nonce_error": nonce_result["reason"],
            }

        mandate = token_entry.get("mandate")
        if self._mandate_loader is not None:
            try:
                mandate = self._load_current_mandate(token_entry.get("mandate_id", ""))
            except CredentialMandateError as exc:
                if exc.status_code == 503:
                    return {"error": "temporarily_unavailable", "error_description": str(exc)}
                return {"error": "invalid_grant", "error_description": str(exc)}
        if not isinstance(mandate, dict):
            return {"error": "invalid_grant", "error_description": "No approved mandate is attached to this offer"}
        effective_issuer = issuer_did or self.issuer_did
        credential_id = f"urn:uuid:{uuid.uuid4()}"
        if self._require_status_list:
            if not status_list_credential:
                if not self._status_list_credential_url or self._status_index_allocator is None:
                    return {
                        "error": "temporarily_unavailable",
                        "error_description": "Issuer revocation status allocation is not configured",
                    }
                try:
                    allocated_index = self._status_index_allocator(
                        mandate.get("mandate_id", ""),
                        credential_id,
                    )
                except Exception:
                    return {
                        "error": "temporarily_unavailable",
                        "error_description": "Issuer could not allocate a revocation status index",
                    }
                if isinstance(allocated_index, bool) or not isinstance(allocated_index, int) or allocated_index < 0:
                    return {
                        "error": "temporarily_unavailable",
                        "error_description": "Issuer returned an invalid revocation status index",
                    }
                status_list_credential = self._status_list_credential_url
                status_list_index = allocated_index
            parsed_status_url = urlsplit(status_list_credential)
            if (
                parsed_status_url.scheme != "https"
                or not parsed_status_url.hostname
                or parsed_status_url.username is not None
                or parsed_status_url.password is not None
                or parsed_status_url.fragment
                or parsed_status_url.port not in (None, 443)
            ):
                return {
                    "error": "temporarily_unavailable",
                    "error_description": "Issuer status-list URL is not a valid HTTPS URL",
                }
            if isinstance(status_list_index, bool) or not isinstance(status_list_index, int) or status_list_index < 0:
                return {
                    "error": "temporarily_unavailable",
                    "error_description": "Issuer status-list index is invalid",
                }

        vc = poa_to_vc(
            mandate,
            issuer_did=effective_issuer,
            status_list_credential=status_list_credential,
            status_list_index=status_list_index,
        )
        vc["id"] = credential_id

        if issued_configuration == SD_JWT_CREDENTIAL_CONFIGURATION_ID:
            validation_error = _validate_issuable_mandate(mandate)
            if validation_error:
                return {
                    "error": "invalid_grant",
                    "error_description": validation_error,
                }
            subject = vc.get("credentialSubject")
            if not isinstance(subject, dict) or holder_public_jwk is None:
                return {
                    "error": "invalid_request",
                    "error_description": "SD-JWT issuance requires a credential subject and holder proof",
                }
            expires_at = mandate.get("expires_at")
            if isinstance(expires_at, str):
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if not isinstance(expires_at, datetime):
                return {
                    "error": "invalid_grant",
                    "error_description": "Mandate expiry is missing or invalid",
                }
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)

            sd_payload: dict[str, Any] = {
                "iss": effective_issuer,
                "iat": int(time.time()),
                "exp": int(expires_at.timestamp()),
                "vct": self._sd_jwt_vct,
                "credentialType": SD_JWT_CREDENTIAL_TYPE,
                "credentialSubject": subject,
            }
            status_entry = vc.get("credentialStatus")
            if isinstance(status_entry, dict):
                sd_payload["status"] = {
                    "status_list": {
                        "idx": status_entry.get("statusListIndex"),
                        "uri": status_entry.get("statusListCredential"),
                    },
                }
            redacted_claims = (
                list(subject)
                if self._sd_jwt_redacted_claims is None
                else list(self._sd_jwt_redacted_claims)
            )
            try:
                sd_credential = create_sd_jwt(
                    sd_payload,
                    redacted_claims=redacted_claims,
                    signing_key=self._signing_key,
                    key_id=self._verification_method or f"{effective_issuer}#key-1",
                    holder_public_key=holder_public_jwk,
                )
            except (TypeError, ValueError) as exc:
                return {
                    "error": "invalid_request",
                    "error_description": f"SD-JWT credential could not be created: {exc}",
                }

            new_nonce, new_nonce_ttl = self._nonces.issue()
            return {
                "format": "dc+sd-jwt",
                "credential": sd_credential["compact"],
                "c_nonce": new_nonce,
                "c_nonce_expires_in": new_nonce_ttl,
            }

        proof_obj = create_data_integrity_proof(
            vc,
            verification_method=self._verification_method or f"{effective_issuer}#key-1",
            signing_key=self._signing_key,
        )
        vc["proof"] = proof_obj

        new_nonce, new_nonce_ttl = self._nonces.issue()

        return {
            "format": "jwt_vc_json",
            "credential": vc,
            "c_nonce": new_nonce,
            "c_nonce_expires_in": new_nonce_ttl,
        }

    def _load_current_mandate(self, mandate_id: str) -> dict[str, Any]:
        try:
            mandate = self._mandate_loader(mandate_id)
        except Exception as exc:
            raise CredentialMandateError(503, "Mandate storage could not be reached") from exc
        error = _validate_issuable_mandate(mandate, expected_id=mandate_id)
        if error:
            status_code = 404 if mandate is None else 409
            raise CredentialMandateError(status_code, error)
        return mandate


def create_verifiable_presentation(
    vc: dict[str, Any],
    challenge: str,
    holder_did: str = "",
    signing_key: Any | None = None,
) -> dict[str, Any]:
    vp: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "verifiableCredential": [vc],
    }
    if holder_did:
        vp["holder"] = holder_did

    vp_without_proof = dict(vp)
    proof_obj = create_data_integrity_proof(
        vp_without_proof,
        verification_method=f"{holder_did}#key-1" if holder_did else "",
        signing_key=signing_key,
        challenge=challenge,
        proof_purpose="authentication",
    )
    vp["proof"] = proof_obj
    return vp


class OpenID4VPVerifier:

    def __init__(
        self,
        verifier_url: str = "https://gauth.gimel.foundation/verify",
        status_list: BitstringStatusList | None = None,
        session_ttl: int = 600,
        trusted_issuers: TrustedIssuerRegistry | Mapping[str, Any] | None = None,
        trusted_presenters: Mapping[str, Any] | None = None,
        status_list_hosts_by_issuer: Mapping[str, set[str] | frozenset[str]] | None = None,
        status_list_fetcher: StatusListFetcher | None = None,
        status_list_max_age_seconds: int = 300,
        status_list_cache_ttl_seconds: int = 30,
        require_revocation_status: bool = True,
        session_store: SessionStore | None = None,
        production_mode: bool = True,
    ) -> None:
        if status_list is not None:
            raise ValueError(
                "Local status lists cannot establish current issuer status; "
                "configure status_list_hosts_by_issuer and a remote fetch policy"
            )
        self._session_store = session_store or InMemorySessionStore()
        if production_mode and not self._session_store.durable:
            raise ValueError(
                "Production OpenID4VP requires a durable shared session_store"
            )
        if production_mode and not getattr(self._session_store, "production_ready", False):
            raise ValueError(
                "Production OpenID4VP requires a PostgreSQL-backed session_store"
            )
        self._verifier_url = verifier_url
        self._nonces = _NonceStore(
            default_ttl=session_ttl,
            session_store=self._session_store,
            namespace="gauth:vp:nonce",
        )
        self._sessions = SessionStoreMapping(
            self._session_store,
            "gauth:vp:session",
        )
        self._session_ttl = session_ttl
        self._trusted_issuers = (
            trusted_issuers
            if isinstance(trusted_issuers, TrustedIssuerRegistry)
            else TrustedIssuerRegistry()
        )
        if isinstance(trusted_issuers, Mapping):
            for issuer_did, public_key in trusted_issuers.items():
                self._trusted_issuers.register(issuer_did, public_key)
        self._trusted_presenters = TrustedIssuerRegistry()
        for presenter_did, public_key in (trusted_presenters or {}).items():
            self._trusted_presenters.register(presenter_did, public_key)
        self._require_revocation_status = require_revocation_status
        self._revocation_verifier = (
            RemoteStatusListVerifier(
                resolve_public_key=self._trusted_issuers.resolve,
                allowed_hosts_by_issuer=status_list_hosts_by_issuer or {},
                max_age_seconds=status_list_max_age_seconds,
                cache_ttl_seconds=status_list_cache_ttl_seconds,
                fetcher=status_list_fetcher,
            )
            if status_list_hosts_by_issuer is not None
            else None
        )

    def cleanup_expired(self) -> int:
        """Remove expired verifier nonces and presentation sessions."""
        return self._nonces.cleanup_expired() + self._sessions.cleanup_expired()

    def register_trusted_issuer(self, issuer_did: str, public_key: Any) -> None:
        self._trusted_issuers.register(issuer_did, public_key)

    def register_trusted_presenter(self, presenter_did: str, public_key: Any) -> None:
        self._trusted_presenters.register(presenter_did, public_key)

    def create_presentation_request(
        self,
        credential_types: list[str] | None = None,
        purpose: str = "GAuth PoA verification",
    ) -> dict[str, Any]:
        if credential_types is None:
            credential_types = ["GAuthPoACredential"]

        session_id = f"vp_{uuid.uuid4().hex[:12]}"
        nonce, nonce_ttl = self._nonces.issue(ttl=self._session_ttl)

        request = {
            "session_id": session_id,
            "presentation_definition": {
                "id": f"pd_{uuid.uuid4().hex[:8]}",
                "input_descriptors": [
                    {
                        "id": f"id_{i}",
                        "name": ctype,
                        "purpose": purpose,
                        "constraints": {
                            "fields": [
                                {
                                    "path": ["$.type"],
                                    "filter": {
                                        "type": "array",
                                        "contains": {"const": ctype},
                                    },
                                },
                            ],
                        },
                    }
                    for i, ctype in enumerate(credential_types)
                ],
                "format": {
                    "jwt_vc_json": {"alg": ["ES256"]},
                    "jwt_vp_json": {"alg": ["ES256"]},
                    "dc+sd-jwt": {
                        "sd-jwt_alg_values": ["ES256"],
                        "kb-jwt_alg_values": ["ES256"],
                    },
                },
            },
            "nonce": nonce,
            "nonce_expires_in": nonce_ttl,
            "response_uri": f"{self._verifier_url}/gauth/vp/v1/presentation-requests/{session_id}/response",
            "response_mode": "direct_post",
        }

        self._sessions[session_id] = {
            "status": "pending",
            "nonce": nonce,
            "credential_types": credential_types,
            "created_at": time.time(),
            "expires_at": time.time() + self._session_ttl,
        }

        return request

    def submit_presentation(
        self,
        session_id: str,
        vp_token: dict[str, Any] | str,
        presentation_submission: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._sessions.get(session_id)
        if not session:
            return {"verified": False, "error": "session_not_found"}

        if time.time() > session["expires_at"]:
            session["status"] = "expired"
            return {"verified": False, "error": "session_expired"}

        nonce = session["nonce"]
        nonce_result = self._nonces.validate_and_consume(nonce)
        if not nonce_result["valid"]:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": f"nonce_{nonce_result['reason']}",
                "nonce_error": nonce_result["reason"],
            }

        if isinstance(vp_token, str):
            return self._verify_sd_jwt_presentation(session_id, session, vp_token, nonce)
        if not isinstance(vp_token, dict):
            session["status"] = "rejected"
            return {"verified": False, "error": "vp_token_must_be_object_or_sd_jwt"}

        vp_types = vp_token.get("type", [])
        is_vp_wrapper = "VerifiablePresentation" in vp_types

        if is_vp_wrapper:
            return self._verify_vp_wrapper(session_id, session, vp_token, nonce)
        else:
            return self._verify_bare_vc(session_id, session, vp_token)

    def _verify_sd_jwt_presentation(
        self,
        session_id: str,
        session: dict[str, Any],
        sd_jwt_presentation: str,
        nonce: str,
    ) -> dict[str, Any]:
        try:
            issuer_jwt = sd_jwt_presentation.split("~", 1)[0]
            jwt_parts = issuer_jwt.split(".")
            if len(jwt_parts) != 3:
                raise ValueError("Malformed issuer JWS")
            payload_segment = jwt_parts[1]
            payload_segment += "=" * ((4 - len(payload_segment) % 4) % 4)
            untrusted_claims = json.loads(
                base64.urlsafe_b64decode(payload_segment).decode("utf-8")
            )
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            session["status"] = "rejected"
            return {"verified": False, "error": "malformed_sd_jwt"}
        if not isinstance(untrusted_claims, dict):
            session["status"] = "rejected"
            return {"verified": False, "error": "malformed_sd_jwt"}

        issuer = untrusted_claims.get("iss")
        issuer_key = self._trusted_issuers.resolve(issuer) if isinstance(issuer, str) else None
        if issuer_key is None:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "No trusted issuer key available for SD-JWT verification",
            }
        verified = verify_sd_jwt_disclosures(
            sd_jwt_presentation,
            trusted_issuers={issuer: issuer_key},
            expected_nonce=nonce,
            expected_audience=self._verifier_url,
            require_key_binding=True,
        )
        if not verified.get("valid") or not verified.get("holder_bound"):
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": verified.get("reason", "Holder binding did not verify"),
            }

        claims = verified.get("claims", {})
        credential_type = claims.get("credentialType")
        expected_types = session.get("credential_types", [])
        if credential_type not in expected_types:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "credential_type_mismatch",
                "expected_types": expected_types,
                "received_type": credential_type,
            }

        status = claims.get("status")
        status_list = status.get("status_list") if isinstance(status, dict) else None
        if isinstance(status_list, dict):
            status_entry = {
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListCredential": status_list.get("uri"),
                "statusListIndex": status_list.get("idx"),
            }
            revocation_error = self._check_credential_status(
                session,
                {"credentialStatus": status_entry},
                issuer,
            )
            if revocation_error:
                return revocation_error
        elif self._require_revocation_status:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "revocation_status_missing",
                "proof_error": "SD-JWT VC has no supported status-list claim",
            }

        session["status"] = "verified"
        session["vp_token"] = sd_jwt_presentation
        return {
            "verified": True,
            "session_id": session_id,
            "credential_types_verified": [credential_type],
            "issuer": issuer,
            "proof_mode": "sd-jwt-key-binding",
            "holder_bound": True,
            "disclosures_verified": verified.get("disclosure_count", 0),
        }

    def _verify_vp_wrapper(
        self,
        session_id: str,
        session: dict[str, Any],
        vp: dict[str, Any],
        nonce: str,
    ) -> dict[str, Any]:
        vp_proof = vp.get("proof", {})
        if not isinstance(vp_proof, dict):
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "VP must include a proof",
            }

        if vp_proof.get("challenge") != nonce:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "VP proof challenge must match session nonce",
            }

        holder = vp.get("holder", "")
        verification_method = vp_proof.get("verificationMethod", "")
        presenter_did = (
            verification_method.split("#", 1)[0]
            if isinstance(verification_method, str)
            else ""
        )
        if (
            not holder
            or holder != presenter_did
            or vp_proof.get("proofPurpose") != "authentication"
        ):
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "VP holder, verification method, and authentication proof must match",
            }

        presenter_key = self._trusted_presenters.resolve(verification_method)
        if presenter_key is None:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "No trusted presenter key is configured",
            }

        vp_verify_result = verify_data_integrity_proof(vp, verification_key=presenter_key)
        if not vp_verify_result["verified"]:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": f"VP proof invalid: {vp_verify_result.get('reason', '')}",
            }

        vcs = vp.get("verifiableCredential", [])
        if not vcs:
            session["status"] = "rejected"
            return {"verified": False, "error": "no_credentials_in_presentation"}

        all_matched_types: list[str] = []
        for vc in vcs:
            if not isinstance(vc, dict):
                session["status"] = "rejected"
                return {"verified": False, "error": "invalid_credential_in_presentation"}

            vc_proof = vc.get("proof", {})
            if not isinstance(vc_proof, dict):
                session["status"] = "rejected"
                return {"verified": False, "error": "proof_verification_failed", "proof_error": "VC must include a proof"}
            vm = vc_proof.get("verificationMethod", "")
            vc_issuer = vc.get("issuer", {})
            vc_issuer_id = vc_issuer.get("id", "") if isinstance(vc_issuer, dict) else vc_issuer
            vm_issuer = vm.split("#", 1)[0] if isinstance(vm, str) else ""
            if (
                not vm_issuer
                or vc_issuer_id != vm_issuer
                or vc_proof.get("proofPurpose") != "assertionMethod"
            ):
                session["status"] = "rejected"
                return {
                    "verified": False,
                    "error": "proof_verification_failed",
                    "proof_error": "VC issuer, verification method, and assertion proof must match",
                }
            vc_key = self._trusted_issuers.resolve(vm)
            if vc_key is None:
                session["status"] = "rejected"
                return {
                    "verified": False,
                    "error": "proof_verification_failed",
                    "proof_error": "No trusted issuer key available for VC verification",
                }

            vc_verify = verify_data_integrity_proof(vc, verification_key=vc_key)
            if not vc_verify["verified"]:
                session["status"] = "rejected"
                return {
                    "verified": False,
                    "error": "proof_verification_failed",
                    "proof_error": f"VC proof invalid: {vc_verify.get('reason', '')}",
                }

            revocation_error = self._check_credential_status(session, vc, vc_issuer_id)
            if revocation_error:
                return revocation_error

            vc_types = vc.get("type", [])
            expected = session.get("credential_types", [])
            for t in expected:
                if t in vc_types and t not in all_matched_types:
                    all_matched_types.append(t)

        expected_types = session.get("credential_types", [])
        if not all_matched_types:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "credential_type_mismatch",
                "expected_types": expected_types,
                "received_types": [t for vc in vcs if isinstance(vc, dict) for t in vc.get("type", [])],
            }

        session["status"] = "verified"
        session["vp_token"] = vp

        return {
            "verified": True,
            "session_id": session_id,
            "credential_types_verified": all_matched_types,
            "proof_mode": vp_verify_result.get("mode", ""),
            "cryptosuite": vp_verify_result.get("cryptosuite", ""),
        }

    def _verify_bare_vc(
        self,
        session_id: str,
        session: dict[str, Any],
        vc: dict[str, Any],
    ) -> dict[str, Any]:
        vc_proof = vc.get("proof", {})
        if not isinstance(vc_proof, dict):
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "VC must include a proof",
            }
        vm = vc_proof.get("verificationMethod", "")
        vc_issuer = vc.get("issuer", {})
        vc_issuer_id = vc_issuer.get("id", "") if isinstance(vc_issuer, dict) else vc_issuer
        vm_issuer = vm.split("#", 1)[0] if isinstance(vm, str) else ""
        if (
            not vm_issuer
            or vc_issuer_id != vm_issuer
            or vc_proof.get("proofPurpose") != "assertionMethod"
        ):
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "VC issuer, verification method, and assertion proof must match",
            }

        effective_key = self._trusted_issuers.resolve(vm)
        if effective_key is None:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": "No trusted issuer key available for verification",
            }

        verification_result = verify_data_integrity_proof(vc, verification_key=effective_key)
        if not verification_result["verified"]:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "proof_verification_failed",
                "proof_error": verification_result.get("reason", ""),
            }

        revocation_error = self._check_credential_status(session, vc, vc_issuer_id)
        if revocation_error:
            return revocation_error

        vc_types = vc.get("type", [])
        expected_types = session.get("credential_types", [])
        matched_types = [t for t in expected_types if t in vc_types]

        if not matched_types:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "credential_type_mismatch",
                "expected_types": expected_types,
                "received_types": vc_types,
            }

        session["status"] = "verified"
        session["vp_token"] = vc

        return {
            "verified": True,
            "session_id": session_id,
            "credential_types_verified": matched_types,
            "proof_mode": verification_result.get("mode", ""),
            "cryptosuite": verification_result.get("cryptosuite", ""),
        }

    def _check_credential_status(
        self,
        session: dict[str, Any],
        credential: dict[str, Any],
        expected_issuer: str,
    ) -> dict[str, Any] | None:
        status_entry = credential.get("credentialStatus")
        if status_entry is None:
            if self._require_revocation_status:
                session["status"] = "rejected"
                return {
                    "verified": False,
                    "error": "revocation_status_missing",
                    "proof_error": "Credential has no revocation status entry",
                }
            return None
        if not isinstance(status_entry, Mapping):
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "revocation_check_failed",
                "proof_error": "Credential status entry is malformed",
            }
        if self._revocation_verifier is None:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "revocation_check_unavailable",
                "proof_error": "No trusted remote status-list configuration is available",
            }
        try:
            result = self._revocation_verifier.check(status_entry, expected_issuer)
        except RevocationCheckError as exc:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "revocation_check_failed",
                "proof_error": str(exc),
            }
        if result["revoked"]:
            session["status"] = "rejected"
            return {
                "verified": False,
                "error": "credential_revoked",
                "revocation_reason": result["reason"],
            }
        session["revocation_check"] = result
        return None

    def get_session_status(self, session_id: str) -> dict[str, Any]:
        session = self._sessions.get(session_id)
        if not session:
            return {"error": "Session not found"}
        return {
            "session_id": session_id,
            "status": session.get("status", "unknown"),
        }


OpenID4VCIStub = OpenID4VCIssuer
OpenID4VPStub = OpenID4VPVerifier

"""Remote, signed Bitstring Status List checks."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from gauth_core.vc.serializer import verify_data_integrity_proof
from gauth_core.vc.status_list import BitstringStatusList

StatusListFetcher = Callable[[str], Mapping[str, Any]]
PublicKeyResolver = Callable[[str], Any | None]

_MAX_STATUS_LIST_CREDENTIAL_BYTES = 1_048_576
_MAX_DECODED_STATUS_LIST_BYTES = 2 * 1024 * 1024


class RevocationCheckError(ValueError):
    """Raised when the SDK cannot safely establish current revocation status."""


@dataclass(frozen=True)
class _CachedList:
    bitstring: BitstringStatusList
    expires_at: float


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class RemoteStatusListVerifier:
    """Fetch and verify fresh, issuer-signed status-list credentials.

    The host allowlist is keyed by issuer DID so a credential cannot direct the
    verifier to an arbitrary URL. A custom fetcher can integrate with a company
    proxy, but the SDK still validates the URL and returned signed credential.
    """

    def __init__(
        self,
        *,
        resolve_public_key: PublicKeyResolver,
        allowed_hosts_by_issuer: Mapping[str, set[str] | frozenset[str]],
        max_age_seconds: int = 300,
        cache_ttl_seconds: int = 30,
        timeout_seconds: float = 3.0,
        max_credential_bytes: int = _MAX_STATUS_LIST_CREDENTIAL_BYTES,
        max_decoded_list_bytes: int = _MAX_DECODED_STATUS_LIST_BYTES,
        fetcher: StatusListFetcher | None = None,
    ) -> None:
        if max_age_seconds <= 0:
            raise ValueError("Maximum status-list age must be positive")
        if cache_ttl_seconds < 0:
            raise ValueError("Status-list cache TTL cannot be negative")
        if timeout_seconds <= 0:
            raise ValueError("Status-list fetch timeout must be positive")
        self._resolve_public_key = resolve_public_key
        self._allowed_hosts_by_issuer = {
            issuer: frozenset(host.lower().rstrip(".") for host in hosts)
            for issuer, hosts in allowed_hosts_by_issuer.items()
        }
        self._max_age_seconds = max_age_seconds
        self._cache_ttl_seconds = cache_ttl_seconds
        self._timeout_seconds = timeout_seconds
        self._max_credential_bytes = max_credential_bytes
        self._max_decoded_list_bytes = max_decoded_list_bytes
        self._fetcher = fetcher or self._fetch_https_json
        self._cache: dict[tuple[str, str], _CachedList] = {}

    def check(self, status_entry: Mapping[str, Any], expected_issuer: str) -> dict[str, Any]:
        if status_entry.get("type") != "BitstringStatusListEntry":
            raise RevocationCheckError("Unsupported credential status entry type")
        if status_entry.get("statusPurpose") != "revocation":
            raise RevocationCheckError("Credential status purpose must be revocation")

        url = status_entry.get("statusListCredential")
        if not isinstance(url, str) or not url:
            raise RevocationCheckError("Credential has no status-list URL")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError as exc:
            raise RevocationCheckError("Status-list URL is malformed") from exc
        allowed_hosts = self._allowed_hosts_by_issuer.get(expected_issuer, frozenset())
        host = (parsed.hostname or "").lower().rstrip(".")
        if (
            parsed.scheme != "https"
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or port not in (None, 443)
            or host not in allowed_hosts
        ):
            raise RevocationCheckError("Status-list URL is not an approved HTTPS location for this issuer")

        index = status_entry.get("statusListIndex")
        if isinstance(index, str) and index.isascii() and index.isdigit():
            index = int(index)
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise RevocationCheckError("Credential status-list index is invalid")

        cache_key = (expected_issuer, url)
        cached = self._cache.get(cache_key)
        now_monotonic = time.monotonic()
        if cached is not None and now_monotonic < cached.expires_at:
            bitstring = cached.bitstring
            from_cache = True
        else:
            if cached is not None:
                self._cache.pop(cache_key, None)
            try:
                credential = self._fetcher(url)
            except RevocationCheckError:
                raise
            except Exception as exc:
                raise RevocationCheckError("Could not fetch the approved status-list URL") from exc
            bitstring, cache_for = self._validate_status_list(credential, url, expected_issuer)
            from_cache = False
            if cache_for > 0:
                self._cache[cache_key] = _CachedList(bitstring, now_monotonic + cache_for)

        try:
            revoked = bitstring.get_status(index)
        except ValueError as exc:
            raise RevocationCheckError("Credential status index is outside the published list") from exc
        return {
            "revoked": revoked,
            "index": index,
            "reason": "Credential is revoked" if revoked else "",
            "credential_url": url,
            "cached": from_cache,
        }

    def _validate_status_list(
        self,
        credential: Mapping[str, Any],
        requested_url: str,
        expected_issuer: str,
    ) -> tuple[BitstringStatusList, float]:
        if not isinstance(credential, Mapping):
            raise RevocationCheckError("Status-list response must be a JSON object")
        if credential.get("id") != requested_url:
            raise RevocationCheckError("Status-list credential ID does not match the requested URL")

        types = credential.get("type", [])
        if not isinstance(types, list) or "VerifiableCredential" not in types or "BitstringStatusListCredential" not in types:
            raise RevocationCheckError("Response is not a Bitstring Status List credential")

        issuer = credential.get("issuer")
        issuer_id = issuer.get("id", "") if isinstance(issuer, Mapping) else issuer
        if issuer_id != expected_issuer:
            raise RevocationCheckError("Status-list issuer does not match the credential issuer")

        proof = credential.get("proof")
        if not isinstance(proof, Mapping):
            raise RevocationCheckError("Status-list credential has no digital signature")
        verification_method = proof.get("verificationMethod", "")
        proof_issuer = (
            verification_method.split("#", 1)[0]
            if isinstance(verification_method, str)
            else ""
        )
        if (
            proof_issuer != expected_issuer
            or proof.get("proofPurpose") != "assertionMethod"
        ):
            raise RevocationCheckError("Status-list signature identity or purpose is invalid")
        public_key = self._resolve_public_key(verification_method)
        if public_key is None:
            raise RevocationCheckError("No trusted key is configured for the status-list issuer")
        proof_result = verify_data_integrity_proof(
            dict(credential),
            verification_key=public_key,
        )
        if not proof_result.get("verified"):
            raise RevocationCheckError("Status-list signature verification failed")

        valid_from = self._parse_time(credential.get("validFrom"), "validFrom")
        valid_until_value = credential.get("validUntil")
        valid_until = (
            self._parse_time(valid_until_value, "validUntil")
            if valid_until_value is not None
            else None
        )
        now = datetime.now(timezone.utc)
        if valid_from > now:
            raise RevocationCheckError("Status-list credential is not valid yet")
        age = (now - valid_from).total_seconds()
        if age > self._max_age_seconds:
            raise RevocationCheckError("Status-list credential is too old")
        if valid_until is not None and valid_until <= now:
            raise RevocationCheckError("Status-list credential has expired")

        subject = credential.get("credentialSubject")
        if not isinstance(subject, Mapping):
            raise RevocationCheckError("Status-list credential has no subject")
        if (
            subject.get("type") != "BitstringStatusList"
            or subject.get("statusPurpose") != "revocation"
            or not isinstance(subject.get("encodedList"), str)
        ):
            raise RevocationCheckError("Status-list credential subject is malformed")
        subject_id = subject.get("id")
        if subject_id != f"{requested_url}#list":
            raise RevocationCheckError("Status-list subject does not match its credential ID")
        try:
            bitstring = BitstringStatusList.decode(
                subject["encodedList"],
                max_decoded_bytes=self._max_decoded_list_bytes,
            )
        except (ValueError, TypeError) as exc:
            raise RevocationCheckError("Status-list bitstring is malformed") from exc

        remaining_freshness = max(0.0, self._max_age_seconds - age)
        if valid_until is not None:
            remaining_freshness = min(
                remaining_freshness,
                max(0.0, (valid_until - now).total_seconds()),
            )
        cache_for = min(float(self._cache_ttl_seconds), remaining_freshness)
        return bitstring, cache_for

    @staticmethod
    def _parse_time(value: Any, field: str) -> datetime:
        if not isinstance(value, str):
            raise RevocationCheckError(f"Status-list {field} timestamp is missing")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise RevocationCheckError(f"Status-list {field} timestamp is invalid") from exc
        if parsed.tzinfo is None:
            raise RevocationCheckError(f"Status-list {field} timestamp must include a timezone")
        return parsed.astimezone(timezone.utc)

    def _fetch_https_json(self, url: str) -> Mapping[str, Any]:
        request = Request(url, headers={"Accept": "application/ld+json, application/json"})
        opener = build_opener(_RejectRedirects())
        try:
            with opener.open(request, timeout=self._timeout_seconds) as response:
                raw = response.read(self._max_credential_bytes + 1)
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            raise RevocationCheckError("Could not fetch the approved status-list URL") from exc
        if len(raw) > self._max_credential_bytes:
            raise RevocationCheckError("Status-list response exceeds the configured size limit")
        try:
            document = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RevocationCheckError("Status-list response is not valid JSON") from exc
        if not isinstance(document, Mapping):
            raise RevocationCheckError("Status-list response must be a JSON object")
        return document

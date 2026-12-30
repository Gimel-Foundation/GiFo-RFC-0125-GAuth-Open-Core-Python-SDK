"""Bitstring Status List v2.0 — Gap Spec G-07 Step 5."""

from __future__ import annotations

import base64
import time
import zlib
from datetime import datetime, timedelta, timezone
from typing import Any


class BitstringStatusList:

    def __init__(
        self,
        size: int = 131072,
        cache_ttl_seconds: int = 300,
    ) -> None:
        if size <= 0 or size % 8:
            raise ValueError("Status-list size must be a positive multiple of 8")
        if cache_ttl_seconds < 0:
            raise ValueError("Cache TTL cannot be negative")
        self._size = size
        self._bitstring = bytearray(size // 8)
        self._cache_ttl = cache_ttl_seconds
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._revocation_reasons: dict[int, str] = {}

    @property
    def size(self) -> int:
        return self._size

    def set_status(self, index: int, revoked: bool, reason: str = "") -> None:
        if index < 0 or index >= self._size:
            raise ValueError(f"Index {index} out of range [0, {self._size})")
        byte_index = index // 8
        bit_index = index % 8
        if revoked:
            self._bitstring[byte_index] |= (1 << (7 - bit_index))
            if reason:
                self._revocation_reasons[index] = reason
        else:
            self._bitstring[byte_index] &= ~(1 << (7 - bit_index))
            self._revocation_reasons.pop(index, None)

    def get_status(self, index: int) -> bool:
        if index < 0 or index >= self._size:
            raise ValueError(f"Index {index} out of range [0, {self._size})")
        byte_index = index // 8
        bit_index = index % 8
        return bool(self._bitstring[byte_index] & (1 << (7 - bit_index)))

    def get_revocation_reason(self, index: int) -> str:
        return self._revocation_reasons.get(index, "")

    def encode(self) -> str:
        compressed = zlib.compress(bytes(self._bitstring))
        return base64.urlsafe_b64encode(compressed).decode()

    @classmethod
    def decode(
        cls,
        encoded: str,
        size: int | None = None,
        max_decoded_bytes: int = 2 * 1024 * 1024,
    ) -> "BitstringStatusList":
        if not isinstance(encoded, str) or not encoded:
            raise ValueError("Encoded status list must be a non-empty string")
        if max_decoded_bytes <= 0:
            raise ValueError("Maximum decoded size must be positive")
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            compressed = base64.b64decode(padded, altchars=b"-_", validate=True)
            inflater = zlib.decompressobj()
            raw = inflater.decompress(compressed, max_decoded_bytes + 1)
            if len(raw) > max_decoded_bytes or inflater.unconsumed_tail:
                raise ValueError("Decoded status list exceeds the configured size limit")
            raw += inflater.flush(max_decoded_bytes + 1 - len(raw))
        except (ValueError, zlib.error) as exc:
            raise ValueError("Encoded status list is malformed") from exc
        if len(raw) > max_decoded_bytes or not inflater.eof or inflater.unused_data:
            raise ValueError("Encoded status list is malformed or too large")
        if size is not None and (size <= 0 or size % 8 or len(raw) != size // 8):
            raise ValueError("Decoded status-list length does not match the declared size")
        effective_size = size if size is not None else len(raw) * 8
        if effective_size <= 0:
            raise ValueError("Decoded status list is empty")
        sl = cls(size=effective_size)
        sl._bitstring = bytearray(raw)
        return sl

    def to_status_list_credential(
        self,
        credential_id: str,
        issuer_did: str,
    ) -> dict[str, Any]:
        return {
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
            ],
            "id": credential_id,
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": {"id": issuer_did},
            "credentialSubject": {
                "id": f"{credential_id}#list",
                "type": "BitstringStatusList",
                "statusPurpose": "revocation",
                "encodedList": self.encode(),
            },
        }

    def create_signed_status_list_credential(
        self,
        credential_id: str,
        issuer_did: str,
        signing_key: Any,
        verification_method: str,
        valid_for_seconds: int = 300,
    ) -> dict[str, Any]:
        if valid_for_seconds <= 0:
            raise ValueError("Status-list validity must be positive")
        if not verification_method or verification_method.split("#", 1)[0] != issuer_did:
            raise ValueError("Verification method must belong to the status-list issuer")
        now = datetime.now(timezone.utc)
        credential = self.to_status_list_credential(credential_id, issuer_did)
        credential["validFrom"] = now.isoformat()
        credential["validUntil"] = (now + timedelta(seconds=valid_for_seconds)).isoformat()
        from gauth_core.vc.serializer import create_data_integrity_proof

        credential["proof"] = create_data_integrity_proof(
            credential,
            verification_method=verification_method,
            signing_key=signing_key,
        )
        return credential

    def check_revocation(
        self,
        status_entry: dict[str, Any],
    ) -> dict[str, Any]:
        index = status_entry.get("statusListIndex", 0)
        credential_url = status_entry.get("statusListCredential", "")

        cached = self._cache.get(credential_url)
        if cached:
            cache_time, cache_result = cached
            if time.time() - cache_time < self._cache_ttl:
                revoked = self.get_status(index)
                return {
                    "revoked": revoked,
                    "index": index,
                    "reason": self.get_revocation_reason(index) if revoked else "",
                    "cached": True,
                    "credential_url": credential_url,
                }

        revoked = self.get_status(index)
        result = {
            "revoked": revoked,
            "index": index,
            "reason": self.get_revocation_reason(index) if revoked else "",
            "cached": False,
            "credential_url": credential_url,
        }

        self._cache[credential_url] = (time.time(), result)
        return result

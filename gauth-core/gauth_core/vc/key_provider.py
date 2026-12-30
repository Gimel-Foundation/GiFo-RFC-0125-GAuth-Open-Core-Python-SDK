"""Signing-key provider contract for the OpenID credential issuer."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class SigningKeyProvider(Protocol):
    """Load an issuer signing key from company-approved key storage.

    The current signing helpers require a local key object compatible with the
    Python cryptography API. A remote KMS/HSM signer needs a separate signer
    adapter and is not implemented by this provider contract.
    """

    def get_signing_key(
        self,
        issuer_url: str,
        verification_method: str,
    ) -> Any: ...

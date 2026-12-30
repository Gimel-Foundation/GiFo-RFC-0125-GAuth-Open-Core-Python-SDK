"""W3C Verifiable Credentials translation layer — RFC 0116 §7 / Gap Spec G-07.

SDK Conformance Baseline
~~~~~~~~~~~~~~~~~~~~~~~~
This module provides the **Open Core conformance baseline** for W3C VC
Data Model v2.0.  Current scope:

- **Data Integrity Proofs**: Full ``ecdsa-rdfc-2019`` signing/verification
  when ``cryptography`` is installed and trusted key material is supplied.
  Verification without a trusted key fails.
- **DID resolution**: ``did:web`` fetches a real DID document over HTTPS
  with bounded size/time, public-address checks, and key validation.
  ``did:key`` decodes supported Multikey fingerprints (Ed25519, secp256k1,
  P-256, and P-384) and rejects malformed or unsupported key material.
- **Bitstring Status List**: v2.0 semantics with ``@context``
  ``https://www.w3.org/ns/credentials/v2`` (no legacy 2021 context).
  Verification can fetch an issuer-signed list from an allowlisted HTTPS host,
  check its freshness, and fail closed on missing or invalid revocation status.
- **SD-JWT**: Selective disclosure with SHA-256 digests and ES256 JWS
  signatures (`typ=dc+sd-jwt`) via joserfc. Creation requires an explicit
  P-256 private key, issuer, and expiry; verification requires an
  issuer-to-public-key trust map and checks the signature, issuer, expiry,
  and supplied disclosure digests.
  OpenID4VCI can issue this format when explicitly enabled, and OpenID4VP
  checks the holder's KB-JWT. HAIP wallet key attestation is not implemented.
- **OpenID4VCI**: Full credential issuance via pre-authorized code flow
  with nonce lifecycle management, real VC minting via poa_to_vc +
  ecdsa-rdfc-2019 Data Integrity Proofs.
- **OpenID4VP**: Presentation verification with Data Integrity Proof
  validation, Bitstring Status List revocation checks, and nonce binding.

Only the DID methods and key types listed above are supported. Production
deployments must publish valid DID documents, allow the required HTTPS lookups,
and still configure issuer and holder trust policies. HSM-backed key
management requires a separate integration.
"""

from gauth_core.vc.serializer import poa_to_vc, vc_to_jwt_payload
from gauth_core.vc.did import resolve_did_web, resolve_did_key, create_did_key
from gauth_core.vc.status_list import BitstringStatusList
from gauth_core.vc.sd_jwt import (
    create_sd_jwt,
    create_sd_jwt_key_binding_presentation,
    create_openid4vci_proof,
    verify_openid4vci_proof,
    verify_sd_jwt_disclosures,
)
from gauth_core.vc.openid import (
    OpenID4VCIssuer,
    OpenID4VPVerifier,
    OpenID4VCIStub,
    OpenID4VPStub,
    TrustedIssuerRegistry,
    create_verifiable_presentation,
)
from gauth_core.vc.revocation import RemoteStatusListVerifier, RevocationCheckError
from gauth_core.vc.key_provider import SigningKeyProvider
from gauth_core.vc.session_store import (
    InMemorySessionStore,
    SessionStore,
    SQLAlchemySessionStore,
)

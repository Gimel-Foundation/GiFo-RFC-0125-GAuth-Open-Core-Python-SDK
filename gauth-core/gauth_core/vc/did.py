"""Bounded did:web resolution and standards-based did:key decoding."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import socket
import ssl
from typing import Any, Callable
from urllib.parse import quote, unquote, urlsplit

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_DID_CONTEXT = "https://www.w3.org/ns/did/v1"
_MULTIKEY_CONTEXT = "https://w3id.org/security/multikey/v1"
_DEFAULT_TIMEOUT_SECONDS = 3.0
_DEFAULT_MAX_DOCUMENT_BYTES = 1_048_576
_MAX_DOCUMENT_BYTES_LIMIT = 10_485_760


def _base58btc_decode(value: str) -> bytes:
    if not value:
        raise ValueError("base58btc value is empty")
    number = 0
    for character in value:
        try:
            digit = _BASE58_ALPHABET.index(character)
        except ValueError as exc:
            raise ValueError("did:key contains invalid base58btc characters") from exc
        number = number * 58 + digit
    leading_zeroes = len(value) - len(value.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading_zeroes + body


def _base58btc_encode(value: bytes) -> str:
    if not value:
        raise ValueError("base58btc input is empty")
    number = int.from_bytes(value, "big")
    result = ""
    while number:
        number, remainder = divmod(number, 58)
        result = _BASE58_ALPHABET[remainder] + result
    leading_zeroes = len(value) - len(value.lstrip(b"\x00"))
    return ("1" * leading_zeroes) + (result or ("" if leading_zeroes else "1"))


def _base64url_decode(value: str) -> bytes:
    if not value:
        raise ValueError("multibase base64url value is empty")
    try:
        raw = value.encode("ascii")
        return base64.b64decode(
            raw + b"=" * ((4 - len(raw) % 4) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("did:key contains invalid base64url multibase data") from exc


def _base64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_varint(value: bytes) -> tuple[int, bytes]:
    number = 0
    shift = 0
    for index, byte in enumerate(value):
        number |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if _encode_varint(number) != value[: index + 1]:
                raise ValueError("did:key multicodec prefix is not minimally encoded")
            return number, value[index + 1 :]
        shift += 7
        if shift > 28:
            break
    raise ValueError("did:key multicodec prefix is malformed")


def _encode_varint(value: int) -> bytes:
    encoded = bytearray()
    while value >= 0x80:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def _decode_multibase(value: str) -> tuple[bytes, str]:
    if not isinstance(value, str) or len(value) < 2:
        raise ValueError("did:key multibase value is missing")
    if value[0] == "z":
        return _base58btc_decode(value[1:]), "base58btc"
    if value[0] == "u":
        return _base64url_decode(value[1:]), "base64url"
    raise ValueError("did:key supports only base58btc (z) and base64url (u) multibase")


def _decode_did_key_material(did: str) -> tuple[str, bytes, bytes]:
    if not isinstance(did, str) or not did.startswith("did:key:"):
        raise ValueError("Not a did:key identifier")
    fingerprint = did[len("did:key:") :]
    decoded, _encoding = _decode_multibase(fingerprint)
    codec, public_bytes = _decode_varint(decoded)
    supported = {
        0xED: ("Ed25519", 32),
        0xE7: ("secp256k1", 33),
        0x1200: ("P-256", 33),
        0x1201: ("P-384", 49),
    }
    key_type = supported.get(codec)
    if key_type is None:
        raise ValueError(f"Unsupported did:key multicodec: 0x{codec:x}")
    curve_name, expected_length = key_type
    if len(public_bytes) != expected_length:
        raise ValueError(
            f"{curve_name} did:key must contain {expected_length} public-key bytes"
        )
    return curve_name, public_bytes, decoded


def _validate_public_key(curve_name: str, public_bytes: bytes) -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        if curve_name == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)
            return
        curves = {
            "secp256k1": ec.SECP256K1,
            "P-256": ec.SECP256R1,
            "P-384": ec.SECP384R1,
        }
        ec.EllipticCurvePublicKey.from_encoded_point(
            curves[curve_name](),
            public_bytes,
        )
    except ImportError as exc:
        raise ImportError(
            "DID key validation requires the VC extra: install gauth-core[vc]"
        ) from exc
    except (KeyError, ValueError) as exc:
        raise ValueError("did:key public key bytes are invalid for the declared curve") from exc


def _validate_public_jwk(jwk: dict[str, Any]) -> None:
    if "d" in jwk or "k" in jwk:
        raise ValueError("DID document must not publish private key material")
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            raw = _base64url_decode(jwk.get("x", ""))
            if len(raw) != 32:
                raise ValueError("Ed25519 DID JWK must contain a 32-byte x value")
            ed25519.Ed25519PublicKey.from_public_bytes(raw)
            return
        curves = {
            "P-256": (ec.SECP256R1, 32),
            "P-384": (ec.SECP384R1, 48),
            "secp256k1": (ec.SECP256K1, 32),
        }
        curve_data = curves.get(jwk.get("crv")) if jwk.get("kty") == "EC" else None
        if curve_data is None:
            raise ValueError("DID document contains an unsupported public JWK curve")
        x = _base64url_decode(jwk.get("x", ""))
        y = _base64url_decode(jwk.get("y", ""))
        if len(x) != curve_data[1] or len(y) != curve_data[1]:
            raise ValueError("DID EC JWK coordinates have the wrong length")
        ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            curve_data[0](),
        ).public_key()
    except ImportError as exc:
        raise ImportError(
            "DID JWK validation requires the VC extra: install gauth-core[vc]"
        ) from exc


def _validate_timeout_and_size(timeout_seconds: float, max_document_bytes: int) -> None:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or timeout_seconds <= 0
        or timeout_seconds > 30
    ):
        raise ValueError("DID fetch timeout must be greater than 0 and at most 30 seconds")
    if (
        isinstance(max_document_bytes, bool)
        or not isinstance(max_document_bytes, int)
        or max_document_bytes <= 0
        or max_document_bytes > _MAX_DOCUMENT_BYTES_LIMIT
    ):
        raise ValueError(
            f"DID document size limit must be between 1 and {_MAX_DOCUMENT_BYTES_LIMIT} bytes"
        )


def _did_web_url(did: str) -> tuple[str, str, int, str]:
    if not isinstance(did, str) or not did.startswith("did:web:"):
        raise ValueError("Not a did:web identifier")
    identifier = did[len("did:web:") :]
    encoded_parts = identifier.split(":")
    if not encoded_parts or any(not part for part in encoded_parts):
        raise ValueError("did:web identifier has an empty domain or path segment")

    domain = unquote(encoded_parts[0])
    if any(character in domain for character in "/\\?#@") or any(
        ord(character) < 0x21 for character in domain
    ):
        raise ValueError("did:web domain contains a forbidden character")
    try:
        parsed = urlsplit(f"https://{domain}")
        host = parsed.hostname
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise ValueError("did:web domain or port is malformed") from exc
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or port < 1
        or port > 65535
    ):
        raise ValueError("did:web must identify a valid HTTPS host")

    path_parts = []
    for encoded_part in encoded_parts[1:]:
        decoded_part = unquote(encoded_part)
        if (
            not decoded_part
            or decoded_part in {".", ".."}
            or "/" in decoded_part
            or "\\" in decoded_part
            or any(ord(character) < 0x20 for character in decoded_part)
        ):
            raise ValueError("did:web path contains a forbidden segment")
        path_parts.append(quote(decoded_part, safe="-._~"))
    if path_parts:
        path = "/" + "/".join(path_parts) + "/did.json"
    else:
        path = "/.well-known/did.json"
    url_host = f"[{host}]" if ":" in host else host
    netloc = url_host if port == 443 else f"{url_host}:{port}"
    return f"https://{netloc}{path}", host, port, path


def _resolve_public_address(
    host: str,
    port: int,
    resolver: Callable[..., Any],
) -> str:
    try:
        results = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("did:web domain could not be resolved") from exc
    addresses = []
    for result in results:
        try:
            address = ipaddress.ip_address(result[4][0])
        except (IndexError, ValueError) as exc:
            raise ValueError("did:web DNS returned an invalid address") from exc
        if not address.is_global:
            raise ValueError("did:web resolves to a non-public network address")
        addresses.append(str(address))
    if not addresses:
        raise ValueError("did:web domain resolved to no usable addresses")
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._resolved_address = address

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolved_address, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def _fetch_did_web_bytes(
    url: str,
    host: str,
    port: int,
    path: str,
    address: str,
    timeout_seconds: float,
    max_document_bytes: int,
) -> bytes:
    connection = _PinnedHTTPSConnection(host, port, address, timeout_seconds)
    try:
        connection.request(
            "GET",
            path,
            headers={"Accept": "application/did+json, application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"did:web document request returned HTTP {response.status}")
        content_length = response.getheader("Content-Length")
        if content_length:
            try:
                parsed_length = int(content_length)
            except ValueError as exc:
                raise ValueError("did:web document has an invalid Content-Length") from exc
            if parsed_length < 0:
                raise ValueError("did:web document has an invalid Content-Length")
            if parsed_length > max_document_bytes:
                raise ValueError("did:web document exceeds the configured size limit")
        body = response.read(max_document_bytes + 1)
        if len(body) > max_document_bytes:
            raise ValueError("did:web document exceeds the configured size limit")
        return body
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("could not safely fetch the did:web document") from exc
    finally:
        connection.close()


def _validate_did_web_document(document: Any, did: str) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise ValueError("did:web response must be a JSON object")
    if document.get("id") != did:
        raise ValueError("did:web document ID does not match the requested DID")

    methods = document.get("verificationMethod", [])
    if not isinstance(methods, list):
        raise ValueError("did:web verificationMethod must be a list")
    relationship_entries = {}
    for relationship in ("authentication", "assertionMethod"):
        entries = document.get(relationship, [])
        if not isinstance(entries, list):
            raise ValueError(f"did:web {relationship} relationship must be a list")
        relationship_entries[relationship] = entries
    method_candidates = list(methods)
    for entries in relationship_entries.values():
        method_candidates.extend(entry for entry in entries if isinstance(entry, dict))

    valid_method_ids = set()
    has_public_key = False
    for method in method_candidates:
        if not isinstance(method, dict):
            continue
        method_id = method.get("id")
        controller = method.get("controller")
        if not isinstance(method_id, str) or not method_id:
            continue
        if controller != did and not (
            isinstance(controller, list) and did in controller
        ):
            continue
        jwk = method.get("publicKeyJwk")
        multibase = method.get("publicKeyMultibase")
        if isinstance(jwk, dict):
            try:
                _validate_public_jwk(jwk)
                has_public_key = True
                valid_method_ids.add(method_id)
            except (ImportError, ValueError):
                continue
        elif isinstance(multibase, str):
            try:
                decoded, _ = _decode_multibase(multibase)
                codec, public_bytes = _decode_varint(decoded)
                key_types = {
                    0xED: ("Ed25519", 32),
                    0xE7: ("secp256k1", 33),
                    0x1200: ("P-256", 33),
                    0x1201: ("P-384", 49),
                }
                curve = key_types.get(codec)
                if curve is not None and len(public_bytes) == curve[1]:
                    _validate_public_key(curve[0], public_bytes)
                    has_public_key = True
                    valid_method_ids.add(method_id)
            except (ImportError, ValueError):
                continue
    if not has_public_key:
        raise ValueError("did:web document has no supported public verification key")

    result = dict(document)
    for relationship in ("authentication", "assertionMethod"):
        for entry in relationship_entries[relationship]:
            if isinstance(entry, str) and entry not in valid_method_ids:
                raise ValueError(
                    f"did:web {relationship} refers to an unknown verification method"
                )
    return result


def resolve_did_web(
    did: str,
    *,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    max_document_bytes: int = _DEFAULT_MAX_DOCUMENT_BYTES,
    fetcher: Callable[[str, float, int], bytes] | None = None,
    resolver: Callable[..., Any] = socket.getaddrinfo,
) -> dict[str, Any]:
    """Fetch and validate a did:web document over pinned, public HTTPS.

    A custom fetcher is intended for controlled integrations and tests. It
    receives the URL, timeout, and maximum byte count; it must not follow
    redirects or bypass the resolver's public-address policy.
    """
    try:
        _validate_timeout_and_size(timeout_seconds, max_document_bytes)
        doc_url, host, port, path = _did_web_url(did)
        address = _resolve_public_address(host, port, resolver)
        if fetcher is None:
            body = _fetch_did_web_bytes(
                doc_url,
                host,
                port,
                path,
                address,
                timeout_seconds,
                max_document_bytes,
            )
        else:
            body = fetcher(doc_url, timeout_seconds, max_document_bytes)
        if not isinstance(body, bytes):
            raise ValueError("did:web fetcher must return response bytes")
        if len(body) > max_document_bytes:
            raise ValueError("did:web document exceeds the configured size limit")
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("did:web document is not valid UTF-8 JSON") from exc
        result = _validate_did_web_document(document, did)
        result["_resolution"] = {
            "did_document_url": doc_url,
            "resolved": True,
            "method": "web",
        }
        return result
    except Exception as exc:
        return {
            "error": str(exc),
            "_resolution": {
                "resolved": False,
                "method": "web",
            },
        }


def resolve_did_key(did: str) -> dict[str, Any]:
    if not isinstance(did, str) or not did.startswith("did:key:"):
        return {"error": "Not a did:key identifier"}
    try:
        curve_name, public_bytes, _decoded = _decode_did_key_material(did)
        _validate_public_key(curve_name, public_bytes)
    except (ImportError, ValueError) as exc:
        return {
            "error": str(exc),
            "_resolution": {"resolved": False, "method": "key"},
        }

    multibase_key = did[len("did:key:") :]
    verification_method_id = f"{did}#{multibase_key}"
    return {
        "@context": [_DID_CONTEXT, _MULTIKEY_CONTEXT],
        "id": did,
        "verificationMethod": [
            {
                "id": verification_method_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase_key,
            }
        ],
        "authentication": [verification_method_id],
        "assertionMethod": [verification_method_id],
        "_resolution": {
            "resolved": True,
            "method": "key",
            "key_type": curve_name,
        },
    }


def create_did_key(public_key_hex: str = "") -> dict[str, Any]:
    """Create a did:key from a raw 32-byte Ed25519 public key in hex."""
    if not isinstance(public_key_hex, str):
        raise ValueError("public_key_hex must be a 32-byte Ed25519 public key in hex")
    try:
        public_bytes = bytes.fromhex(public_key_hex)
    except ValueError as exc:
        raise ValueError("public_key_hex must contain valid hexadecimal") from exc
    if len(public_bytes) != 32:
        raise ValueError("public_key_hex must decode to exactly 32 Ed25519 public-key bytes")
    _validate_public_key("Ed25519", public_bytes)
    multicodec_key = _encode_varint(0xED) + public_bytes
    multibase_key = "z" + _base58btc_encode(multicodec_key)
    did = f"did:key:{multibase_key}"
    return {
        "did": did,
        "multibase_key": multibase_key,
        "did_document": resolve_did_key(did),
    }


def resolve_did(
    did: str,
    *,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    max_document_bytes: int = _DEFAULT_MAX_DOCUMENT_BYTES,
    fetcher: Callable[[str, float, int], bytes] | None = None,
    resolver: Callable[..., Any] = socket.getaddrinfo,
) -> dict[str, Any]:
    if isinstance(did, str) and did.startswith("did:web:"):
        return resolve_did_web(
            did,
            timeout_seconds=timeout_seconds,
            max_document_bytes=max_document_bytes,
            fetcher=fetcher,
            resolver=resolver,
        )
    if isinstance(did, str) and did.startswith("did:key:"):
        return resolve_did_key(did)
    method = did.split(":")[1] if isinstance(did, str) and ":" in did else "unknown"
    return {"error": f"Unsupported DID method: {method}", "did": did}

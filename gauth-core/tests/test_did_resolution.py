import base64
import json
import socket

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from gauth_core.vc.did import create_did_key, resolve_did, resolve_did_key, resolve_did_web


def _resolver(address="93.184.216.34"):
    def resolve(_host, port, type):
        return [(socket.AF_INET, type, socket.IPPROTO_TCP, "", (address, port))]

    return resolve


def _jwk_document(did):
    key = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
    return {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-1",
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": encode(key.x.to_bytes(32, "big")),
                    "y": encode(key.y.to_bytes(32, "big")),
                },
            }
        ],
        "authentication": [f"{did}#key-1"],
        "assertionMethod": [f"{did}#key-1"],
    }


def _document_fetcher(document, seen=None):
    def fetch(url, timeout_seconds, max_document_bytes):
        if seen is not None:
            seen.append((url, timeout_seconds, max_document_bytes))
        return json.dumps(document).encode("utf-8")

    return fetch


def _base58btc_encode(raw):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(raw, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    zeroes = len(raw) - len(raw.lstrip(b"\x00"))
    return "z" + "1" * zeroes + encoded


def test_did_web_fetches_real_document_and_checks_identity_and_public_key():
    did = "did:web:issuer.example.test"
    seen = []
    document = _jwk_document(did)

    result = resolve_did_web(
        did,
        fetcher=_document_fetcher(document, seen),
        resolver=_resolver(),
    )

    assert result["id"] == did
    assert result["_resolution"]["resolved"] is True
    assert result["verificationMethod"][0]["publicKeyJwk"]["crv"] == "P-256"
    assert seen == [
        ("https://issuer.example.test/.well-known/did.json", 3.0, 1_048_576)
    ]


def test_did_web_builds_encoded_port_and_path_url():
    did = "did:web:issuer.example.test%3A8443:team:alice"
    document = _jwk_document(did)
    seen = []

    result = resolve_did(
        did,
        fetcher=_document_fetcher(document, seen),
        resolver=_resolver(),
    )

    assert result["_resolution"]["resolved"] is True
    assert seen[0][0] == "https://issuer.example.test:8443/team/alice/did.json"


def test_did_web_rejects_a_document_for_another_identity():
    requested_did = "did:web:issuer.example.test"
    document = _jwk_document("did:web:attacker.example.test")

    result = resolve_did_web(
        requested_did,
        fetcher=_document_fetcher(document),
        resolver=_resolver(),
    )

    assert result["_resolution"]["resolved"] is False
    assert "does not match" in result["error"]


def test_did_web_rejects_a_malformed_public_key():
    did = "did:web:issuer.example.test"
    document = _jwk_document(did)
    document["verificationMethod"][0]["publicKeyJwk"] = {
        "kty": "EC",
        "crv": "P-256",
        "x": "bad",
        "y": "bad",
    }

    result = resolve_did_web(
        did,
        fetcher=_document_fetcher(document),
        resolver=_resolver(),
    )

    assert result["_resolution"]["resolved"] is False
    assert "no supported public verification key" in result["error"]


def test_did_web_blocks_private_dns_addresses_before_fetching():
    did = "did:web:internal.example.test"
    fetch_calls = []

    def fetcher(*args):
        fetch_calls.append(args)
        return b"{}"

    result = resolve_did_web(
        did,
        fetcher=fetcher,
        resolver=_resolver("127.0.0.1"),
    )

    assert result["_resolution"]["resolved"] is False
    assert "non-public" in result["error"]
    assert fetch_calls == []


def test_did_web_rejects_documents_over_the_configured_size_limit():
    did = "did:web:issuer.example.test"
    document = _jwk_document(did)

    result = resolve_did_web(
        did,
        max_document_bytes=10,
        fetcher=_document_fetcher(document),
        resolver=_resolver(),
    )

    assert result["_resolution"]["resolved"] is False
    assert "size limit" in result["error"]


def test_did_web_rejects_path_traversal_and_unbounded_timeouts():
    traversal = resolve_did_web(
        "did:web:issuer.example.test:..",
        fetcher=_document_fetcher({}),
        resolver=_resolver(),
    )
    too_slow = resolve_did_web(
        "did:web:issuer.example.test",
        timeout_seconds=31,
        fetcher=_document_fetcher({}),
        resolver=_resolver(),
    )

    assert traversal["_resolution"]["resolved"] is False
    assert "forbidden segment" in traversal["error"]
    assert too_slow["_resolution"]["resolved"] is False
    assert "at most 30 seconds" in too_slow["error"]


def test_did_key_decodes_a_known_ed25519_fingerprint_as_multikey():
    did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"

    result = resolve_did_key(did)

    assert result["_resolution"]["resolved"] is True
    assert result["_resolution"]["key_type"] == "Ed25519"
    assert result["verificationMethod"][0]["type"] == "Multikey"
    assert result["verificationMethod"][0]["publicKeyMultibase"] == did.removeprefix(
        "did:key:"
    )


def test_did_key_decodes_a_p256_multicodec_public_key():
    public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    raw = public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    did = "did:key:" + _base58btc_encode(b"\x80\x24" + raw)

    result = resolve_did_key(did)

    assert result["_resolution"]["resolved"] is True
    assert result["_resolution"]["key_type"] == "P-256"


def test_did_key_decodes_base64url_multibase():
    public_key = ed25519.Ed25519PrivateKey.generate().public_key()
    raw = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    encoded = base64.urlsafe_b64encode(b"\xed\x01" + raw).rstrip(b"=").decode("ascii")

    result = resolve_did_key(f"did:key:u{encoded}")

    assert result["_resolution"]["resolved"] is True
    assert result["_resolution"]["key_type"] == "Ed25519"


def test_create_did_key_encodes_and_resolves_a_real_ed25519_public_key():
    public_key = ed25519.Ed25519PrivateKey.generate().public_key()
    raw = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    result = create_did_key(raw.hex())

    assert result["did_document"]["_resolution"]["resolved"] is True
    assert result["did_document"]["_resolution"]["key_type"] == "Ed25519"


def test_did_key_rejects_invalid_or_unsupported_key_data():
    malformed = resolve_did_key("did:key:z123")

    assert malformed["_resolution"]["resolved"] is False
    assert "error" in malformed

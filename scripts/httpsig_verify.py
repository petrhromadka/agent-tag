#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "http-message-signatures==3.1.0",
#   "cryptography==51.0.1",
# ]
# ///
"""Independent check of the agent-tag launch proof with a third-party RFC 9421 library.

Usage: uv run --script scripts/httpsig_verify.py <capture-dir>

Every *.json file in <capture-dir> is a signed request that the e2e test
TestGatewayHTTPSigCapture observed between the signing sidecar and the gateway
(see e2e/gateway_test.go). For each one this script
  1. verifies the JWS chain with `cryptography` only: the tag token and, outside
     personal mode, the device delegation with the owner key, and the launch
     certificate with the device key (delegated) or the owner key (personal);
  2. checks the launch certificate (typ, kid, tag, delegation, lifetime) and that
     the signature's keyid is the fingerprint of the per-launch key in cnf.jwk;
  3. verifies the request with http-message-signatures (pyauth): Ed25519, the
     per-launch key from cnf.jwk, tag "agent-tag", the components @method,
     @target-uri and content-digest required, and the raw body checked against
     the signed Content-Digest;
  4. repeats the verification with a changed body and a changed target URI and
     requires both to fail (so a pass cannot come from a verifier that accepts
     everything).
It then verifies the worked example of docs/spec.md section 14.8.

Exit status 0 when everything verifies, 1 otherwise. One line per verified item.
"""

import base64
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from http_message_signatures import HTTPMessageVerifier, HTTPSignatureKeyResolver, InvalidSignature, algorithms

LABEL_TAG = "agent-tag"
REQUIRED_COMPONENTS = ("@method", "@target-uri", "content-digest")
PUBLIC_KEY_PREFIX = "agent-tag-public-key-v1"
MAX_CERT_LIFETIME = 24 * 3600
# Captures are written moments before this script runs; CI may be slow.
CAPTURE_MAX_AGE = datetime.timedelta(hours=1)


class Failure(Exception):
    """A check that did not hold."""


def check(cond, message):
    if not cond:
        raise Failure(message)


def b64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def raw_public(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def fingerprint(pub):
    """The key fingerprint: hex of the first 16 bytes of SHA-256 of the raw public key."""
    return hashlib.sha256(raw_public(pub)).digest()[:16].hex()


def parse_public_key_file(text):
    fields = text.split()
    check(len(fields) == 2 and fields[0] == PUBLIC_KEY_PREFIX, "owner public key is not an agent-tag public key file")
    return Ed25519PublicKey.from_public_bytes(b64u(fields[1]))


def jwk_public(jwk):
    check(jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519", "cnf.jwk is not an Ed25519 OKP key")
    pub = Ed25519PublicKey.from_public_bytes(b64u(jwk["x"]))
    check(jwk.get("kid") == fingerprint(pub), "cnf.jwk kid is not the key fingerprint")
    return pub


def open_jws(token, typ, pub):
    """Verify a compact JWS with Ed25519 and return its payload."""
    parts = token.strip().split(".")
    check(len(parts) == 3, f"{typ}: not a compact JWS")
    header = json.loads(b64u(parts[0]))
    check(header.get("alg") == "EdDSA", f"{typ}: alg {header.get('alg')!r}")
    check(header.get("typ") == typ, f"{typ}: typ {header.get('typ')!r}")
    check(header.get("kid") == fingerprint(pub), f"{typ}: header kid is not the signer's fingerprint")
    check("crit" not in header, f"{typ}: unexpected crit header")
    pub.verify(b64u(parts[2]), (parts[0] + "." + parts[1]).encode("ascii"))  # raises InvalidSignature
    payload = json.loads(b64u(parts[1]))
    check(payload.get("kid") == header["kid"], f"{typ}: payload kid differs from header kid")
    return payload


class FieldLines:
    """Header fields in order; the duck type http-message-signatures reads."""

    def __init__(self, pairs):
        self.pairs = [(str(n), str(v)) for n, v in pairs]

    def items(self):
        return list(self.pairs)

    def __iter__(self):
        return iter(dict.fromkeys(n for n, _ in self.pairs))

    def __contains__(self, name):
        return any(n.lower() == name.lower() for n, _ in self.pairs)

    def get_all(self, name):
        return [v for n, v in self.pairs if n.lower() == name.lower()]

    def one(self, name):
        values = self.get_all(name)
        check(len(values) == 1, f"expected exactly one {name} field, found {len(values)}")
        return values[0]


class OneKey(HTTPSignatureKeyResolver):
    """Resolves exactly one keyid: the fingerprint of the launch certificate's key."""

    def __init__(self, key_id, public_key):
        self.key_id, self.public_key = key_id, public_key

    def resolve_public_key(self, key_id):
        return self.public_key if key_id == self.key_id else None

    def resolve_private_key(self, key_id):
        raise NotImplementedError("verification only")


class SpecClockVerifier(HTTPMessageVerifier):
    """The spec vector is dated 2027; widen the library's clock tolerance instead of faking the clock."""

    max_clock_skew = datetime.timedelta(days=36500)


def request_object(method, url, headers):
    return SimpleNamespace(method=method, url=url, headers=headers)


def library_verify(verifier_cls, method, url, headers, body, launch_pub, max_age):
    """Run HTTPMessageVerifier the way a gateway would and return its single result."""
    key_id = fingerprint(launch_pub)
    verifier = verifier_cls(signature_algorithm=algorithms.ED25519, key_resolver=OneKey(key_id, launch_pub))
    results = verifier.verify(
        request_object(method, url, headers),
        max_age=max_age,
        expect_tag=LABEL_TAG,
        require_components=REQUIRED_COMPONENTS,
        body=body,
    )
    check(len(results) == 1, f"expected one signature, got {len(results)}")
    result = results[0]
    check(result.label == LABEL_TAG, f"signature label {result.label!r}")
    check(result.parameters.get("keyid") == key_id, "keyid is not the fingerprint of the per-launch key")
    check(result.parameters.get("alg") == "ed25519", "alg is not ed25519")
    check(result.parameters.get("tag") == LABEL_TAG, "tag parameter is not agent-tag")
    check(re.fullmatch(r"[0-9a-f]{32}", result.nonce or ""), f"nonce {result.nonce!r} is not 32 lowercase hex characters")
    return result


def digest_matches(headers, body):
    want = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode("ascii") + ":"
    return headers.one("Content-Digest") == want


def must_fail(what, fn):
    try:
        fn()
    except InvalidSignature:
        return
    raise Failure(f"{what} was accepted")


def verify_capture(path):
    cap = json.loads(path.read_text(encoding="utf-8"))
    mode = cap["mode"]
    check(mode in ("personal", "delegated"), f"unknown mode {mode!r}")
    owner = parse_public_key_file(cap["owner_public_key"])
    check(cap["owner_jwk_x"] == base64.urlsafe_b64encode(raw_public(owner)).decode("ascii").rstrip("="), "owner_jwk_x does not match the owner key")
    headers = FieldLines(cap["headers"])
    body = base64.b64decode(cap["body_b64"])
    method, url = cap["method"], cap["target_uri"]
    steps = []

    # 1. The chain, with cryptography only.
    tag_payload = open_jws(headers.one("Agent-Tag-Token"), "agent-tag+jwt", owner)
    check(tag_payload["v"] == 2 and tag_payload["id"].startswith("agt2_" + fingerprint(owner) + "_"), "tag id does not name the owner key")
    steps.append("tag token signed by the owner key")
    if mode == "delegated":
        deleg = open_jws(headers.one("Agent-Tag-Delegation"), "agent-tag-delegation+jwt", owner)
        device = jwk_public(deleg["cnf"]["jwk"])
        check(fingerprint(device) != fingerprint(owner), "the device key equals the owner key")
        check(tag_payload["id"] in deleg.get("tags", [tag_payload["id"]]), "the delegation does not cover the tag")
        check(deleg["exp"] > deleg["iat"], "delegation exp <= iat")
        signer = device
        steps.append("device delegation signed by the owner key")
    else:
        check("Agent-Tag-Delegation" not in headers, "personal mode must not send Agent-Tag-Delegation")
        deleg, signer = None, owner

    # 2. The launch certificate.
    cert = open_jws(headers.one("Agent-Tag-Launch"), "agent-tag-launch+jwt", signer)
    check(cert["kid"] == fingerprint(signer), "certificate kid is not the signer")
    check(cert["tag"] == tag_payload["id"], "certificate names another tag")
    check(cert.get("delegation") == (deleg["id"] if deleg else None), "certificate delegation id mismatch")
    check(0 < cert["exp"] - cert["iat"] <= MAX_CERT_LIFETIME, "certificate lifetime out of range")
    check(re.fullmatch(r"[0-9a-f]{32}", cert["launch_id"]) and cert["launch"] in ("run", "wrap"), "certificate launch fields")
    launch_pub = jwk_public(cert["cnf"]["jwk"])
    steps.append("launch certificate signed by the " + ("device" if deleg else "owner") + " key")

    # 3. The request signature, with the third-party library.
    check(digest_matches(headers, body), "Content-Digest is not the SHA-256 of the body")
    result = library_verify(HTTPMessageVerifier, method, url, headers, body, launch_pub, CAPTURE_MAX_AGE)
    check(result.parameters["keyid"] == fingerprint(launch_pub), "keyid")
    steps.append(f"RFC 9421 signature ({method} {len(body)} byte body, keyid {result.parameters['keyid']})")

    # 4. Negative controls.
    tampered = body + b" "
    must_fail("a changed body", lambda: library_verify(HTTPMessageVerifier, method, url, headers, tampered, launch_pub, CAPTURE_MAX_AGE))
    must_fail("a changed target URI", lambda: library_verify(HTTPMessageVerifier, method, url + "x", headers, body, launch_pub, CAPTURE_MAX_AGE))
    steps.append("a changed body and a changed target URI are rejected")
    return steps


# The worked example of docs/spec.md section 14.8. verify_spec_vector also checks that
# every value below still appears in the spec, so there is one source of truth.
VECTOR = {
    "owner_fp": "56475aa75463474c0285df5dbf2bcab7",
    "device_fp": "03396219237f75a64f12aeb7f39723ab",
    "launch_fp": "68894d58f18f2c34d49eb2f4b110e042",
    "delegation_id": "agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210",
    "tag_id": "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef",
    "delegation": (
        "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1kZWxlZ2F0aW9uK2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0."
        "eyJ2IjoxLCJpZCI6ImFnZF81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN19mZWRjYmE5ODc2NTQzMjEwIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVk"
        "YmYyYmNhYjciLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl0sInRhZ3MiOlsiYWd0Ml81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18wMTIzNDU2Nzg5"
        "YWJjZGVmIl0sImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODAyNTkyMDAwLCJjbmYiOnsiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiSlVPNUxfRUpW"
        "UkZIYXR5RGFkdHQzSk0yWmFFWmVOMmhRRTdoQm15cFZaMCIsImtpZCI6IjAzMzk2MjE5MjM3Zjc1YTY0ZjEyYWViN2YzOTcyM2FiIiwiYWxnIjoiRWREU0EiLCJ1c2UiOiJz"
        "aWcifX19."
        "U5rDRBhTcOi1IEZoa2zG7JyqSRtRv-gaz-ulz8X0g3Gdu55TJXGth2ZUZtkmR819w5PqVYbW9DJke5DTED_YCw"
    ),
    "launch": (
        "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1sYXVuY2grand0Iiwia2lkIjoiMDMzOTYyMTkyMzdmNzVhNjRmMTJhZWI3ZjM5NzIzYWIifQ."
        "eyJ2IjoxLCJraWQiOiIwMzM5NjIxOTIzN2Y3NWE2NGYxMmFlYjdmMzk3MjNhYiIsInRhZyI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1"
        "Njc4OWFiY2RlZiIsImxhdW5jaF9pZCI6IjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNjZGRlZWZmIiwiaG9zdCI6ImJ1aWxkLTEuZXhhbXBsZS5jb20iLCJsYXVuY2giOiJy"
        "dW4iLCJkZWxlZ2F0aW9uIjoiYWdkXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3X2ZlZGNiYTk4NzY1NDMyMTAiLCJpYXQiOjE4MDAwMDAxMDAsImV4cCI6MTgw"
        "MDAwMzcwMCwiY25mIjp7Imp3ayI6eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkYwVlR0RmJkMzhhUWpzcXh3UUgtYXJJZUs2b0dGM2xiZlVPbU5JS1pQOVUi"
        "LCJraWQiOiI2ODg5NGQ1OGYxOGYyYzM0ZDQ5ZWIyZjRiMTEwZTA0MiIsImFsZyI6IkVkRFNBIiwidXNlIjoic2lnIn19fQ."
        "pRUVEBRDsQa7zsMevVpoJMpp1ijaLBZTeqZYMSF8PhaYVBgtEPgPJtx5uCk0Tg-YZzvGWUjrcwfvjUBMfZkYDw"
    ),
    "method": "POST",
    "target_uri": "https://gateway.example.com/anthropic/v1/messages?beta=true",
    "body": '{"model":"example-model","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}',
    "content_digest": "sha-256=:eTnNFHWyIfM5AHv7QZVKvJDaRDjC4jjw5cJklw1XSRg=:",
    "signature_input": (
        'agent-tag=("@method" "@target-uri" "content-digest");created=1800000200;nonce="000102030405060708090a0b0c0d0e0f";'
        'keyid="68894d58f18f2c34d49eb2f4b110e042";alg="ed25519";tag="agent-tag"'
    ),
    "signature": "agent-tag=:YFTt9ls1qRiSXjCy4laHgQURhI9q81c9bfG2nIgPjZEcN53K7ao7TKoT45yweKOhuDUZ0GX/eNpOp76HeBtECg==:",
}


def seeded_key(first):
    """The key whose seed is the 32 consecutive bytes first, first+1, ..."""
    return Ed25519PrivateKey.from_private_bytes(bytes(range(first, first + 32))).public_key()


def verify_spec_vector(spec_path):
    v = VECTOR
    spec = spec_path.read_text(encoding="utf-8")
    for name in ("delegation", "launch", "signature_input", "signature", "content_digest", "delegation_id", "tag_id", "target_uri", "body"):
        check(v[name] in spec, f"docs/spec.md section 14.8 no longer contains the {name} used by this script")
    steps = []

    owner, device, launch = seeded_key(0x00), seeded_key(0x40), seeded_key(0x60)
    check(fingerprint(owner) == v["owner_fp"], "owner fingerprint")
    check(fingerprint(device) == v["device_fp"], "device fingerprint")
    check(fingerprint(launch) == v["launch_fp"], "per-launch fingerprint")
    steps.append("fingerprints of the seeded owner, device and per-launch keys")

    deleg = open_jws(v["delegation"], "agent-tag-delegation+jwt", owner)
    check(deleg["id"] == v["delegation_id"] and deleg["tags"] == [v["tag_id"]], "delegation content")
    check(jwk_public(deleg["cnf"]["jwk"]).public_bytes_raw() == raw_public(device), "delegation cnf is not the device key")
    steps.append("delegation JWS signed by the owner key")

    cert = open_jws(v["launch"], "agent-tag-launch+jwt", device)
    check(cert["delegation"] == v["delegation_id"] and cert["tag"] == v["tag_id"], "certificate content")
    check(jwk_public(cert["cnf"]["jwk"]).public_bytes_raw() == raw_public(launch), "certificate cnf is not the per-launch key")
    steps.append("launch certificate JWS signed by the device key")

    body = v["body"].encode("utf-8")
    check(len(body) == 88, "the vector body is 88 bytes")
    headers = FieldLines([
        ("Content-Type", "application/json"),
        ("Content-Digest", v["content_digest"]),
        ("Signature-Input", v["signature_input"]),
        ("Signature", v["signature"]),
    ])
    check(digest_matches(headers, body), "computed Content-Digest differs from the spec's")
    steps.append("Content-Digest computed from the body equals the spec's")
    library_verify(SpecClockVerifier, v["method"], v["target_uri"], headers, body, launch, None)
    steps.append("request signature verifies with http-message-signatures")
    must_fail("a changed body", lambda: library_verify(SpecClockVerifier, v["method"], v["target_uri"], headers, body + b"\n", launch, None))
    steps.append("the vector with a changed body is rejected")
    return steps


def main(argv):
    if len(argv) != 2:
        print(__doc__.split("\n\n")[0], file=sys.stderr)
        print("usage: httpsig_verify.py <capture-dir>", file=sys.stderr)
        return 2
    captures = sorted(Path(argv[1]).glob("*.json"))
    if not captures:
        print(f"FAIL: no capture files in {argv[1]}", file=sys.stderr)
        return 1
    modes = set()
    failures = 0

    def report(name, fn):
        nonlocal failures
        try:
            for step in fn():
                print(f"ok   {name}: {step}")
        except (Failure, InvalidSignature, KeyError, ValueError) as err:
            failures += 1
            print(f"FAIL {name}: {type(err).__name__}: {err}", file=sys.stderr)

    for path in captures:
        report(path.name, lambda p=path: verify_capture(p))
        try:
            modes.add(json.loads(path.read_text(encoding="utf-8"))["mode"])
        except (ValueError, KeyError):
            pass
    if modes != {"personal", "delegated"}:
        failures += 1
        print(f"FAIL captures cover the modes {sorted(modes)}, want personal and delegated", file=sys.stderr)
    spec = Path(__file__).resolve().parent.parent / "docs" / "spec.md"
    report("docs/spec.md 14.8", lambda: verify_spec_vector(spec))
    if failures:
        print(f"{failures} failure(s)", file=sys.stderr)
        return 1
    print(f"ok: {len(captures)} captured requests and the spec vector verify with http-message-signatures 3.1.0")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

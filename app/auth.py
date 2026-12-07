"""Scan authorization: short-lived, single-use, file-bound tokens.

The passwordless Security Lab (Vercel) signs a token server-side for
one specific file, identified by its SHA-256 hash and size. The browser then uploads that file directly to
this API with `Authorization: Bearer <token>`. Tokens are Ed25519-signed. This service holds only the
public verification keys for scan tokens, not the issuers' private signing keys.
Receipt signing uses a separate key, managed by app/receipts.py.

Token format: base64url(JSON claims) "." base64url(Ed25519 signature over the JSON bytes)
Claims: aud, iat, exp, jti, sha256, size.

Two issuers are trusted, each with its own key pair, and which one signed a token is decided by
the key that verifies it, never by a claim:
  - "lab": the Security Lab (SECURITY_ENGINE_TOKEN_PUBLIC_KEY), unchanged;
  - "conversion": the FilesMagic Conversion Engine (SECURITY_ENGINE_CONVERSION_TOKEN_PUBLIC_KEY).
Only conversion-issued scans receive a signed scan receipt (app/receipts.py).
"""

import base64
import binascii
import json
import os
import secrets
import time
from collections import defaultdict, deque

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

AUDIENCE = "filesmagic-security-engine/scan"
MAX_TOKEN_LIFETIME = 300  # seconds; the Lab issues 120 s tokens
CLOCK_SKEW = 30  # seconds tolerated between Vercel and Render clocks
MAX_TOKEN_CHARS = 2048

# Unauthorized-request throttling, per client address.
MAX_FAILURES_PER_MINUTE = 20


class AuthError(Exception):
    """The request carries no valid scan token. The message is safe to return; `code` is stable."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


def load_public_key(value: str, name: str = "SECURITY_ENGINE_TOKEN_PUBLIC_KEY") -> Ed25519PublicKey | None:
    """base64 DER (SubjectPublicKeyInfo) of an Ed25519 key."""
    if not value:
        return None
    key = load_der_public_key(base64.b64decode(value))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{name} must be an Ed25519 public key.")
    return key


# None = not configured: tokens from that issuer are refused (fail closed).
PUBLIC_KEY = load_public_key(os.environ.get("SECURITY_ENGINE_TOKEN_PUBLIC_KEY", ""))
CONVERSION_PUBLIC_KEY = load_public_key(os.environ.get("SECURITY_ENGINE_CONVERSION_TOKEN_PUBLIC_KEY", ""),
                                        "SECURITY_ENGINE_CONVERSION_TOKEN_PUBLIC_KEY")


def distinct_issuer_keys() -> bool:
    """False when the Lab and the Conversion Engine share a key: their tokens would be
    indistinguishable (they verify as "lab"), so no receipt would ever be issued."""
    if PUBLIC_KEY is None or CONVERSION_PUBLIC_KEY is None:
        return True
    return PUBLIC_KEY.public_bytes_raw() != CONVERSION_PUBLIC_KEY.public_bytes_raw()

# In-memory authorization state supports one API instance. With multiple instances,
# replay protection and failed-request counts would apply independently on each instance.
# Use a shared state store (such as Redis) before scaling horizontally.
_used_tokens: dict[str, float] = {}  # jti -> exp
_failures: dict[str, deque] = defaultdict(deque)


def _b64decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def verify(authorization: str, now: float | None = None) -> dict:
    """Validate the Authorization header and consume the token. Returns its claims, plus
    "issuer": "lab" or "conversion", set from the key that verified the signature."""
    issuers = [(name, key) for name, key in (("lab", PUBLIC_KEY), ("conversion", CONVERSION_PUBLIC_KEY)) if key]
    if not issuers:
        raise AuthError("Scanning is disabled: the engine has no token verification key configured.", "AUTH_NOT_CONFIGURED")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > MAX_TOKEN_CHARS:
        raise AuthError("Missing or malformed scan token.", "AUTH_MISSING")
    issuer = None
    try:
        payload_b64, sig_b64 = token.strip().split(".")
        payload, signature = _b64decode(payload_b64), _b64decode(sig_b64)
        for name, key in issuers:
            try:
                key.verify(signature, payload)
                issuer = name
                break
            except InvalidSignature:
                continue
        if issuer is None:
            raise InvalidSignature
        claims = json.loads(payload)
    except (ValueError, binascii.Error, InvalidSignature):
        raise AuthError("Invalid scan token.", "AUTH_INVALID") from None

    now = time.time() if now is None else now
    try:
        valid = (
            claims["aud"] == AUDIENCE
            and claims["iat"] - CLOCK_SKEW <= now < claims["exp"]
            and claims["exp"] - claims["iat"] <= MAX_TOKEN_LIFETIME
            and isinstance(claims["jti"], str) and 16 <= len(claims["jti"]) <= 64
            and isinstance(claims["sha256"], str) and len(claims["sha256"]) == 64
            and isinstance(claims["size"], int) and claims["size"] >= 0
        )
    except (KeyError, TypeError):
        valid = False
    if not valid:
        raise AuthError("Scan token is expired or not valid for this service.", "AUTH_EXPIRED_OR_INVALID_CLAIMS")

    for jti, exp in list(_used_tokens.items()):
        if exp <= now:
            del _used_tokens[jti]
    if claims["jti"] in _used_tokens:
        raise AuthError("Scan token has already been used.", "AUTH_REPLAYED")
    _used_tokens[claims["jti"]] = claims["exp"]
    return {**claims, "issuer": issuer}


def mint_token(key: Ed25519PrivateKey, sha256: str, size: int, lifetime: int = 120, now: float | None = None) -> str:
    """Python counterpart of the Lab's token issuer (frontend/lib/auth.ts). Used by tests and the
    offline evaluation harness; the deployed engine never holds a private key."""
    now = int(time.time() if now is None else now)
    claims = {"aud": AUDIENCE, "iat": now, "exp": now + lifetime, "jti": secrets.token_hex(16),
              "sha256": sha256, "size": size}
    payload = json.dumps(claims, separators=(",", ":")).encode()
    return f"{_b64encode(payload)}.{_b64encode(key.sign(payload))}"


def too_many_failures(client: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    q = _failures.get(client)
    while q and q[0] <= now - 60:
        q.popleft()
    return bool(q) and len(q) >= MAX_FAILURES_PER_MINUTE


def record_failure(client: str, now: float | None = None) -> None:
    if len(_failures) > 10_000:  # bound memory if many addresses fail
        _failures.clear()
    _failures[client].append(time.time() if now is None else now)


def reset() -> None:
    _used_tokens.clear()
    _failures.clear()

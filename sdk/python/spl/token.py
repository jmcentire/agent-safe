"""Token minting and verification for Agent-Safe capability tokens.

Ed25519 signing requires the `cryptography` package:
    pip install agent-safe-spl[crypto]
"""

import json
import re
from datetime import datetime, timezone
from typing import Any, Optional

from .parser import parse
from .evaluator import eval_policy
from .crypto import verify_ed25519, sha256


def generate_keypair() -> tuple[str, str]:
    """Generate an Ed25519 keypair.

    Returns:
        (public_key_hex, private_key_hex)

    Requires the `cryptography` package.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat, PrivateFormat, NoEncryption,
    )

    private_key = Ed25519PrivateKey.generate()
    pub_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    # Extract the 32-byte seed from PKCS8 DER
    priv_der = private_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    priv_seed = priv_der[-32:]  # Last 32 bytes of PKCS8 DER is the seed
    return pub_bytes.hex(), priv_seed.hex()


def _key(value):
    return isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value) is not None


def _legacy_payload(policy, merkle_root, hash_chain_commitment, sealed, expires):
    fields = [policy, merkle_root, hash_chain_commitment, expires]
    if not isinstance(policy, str) or type(sealed) is not bool:
        raise ValueError("invalid signature")
    for field in fields:
        if field is not None and (not isinstance(field, str) or "\0" in field):
            raise ValueError("invalid signature")
    return "\0".join([policy.strip(), merkle_root or "", hash_chain_commitment or "",
                      "1" if sealed else "0", expires or ""]).encode()


def signing_payload(policy: str, merkle_root=None, hash_chain_commitment=None,
                    sealed=False, expires=None, pop_key=None) -> bytes:
    """Encode the issuer's versioned, NUL-separated signing payload."""
    if pop_key not in (None, "") and not _key(pop_key):
        raise ValueError("invalid signature")
    body = _legacy_payload(policy, merkle_root, hash_chain_commitment, sealed, expires)
    return b"\0".join([b"agent-safe-token", b"0.3.0", body, (pop_key or "").encode()])


def _payload(t, legacy=False):
    fields = (t.get("policy"), t.get("merkle_root"), t.get("hash_chain_commitment"),
              t.get("sealed", False), t.get("expires"))
    if legacy:
        return _legacy_payload(*fields)
    return signing_payload(*fields, t.get("pop_key"))


def _canonical(value):
    if value is None:
        return "null"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is str:
        escaped = re.sub(r'["\\\x00-\x1f]', lambda m: "\\" + m[0] if m[0] in '"\\'
                         else f"\\u{ord(m[0]):04x}", value)
        return '"' + escaped + '"'
    if type(value) in (int, float) and abs(value) <= 9007199254740991 and int(value) == value:
        return str(int(value))
    if type(value) is list:
        return "[" + ",".join(map(_canonical, value)) + "]"
    if type(value) is dict and all(type(k) is str for k in value):
        return "{" + ",".join(_canonical(k) + ":" + _canonical(value[k])
                              for k in sorted(value)) + "}"
    raise ValueError("request cannot be canonicalized")


def canonical_request(req: dict) -> bytes:
    """Encode the JSON request with Unicode key order and safe integers."""
    if type(req) is not dict:
        raise ValueError("request cannot be canonicalized")
    try:
        return _canonical(req).encode()
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("request cannot be canonicalized") from exc


def _proof(payload, req, challenge):
    if not isinstance(challenge, str) or not challenge or "\0" in challenge:
        raise ValueError("PoP binding requires challenge")
    try:
        nonce = challenge.encode()
    except UnicodeError as exc:
        raise ValueError("PoP binding requires challenge") from exc
    return sha256(b"\0".join([b"agent-safe-pop", b"0.3.0", sha256(payload).hex().encode(),
                              sha256(canonical_request(req)).hex().encode(), nonce]))


def create_presentation_signature(token, agent_private_key_hex, req, challenge) -> str:
    digest = _proof(_payload(token), req, challenge)
    if not _key(agent_private_key_hex):
        raise ValueError("invalid private key")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(agent_private_key_hex))
    return key.sign(digest).hex()


def _verify(message, signature, key):
    if not isinstance(signature, str) or not re.fullmatch(r"[a-fA-F0-9]{128}", signature):
        return False
    try:
        return verify_ed25519(message, signature, key)
    except RuntimeError:
        return False


def mint(
    policy: str,
    private_key_hex: str,
    *,
    merkle_root: Optional[str] = None,
    hash_chain_commitment: Optional[str] = None,
    sealed: bool = False,
    expires: Optional[str] = None,
    pop_key: Optional[str] = None,
) -> dict[str, Any]:
    """Mint a signed capability token.

    Args:
        policy: SPL policy source string
        private_key_hex: Hex-encoded Ed25519 private key (32-byte seed)
        merkle_root: Optional Merkle root hex
        hash_chain_commitment: Optional hash chain commitment hex
        sealed: Whether the token is sealed (prevents further attenuation)
        expires: Optional ISO 8601 expiration timestamp

    Returns:
        Token dict with signature

    Requires the `cryptography` package.
    """
    payload = signing_payload(policy, merkle_root, hash_chain_commitment, sealed, expires, pop_key)
    if not _key(private_key_hex):
        raise ValueError("invalid private key")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    seed = bytes.fromhex(private_key_hex)
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    pub_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    signature = private_key.sign(payload)

    token = {
        "version": "0.3.0",
        "policy": policy.strip(),
        "sealed": sealed,
        "public_key": pub_bytes.hex(),
        "signature": signature.hex(),
    }
    if merkle_root:
        token["merkle_root"] = merkle_root
    if hash_chain_commitment:
        token["hash_chain_commitment"] = hash_chain_commitment
    if expires:
        token["expires"] = expires
    if pop_key:
        token["pop_key"] = pop_key

    return token


def verify_token(
    token: dict | str,
    req: dict[str, Any],
    *,
    trusted_keys: list[str],
    vars: Optional[dict[str, Any]] = None,
    per_day_count: Any = None,
    crypto: Optional[dict] = None,
    now: Optional[str] = None,
    presentation_signature: Optional[str] = None,
    challenge: Optional[str] = None,
    allow_legacy_bearer: bool = False,
) -> dict[str, Any]:
    """Verify a token's signature and evaluate its policy.

    Args:
        token: Token dict or JSON string
        req: Request dict
        vars: Host variables (e.g. allowed_recipients)
        per_day_count: Callback(action, day) -> int
        crypto: Dict of crypto callbacks (dpop_ok, merkle_ok, vrf_ok, thresh_ok)
        now: Current time as ISO 8601 string (defaults to now)

    Returns:
        {"allow": bool, "sealed": bool, "error": str | None}
    """
    sealed = False

    def refuse(error):
        return {"allow": False, "sealed": sealed, "error": error}

    if not isinstance(trusted_keys, (list, tuple)) or not trusted_keys:
        return refuse("no trusted keys")
    try:
        t = json.loads(token) if isinstance(token, str) else token
    except (ValueError, RecursionError):
        return refuse("unsupported token version")
    if not isinstance(t, dict) or t.get("version") not in ("0.2.0", "0.3.0"):
        return refuse("unsupported token version")
    sealed = t.get("sealed") is True
    holder = t.get("pop_key")
    legacy = t["version"] == "0.2.0"
    if legacy:
        if isinstance(holder, str) and holder:
            return refuse("legacy token names a holder")
        if allow_legacy_bearer is not True:
            return refuse("legacy token refused")

    issuer = t.get("public_key")
    trusted = next((k for k in trusted_keys if _key(k) and _key(issuer)
                    and k.lower() == issuer.lower()), None)
    if trusted is None:
        return refuse("untrusted issuer key")
    if holder is not None and not isinstance(holder, str):
        return refuse("invalid signature")
    try:
        payload = _payload(t, legacy)
    except ValueError:
        return refuse("invalid signature")
    if not _verify(payload, t.get("signature"), trusted):
        return refuse("invalid signature")

    # Check expiration
    if t.get("expires"):
        exp = datetime.fromisoformat(t["expires"])
        current = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
        if hasattr(current, 'tzinfo') and current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        if hasattr(exp, 'tzinfo') and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if current > exp:
            return {"allow": False, "sealed": sealed, "error": "token expired"}

    if holder:
        if not presentation_signature:
            return refuse("PoP binding requires presentation signature")
        try:
            digest = _proof(payload, req, challenge)
        except ValueError as exc:
            return refuse(str(exc))
        if not _verify(digest, presentation_signature, holder):
            return refuse("invalid presentation signature")

    # Parse and evaluate
    ast = parse(t["policy"])

    ctx_vars = dict(vars or {})
    if now:
        ctx_vars["now"] = now

    ctx = {
        "req": req,
        "vars": ctx_vars,
        "now": now or datetime.now(timezone.utc).isoformat(),
        "per_day_count": per_day_count or (lambda _a, _d: 0),
        "crypto": crypto or {},
    }

    result = eval_policy(ast, ctx)
    allow = bool(result) if result is not None else False

    return {"allow": allow, "sealed": sealed}

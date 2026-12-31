import base64
from contextvars import ContextVar
from functools import wraps
import json
import logging
import os
import subprocess
import tempfile
import time
import urllib.request

logger = logging.getLogger(__name__)

# Holds verified JWT claims for the active Lambda invocation
current_user_claims: ContextVar[dict | None] = ContextVar("current_user_claims", default=None)


def get_current_user_claims() -> dict | None:
    """Return the verified Entra ID claims for the current request, if authenticated."""
    return current_user_claims.get()


class EntraJWTValidator:
    """Zero-dependency Entra ID JWT signature & claim validator with in-memory JWKS caching."""

    def __init__(
        self,
        tenant_id: str | None = None,
        expected_audience: str | list[str] | None = None,
        jwks_ttl_seconds: int = 3600,
    ):
        self.tenant_id = tenant_id or os.environ["ENTRA_TENANT_ID"]
        raw_aud = expected_audience or os.environ["ENTRA_AUDIENCE"]
        aud_list = [raw_aud] if isinstance(raw_aud, str) else list(raw_aud)

        # Accept both raw GUID and api://<GUID> formats issued by Entra ID
        self.valid_audiences = set()
        for aud in aud_list:
            self.valid_audiences.add(aud)
            if not aud.startswith("api://"):
                self.valid_audiences.add(f"api://{aud}")

        self.expected_issuer = f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"
        self.jwks_url = f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys"
        self.jwks_ttl_seconds = jwks_ttl_seconds
        self._jwks_cache: dict = {"keys": {}, "expires_at": 0.0}

    @staticmethod
    def _b64url_decode(data: str) -> bytes:
        padding = "=" * (-len(data) % 4)
        return base64.urlsafe_b64decode(data + padding)

    def _get_jwks_by_kid(self, force_refresh: bool = False) -> dict[str, dict]:
        now = time.time()
        if not force_refresh and self._jwks_cache["keys"] and now < self._jwks_cache["expires_at"]:
            return self._jwks_cache["keys"]

        req = urllib.request.Request(self.jwks_url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            jwks_data = json.loads(resp.read().decode("utf-8"))

        keys_by_kid = {k["kid"]: k for k in jwks_data.get("keys", []) if "kid" in k}
        self._jwks_cache["keys"] = keys_by_kid
        self._jwks_cache["expires_at"] = now + self.jwks_ttl_seconds
        return keys_by_kid

    def _verify_rs256_signature(self, signing_input: bytes, signature: bytes, jwk: dict) -> bool:
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding, rsa

            n = int.from_bytes(self._b64url_decode(jwk["n"]), "big")
            e = int.from_bytes(self._b64url_decode(jwk["e"]), "big")
            public_key = rsa.RSAPublicNumbers(e, n).public_key()
            public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return True
        except ImportError:
            pass
        except Exception:
            return False

        # Pure-stdlib OpenSSL CLI fallback using x5c certificate
        x5c_list = jwk.get("x5c") or []
        if not x5c_list:
            return False

        pem_cert = (
            "-----BEGIN CERTIFICATE-----\n"
            + "\n".join(x5c_list[0][i : i + 64] for i in range(0, len(x5c_list[0]), 64))
            + "\n-----END CERTIFICATE-----\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as cert_file, \
             tempfile.NamedTemporaryFile("wb") as msg_file, \
             tempfile.NamedTemporaryFile("wb") as sig_file, \
             tempfile.NamedTemporaryFile("wb") as pub_file:
            cert_file.write(pem_cert)
            cert_file.flush()
            msg_file.write(signing_input)
            msg_file.flush()
            sig_file.write(signature)
            sig_file.flush()

            subprocess.run(
                ["openssl", "x509", "-pubkey", "-noout", "-in", cert_file.name],
                stdout=pub_file,
                check=True,
            )
            pub_file.flush()

            res = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", pub_file.name, "-signature", sig_file.name, msg_file.name],
                capture_output=True,
            )
            return res.returncode == 0

    def validate_headers(self, headers: dict, header_name: str = "x-user-authorization") -> dict:
        """Extract and validate the Entra ID Bearer JWT from HTTP headers."""
        raw_header = next(
            (v for k, v in (headers or {}).items() if k.lower() == header_name.lower()),
            "",
        )
        if not raw_header.startswith("Bearer "):
            raise PermissionError(f"Missing or invalid {header_name} bearer token")

        token = raw_header.split(" ", 1)[1].strip()
        parts = token.split(".")
        if len(parts) != 3:
            raise PermissionError("Malformed JWT structure")

        header_b64, payload_b64, sig_b64 = parts
        jwt_header = json.loads(self._b64url_decode(header_b64).decode("utf-8"))
        claims = json.loads(self._b64url_decode(payload_b64).decode("utf-8"))
        signature = self._b64url_decode(sig_b64)

        if jwt_header.get("alg") != "RS256":
            raise PermissionError(f"Unsupported JWT algorithm: {jwt_header.get('alg')}")

        kid = jwt_header.get("kid")
        jwk = self._get_jwks_by_kid().get(kid) or self._get_jwks_by_kid(force_refresh=True).get(kid)
        if not jwk:
            raise PermissionError(f"Signing key '{kid}' not found in Entra ID JWKS")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if not self._verify_rs256_signature(signing_input, signature, jwk):
            raise PermissionError("Invalid JWT cryptographic signature")

        now = int(time.time())
        if claims.get("exp") is not None and now >= int(claims["exp"]):
            raise PermissionError("JWT token has expired")
        if claims.get("nbf") is not None and now < int(claims["nbf"]):
            raise PermissionError("JWT token is not yet valid")

        if claims.get("iss") != self.expected_issuer:
            raise PermissionError(f"Invalid issuer: {claims.get('iss')}")

        aud = claims.get("aud")
        aud_match = (aud in self.valid_audiences) if isinstance(aud, str) else bool(set(aud or []) & self.valid_audiences)
        if not aud_match:
            raise PermissionError(f"Invalid audience: {aud}")

        return claims


def authenticate_mcp_lambda_event(
    event: dict,
    validator: EntraJWTValidator,
    header_name: str = "x-user-authorization",
) -> tuple[dict | None, dict | None]:
    """
    Validate user JWT on Lambda MCP requests.
    Returns (claims, error_response). Allows unauthenticated Gateway background syncs (e.g., tools/list).
    """
    headers = event.get("headers") or {}
    raw_body = event.get("body") or "{}"
    try:
        body_json = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
    except Exception:
        body_json = {}

    mcp_method = body_json.get("method") if isinstance(body_json, dict) else None
    has_user_header = header_name.lower() in {k.lower() for k in headers}

    if not has_user_header and mcp_method != "tools/call":
        return None, None

    try:
        claims = validator.validate_headers(headers, header_name=header_name)
        return claims, None
    except Exception as exc:
        logger.warning(f"Entra ID JWT validation failed on {mcp_method}: {exc}")
        return None, {
            "statusCode": 401,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"error": "Unauthorized", "detail": str(exc)}),
        }


def require_entra_auth(
    roles: list[str] | None = None,
    scopes: list[str] | None = None,
    groups: list[str] | None = None,
):
    """
    Decorator for @mcp.tool() async functions to enforce user authentication
    and optional RBAC/scope/group checks (any match in a provided list grants access).
    """
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            claims = current_user_claims.get()
            if not claims:
                logger.warning(f"Blocked unauthenticated call to '{func.__name__}'")
                return f"Unauthorized: Valid user identity token is required to call {func.__name__}."

            user_label = claims.get("preferred_username") or claims.get("upn") or claims.get("sub", "unknown")

            if roles:
                token_roles = set(claims.get("roles") or [])
                if not (token_roles & set(roles)):
                    logger.warning(f"Role check failed for '{user_label}' on '{func.__name__}'")
                    return f"Forbidden: User '{user_label}' lacks required role(s) {roles}."

            if scopes:
                token_scopes = set((claims.get("scp") or "").split())
                if not (token_scopes & set(scopes)):
                    logger.warning(f"Scope check failed for '{user_label}' on '{func.__name__}'")
                    return f"Forbidden: User '{user_label}' lacks required scope(s) {scopes}."

            if groups:
                token_groups = set(claims.get("groups") or [])
                if not (token_groups & set(groups)):
                    logger.warning(f"Group check failed for '{user_label}' on '{func.__name__}'")
                    return f"Forbidden: User '{user_label}' is not in an authorized group."

            logger.info(f"Authorized '{user_label}' (aud={claims.get('aud')}) for '{func.__name__}'")
            return await func(*args, **kwargs)

        return wrapper
    return decorator
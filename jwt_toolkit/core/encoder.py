"""JWT encoding (generation) functionality."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt

from jwt_toolkit.models.keys import Algorithm


class TokenGenerationError(Exception):
    """Error generating token."""

    pass


class JWTEncoder:
    """JWT token encoder with support for various algorithms."""

    def __init__(
        self,
        secret: str | None = None,
        private_key: str | Path | None = None,
        algorithm: str = "HS256",
    ):
        """
        Initialize JWT encoder.

        Args:
            secret: Secret key for HMAC algorithms
            private_key: Private key (str or path) for RSA/ECDSA algorithms
            algorithm: Signing algorithm (default: HS256)
        """
        self.secret = secret
        self.private_key = self._load_key(private_key) if private_key else None
        self.algorithm = algorithm

    def _load_key(self, key: str | Path) -> str:
        """Load key from file or return as string."""
        if isinstance(key, Path):
            return key.read_text()
        elif isinstance(key, str) and Path(key).exists():
            return Path(key).read_text()
        return key

    def encode(
        self,
        payload: dict[str, Any],
        headers: dict[str, Any] | None = None,
    ) -> str:
        """
        Encode a payload into a JWT token.

        Args:
            payload: Claims to include in the token
            headers: Additional headers to include

        Returns:
            Encoded JWT token string

        Raises:
            TokenGenerationError: If token cannot be generated
        """
        try:
            # Get the signing key
            key = self._get_signing_key()

            if key is None:
                raise TokenGenerationError(
                    "No signing key provided. Provide either secret or private_key."
                )

            # Encode the token
            token = jwt.encode(
                payload=payload,
                key=key,
                algorithm=self.algorithm,
                headers=headers,
            )

            return token

        except Exception as e:
            raise TokenGenerationError(f"Failed to generate token: {e}") from e

    def _get_signing_key(self) -> str | None:
        """Get the appropriate key for signing based on algorithm."""
        if self.algorithm.startswith("HS"):
            return self.secret
        elif self.algorithm.startswith(("RS", "ES", "PS")):
            return self.private_key
        return None

    def generate_with_expiry(
        self,
        payload: dict[str, Any],
        expires_in: int | timedelta,
        headers: dict[str, Any] | None = None,
    ) -> str:
        """
        Generate a token with automatic expiration.

        Args:
            payload: Claims to include in the token
            expires_in: Expiration time (seconds or timedelta)
            headers: Additional headers to include

        Returns:
            Encoded JWT token string
        """
        if isinstance(expires_in, int):
            expires_in = timedelta(seconds=expires_in)

        exp_time = datetime.now(timezone.utc) + expires_in
        payload["exp"] = int(exp_time.timestamp())

        return self.encode(payload, headers)

    def generate_standard_claims(
        self,
        subject: str | None = None,
        issuer: str | None = None,
        audience: str | list[str] | None = None,
        expires_in: int | timedelta | None = None,
        not_before: datetime | None = None,
        jwt_id: str | None = None,
        issued_at: datetime | None = None,
        additional_claims: dict[str, Any] | None = None,
    ) -> str:
        """
        Generate a token with standard JWT claims.

        Args:
            subject: Subject (sub) claim
            issuer: Issuer (iss) claim
            audience: Audience (aud) claim
            expires_in: Expiration time from now (seconds or timedelta)
            not_before: Not before (nbf) claim
            jwt_id: JWT ID (jti) claim
            issued_at: Issued at (iat) claim (defaults to now)
            additional_claims: Any additional custom claims

        Returns:
            Encoded JWT token string
        """
        payload: dict[str, Any] = {}

        # Add standard claims
        if subject:
            payload["sub"] = subject
        if issuer:
            payload["iss"] = issuer
        if audience:
            payload["aud"] = audience
        if jwt_id:
            payload["jti"] = jwt_id

        # Add timestamps
        now = datetime.now(timezone.utc)
        payload["iat"] = int((issued_at or now).timestamp())

        if expires_in:
            if isinstance(expires_in, int):
                expires_in = timedelta(seconds=expires_in)
            exp_time = now + expires_in
            payload["exp"] = int(exp_time.timestamp())

        if not_before:
            payload["nbf"] = int(not_before.timestamp())

        # Add custom claims
        if additional_claims:
            payload.update(additional_claims)

        return self.encode(payload)

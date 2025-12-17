"""JWT decoding functionality."""

import base64
from pathlib import Path
from typing import Any

import jwt
from jwt.exceptions import DecodeError

from jwt_toolkit.models.token import DecodedToken


class JWTToolkitError(Exception):
    """Base exception for jwt-toolkit."""

    pass


class TokenDecodeError(JWTToolkitError):
    """Error decoding token."""

    pass


class JWTDecoder:
    """JWT token decoder with support for various algorithms and keys."""

    def __init__(
        self,
        secret: str | None = None,
        public_key: str | Path | None = None,
        algorithms: list[str] | None = None,
    ):
        """
        Initialize JWT decoder.

        Args:
            secret: Secret key for HMAC algorithms
            public_key: Public key (str or path to file) for RSA/ECDSA algorithms
            algorithms: List of allowed algorithms (default: all common algorithms)
        """
        self.secret = secret
        self.public_key = self._load_key(public_key) if public_key else None
        self.algorithms = algorithms or [
            "HS256",
            "HS384",
            "HS512",
            "RS256",
            "RS384",
            "RS512",
            "ES256",
            "ES384",
            "ES512",
            "PS256",
            "PS384",
            "PS512",
        ]

    def _load_key(self, key: str | Path) -> str:
        """Load key from file or return as string."""
        if isinstance(key, Path):
            return key.read_text()
        elif isinstance(key, str) and Path(key).exists():
            return Path(key).read_text()
        return key

    def decode(
        self,
        token: str,
        verify: bool = False,
        options: dict[str, Any] | None = None,
    ) -> DecodedToken:
        """
        Decode a JWT token.

        Args:
            token: JWT token string
            verify: Whether to verify the signature
            options: Additional options for PyJWT decode

        Returns:
            DecodedToken object with header, payload, and signature

        Raises:
            TokenDecodeError: If token cannot be decoded
        """
        try:
            # Get the key for verification
            key = self._get_verification_key(token) if verify else None

            # Decode options
            decode_options = options or {}
            if not verify:
                decode_options["verify_signature"] = False

            # Decode the token
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(
                token,
                key=key,
                algorithms=self.algorithms,
                options=decode_options,
            )

            # Extract signature
            signature = self._extract_signature(token)

            return DecodedToken(
                header=header,
                payload=payload,
                signature=signature,
                raw_token=token,
            )

        except DecodeError as e:
            raise TokenDecodeError(f"Failed to decode token: {e}") from e
        except jwt.ExpiredSignatureError as e:
            # Still return the decoded token but raise after
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(
                token, options={"verify_signature": False}, algorithms=self.algorithms
            )
            signature = self._extract_signature(token)
            decoded = DecodedToken(
                header=header, payload=payload, signature=signature, raw_token=token
            )
            error = TokenDecodeError(f"Token has expired: {e}")
            error.decoded_token = decoded  # type: ignore
            raise error from e
        except jwt.InvalidSignatureError as e:
            # Still return the decoded token but raise after
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(
                token, options={"verify_signature": False}, algorithms=self.algorithms
            )
            signature = self._extract_signature(token)
            decoded = DecodedToken(
                header=header, payload=payload, signature=signature, raw_token=token
            )
            error = TokenDecodeError(f"Invalid signature: {e}")
            error.decoded_token = decoded  # type: ignore
            raise error from e
        except Exception as e:
            raise TokenDecodeError(f"Failed to decode token: {e}") from e

    def _get_verification_key(self, token: str) -> str | None:
        """Get the appropriate key for verification based on algorithm."""
        header = jwt.get_unverified_header(token)
        algorithm = header.get("alg", "")

        if algorithm.startswith("HS"):
            return self.secret
        elif algorithm.startswith(("RS", "ES", "PS")):
            return self.public_key

        return None

    def _extract_signature(self, token: str) -> str:
        """Extract the signature part from a JWT token."""
        parts = token.split(".")
        if len(parts) != 3:
            raise TokenDecodeError("Invalid JWT format: expected 3 parts")
        return parts[2]

    def decode_without_verification(self, token: str) -> DecodedToken:
        """
        Decode a JWT token without verifying the signature.

        Args:
            token: JWT token string

        Returns:
            DecodedToken object
        """
        return self.decode(token, verify=False)

    def get_header(self, token: str) -> dict[str, Any]:
        """
        Get just the header from a JWT token.

        Args:
            token: JWT token string

        Returns:
            Dictionary containing the token header
        """
        try:
            return jwt.get_unverified_header(token)
        except Exception as e:
            raise TokenDecodeError(f"Failed to decode header: {e}") from e

    def get_payload(self, token: str, verify: bool = False) -> dict[str, Any]:
        """
        Get just the payload from a JWT token.

        Args:
            token: JWT token string
            verify: Whether to verify the signature

        Returns:
            Dictionary containing the token payload
        """
        decoded = self.decode(token, verify=verify)
        return decoded.payload

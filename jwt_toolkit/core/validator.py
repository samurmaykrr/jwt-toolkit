"""JWT validation functionality."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jwt

from jwt_toolkit.core.decoder import JWTDecoder, TokenDecodeError
from jwt_toolkit.models.claims import JWTClaims
from jwt_toolkit.models.token import TokenValidationResult


class TokenValidationError(Exception):
    """Error validating token."""

    pass


class JWTValidator:
    """JWT token validator with comprehensive validation rules."""

    def __init__(
        self,
        secret: str | None = None,
        public_key: str | Path | None = None,
        algorithms: list[str] | None = None,
    ):
        """
        Initialize JWT validator.

        Args:
            secret: Secret key for HMAC algorithms
            public_key: Public key (str or path) for RSA/ECDSA algorithms
            algorithms: List of allowed algorithms
        """
        self.decoder = JWTDecoder(
            secret=secret,
            public_key=public_key,
            algorithms=algorithms,
        )

    def validate(
        self,
        token: str,
        expected_issuer: str | None = None,
        expected_audience: str | list[str] | None = None,
        expected_subject: str | None = None,
        leeway: int = 0,
        verify_signature: bool = True,
    ) -> TokenValidationResult:
        """
        Validate a JWT token with comprehensive checks.

        Args:
            token: JWT token string
            expected_issuer: Expected issuer (iss) claim
            expected_audience: Expected audience (aud) claim
            expected_subject: Expected subject (sub) claim
            leeway: Leeway in seconds for time-based claims
            verify_signature: Whether to verify the signature

        Returns:
            TokenValidationResult with validation status and details
        """
        result = TokenValidationResult(is_valid=True)

        try:
            # Build decode options
            decode_options = {"verify_exp": True}
            # Only verify audience if one is expected
            if expected_audience is not None:
                decode_options["verify_aud"] = True

            # Decode the token
            decoded_token = self.decoder.decode(
                token,
                verify=verify_signature,
                options=decode_options,
            )
            result.token = decoded_token

            # Parse claims
            claims = JWTClaims(**decoded_token.payload)

            # Validate issuer
            if expected_issuer and claims.iss != expected_issuer:
                result.add_error(
                    f"Invalid issuer: expected '{expected_issuer}', got '{claims.iss}'"
                )

            # Validate audience
            if expected_audience:
                if isinstance(expected_audience, str):
                    expected_audience = [expected_audience]

                token_aud = claims.aud
                if isinstance(token_aud, str):
                    token_aud = [token_aud]

                if not token_aud or not any(aud in expected_audience for aud in token_aud):
                    result.add_error(
                        f"Invalid audience: expected one of {expected_audience}, got {token_aud}"
                    )

            # Validate subject
            if expected_subject and claims.sub != expected_subject:
                result.add_error(
                    f"Invalid subject: expected '{expected_subject}', got '{claims.sub}'"
                )

            # Validate expiration
            if claims.exp:
                now = datetime.now(timezone.utc).timestamp()
                if now > (claims.exp + leeway):
                    result.add_error(f"Token has expired (exp: {claims.exp}, now: {int(now)})")

            # Validate not-before
            if claims.nbf:
                now = datetime.now(timezone.utc).timestamp()
                if now < (claims.nbf - leeway):
                    result.add_error(f"Token not yet valid (nbf: {claims.nbf}, now: {int(now)})")

        except TokenDecodeError as e:
            result.add_error(str(e))
            # Try to get the decoded token from the exception
            if hasattr(e, "decoded_token"):
                result.token = e.decoded_token  # type: ignore
        except jwt.ExpiredSignatureError as e:
            result.add_error(f"Token has expired: {e}")
        except jwt.InvalidSignatureError as e:
            result.add_error(f"Invalid signature: {e}")
        except jwt.InvalidAudienceError as e:
            result.add_error(f"Invalid audience: {e}")
        except jwt.InvalidIssuerError as e:
            result.add_error(f"Invalid issuer: {e}")
        except Exception as e:
            result.add_error(f"Validation failed: {e}")

        return result

    def validate_signature_only(self, token: str) -> bool:
        """
        Validate only the signature of a token.

        Args:
            token: JWT token string

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            self.decoder.decode(token, verify=True)
            return True
        except Exception:
            return False

    def validate_time_claims(self, token: str, leeway: int = 0) -> TokenValidationResult:
        """
        Validate only time-based claims (exp, nbf).

        Args:
            token: JWT token string
            leeway: Leeway in seconds for time-based claims

        Returns:
            TokenValidationResult with validation status
        """
        result = TokenValidationResult(is_valid=True)

        try:
            decoded_token = self.decoder.decode(token, verify=False)
            result.token = decoded_token

            claims = JWTClaims(**decoded_token.payload)

            # Check expiration
            if claims.is_expired():
                result.add_error("Token has expired")

            # Check not-before
            if claims.is_not_yet_valid():
                result.add_error("Token is not yet valid")

        except Exception as e:
            result.add_error(f"Failed to validate time claims: {e}")

        return result

    def get_validation_errors(self, token: str, **kwargs: Any) -> list[str]:
        """
        Get a list of all validation errors for a token.

        Args:
            token: JWT token string
            **kwargs: Additional validation parameters

        Returns:
            List of validation error messages
        """
        result = self.validate(token, **kwargs)
        return result.errors

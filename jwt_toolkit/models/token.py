"""Pydantic models for JWT tokens and validation results."""

from typing import Any

from pydantic import BaseModel


class DecodedToken(BaseModel):
    """Represents a decoded JWT token."""

    header: dict[str, Any]
    payload: dict[str, Any]
    signature: str
    raw_token: str

    def get_algorithm(self) -> str:
        """Get the signing algorithm from header."""
        return self.header.get("alg", "unknown")

    def get_token_type(self) -> str:
        """Get the token type from header."""
        return self.header.get("typ", "JWT")


class TokenValidationResult(BaseModel):
    """Result of token validation."""

    is_valid: bool
    token: DecodedToken | None = None
    errors: list[str] = []

    def add_error(self, error: str) -> None:
        """Add a validation error."""
        self.errors.append(error)
        self.is_valid = False

    def has_errors(self) -> bool:
        """Check if there are any validation errors."""
        return len(self.errors) > 0

    def get_error_summary(self) -> str:
        """Get a summary of all errors."""
        if not self.errors:
            return "No errors"
        return "; ".join(self.errors)

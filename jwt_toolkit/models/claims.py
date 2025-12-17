"""Pydantic models for JWT claims."""

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator


class JWTClaims(BaseModel):
    """Standard JWT claims as defined in RFC 7519."""

    iss: str | None = Field(None, description="Issuer")
    sub: str | None = Field(None, description="Subject")
    aud: str | list[str] | None = Field(None, description="Audience")
    exp: int | None = Field(None, description="Expiration time (Unix timestamp)")
    iat: int | None = Field(None, description="Issued at (Unix timestamp)")
    nbf: int | None = Field(None, description="Not before (Unix timestamp)")
    jti: str | None = Field(None, description="JWT ID")

    # Allow additional custom claims
    model_config = {"extra": "allow"}

    @field_validator("exp", "iat", "nbf")
    @classmethod
    def validate_timestamp(cls, v: int | None) -> int | None:
        """Validate that timestamp is positive."""
        if v is not None and v < 0:
            raise ValueError("Timestamp must be positive")
        return v

    def is_expired(self) -> bool:
        """Check if the token is expired based on exp claim."""
        if self.exp is None:
            return False
        return datetime.now(timezone.utc).timestamp() > self.exp

    def is_not_yet_valid(self) -> bool:
        """Check if the token is not yet valid based on nbf claim."""
        if self.nbf is None:
            return False
        return datetime.now(timezone.utc).timestamp() < self.nbf

    def time_until_expiry(self) -> str:
        """Calculate time remaining until expiration."""
        if self.exp is None:
            return "Never expires"

        now = datetime.now(timezone.utc).timestamp()
        diff = self.exp - now

        if diff < 0:
            seconds = abs(int(diff))
            if seconds < 60:
                return f"Expired {seconds}s ago"
            minutes = seconds // 60
            if minutes < 60:
                return f"Expired {minutes}m ago"
            hours = minutes // 60
            if hours < 24:
                return f"Expired {hours}h ago"
            days = hours // 24
            return f"Expired {days}d ago"

        if diff < 60:
            return f"{int(diff)}s"

        minutes = int(diff // 60)
        if minutes < 60:
            seconds = int(diff % 60)
            return f"{minutes}m {seconds}s"

        hours = int(diff // 3600)
        if hours < 24:
            minutes = int((diff % 3600) // 60)
            return f"{hours}h {minutes}m"

        days = int(diff // 86400)
        hours = int((diff % 86400) // 3600)
        return f"{days}d {hours}h"

    def get_timestamp_as_datetime(self, claim_name: str) -> datetime | None:
        """Convert a timestamp claim to a datetime object."""
        timestamp = getattr(self, claim_name, None)
        if timestamp is None:
            return None
        return datetime.fromtimestamp(timestamp, tz=timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        """Convert claims to dictionary, excluding None values."""
        return {k: v for k, v in self.model_dump().items() if v is not None}

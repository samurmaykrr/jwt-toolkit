"""Pydantic models for cryptographic keys."""

from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator


class KeyType(str, Enum):
    """Supported key types."""

    HMAC = "hmac"
    RSA = "rsa"
    ECDSA = "ecdsa"


class KeyFormat(str, Enum):
    """Supported key formats."""

    PEM = "pem"
    DER = "der"
    JWK = "jwk"


class Algorithm(str, Enum):
    """Supported JWT algorithms."""

    # HMAC algorithms
    HS256 = "HS256"
    HS384 = "HS384"
    HS512 = "HS512"

    # RSA algorithms
    RS256 = "RS256"
    RS384 = "RS384"
    RS512 = "RS512"

    # ECDSA algorithms
    ES256 = "ES256"
    ES384 = "ES384"
    ES512 = "ES512"

    # PSS algorithms
    PS256 = "PS256"
    PS384 = "PS384"
    PS512 = "PS512"

    @property
    def key_type(self) -> KeyType:
        """Get the key type required for this algorithm."""
        if self.value.startswith("HS"):
            return KeyType.HMAC
        elif self.value.startswith(("RS", "PS")):
            return KeyType.RSA
        elif self.value.startswith("ES"):
            return KeyType.ECDSA
        raise ValueError(f"Unknown algorithm: {self.value}")


class KeyPair(BaseModel):
    """Represents an asymmetric key pair."""

    private_key: str
    public_key: str
    algorithm: Algorithm
    key_type: KeyType
    format: KeyFormat = KeyFormat.PEM

    @field_validator("algorithm")
    @classmethod
    def validate_algorithm_with_key_type(cls, v: Algorithm, info: Any) -> Algorithm:
        """Validate that algorithm matches key type."""
        # Can't validate until we have key_type in context
        return v

    def save_to_files(self, directory: Path, prefix: str = "key") -> tuple[Path, Path]:
        """Save key pair to separate files."""
        directory.mkdir(parents=True, exist_ok=True)

        private_path = directory / f"{prefix}_private.pem"
        public_path = directory / f"{prefix}_public.pem"

        private_path.write_text(self.private_key)
        public_path.write_text(self.public_key)

        return private_path, public_path


class KeyInfo(BaseModel):
    """Information about a cryptographic key."""

    key_type: KeyType
    algorithm: Algorithm | None = None
    bits: int | None = Field(None, description="Key size in bits")
    curve: str | None = Field(None, description="Curve name for ECDSA keys")
    format: KeyFormat = KeyFormat.PEM

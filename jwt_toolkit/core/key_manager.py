"""Key generation and management functionality."""

from pathlib import Path
from typing import Literal

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from jwt_toolkit.models.keys import KeyFormat, KeyPair, KeyType


class KeyGenerationError(Exception):
    """Error generating cryptographic keys."""

    pass


class KeyManager:
    """Manager for generating and handling cryptographic keys."""

    @staticmethod
    def generate_rsa_keypair(
        bits: int = 2048,
        key_format: KeyFormat = KeyFormat.PEM,
    ) -> KeyPair:
        """
        Generate an RSA key pair.

        Args:
            bits: Key size in bits (default: 2048)
            key_format: Output format (default: PEM)

        Returns:
            KeyPair object with private and public keys

        Raises:
            KeyGenerationError: If key generation fails
        """
        try:
            # Generate private key
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=bits,
                backend=default_backend(),
            )

            # Generate public key
            public_key = private_key.public_key()

            # Serialize to PEM format
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # Determine recommended algorithm based on key size
            if bits >= 4096:
                algorithm = "RS512"
            elif bits >= 3072:
                algorithm = "RS384"
            else:
                algorithm = "RS256"

            return KeyPair(
                private_key=private_pem.decode("utf-8"),
                public_key=public_pem.decode("utf-8"),
                algorithm=algorithm,  # type: ignore
                key_type=KeyType.RSA,
                format=key_format,
            )

        except Exception as e:
            raise KeyGenerationError(f"Failed to generate RSA key pair: {e}") from e

    @staticmethod
    def generate_ecdsa_keypair(
        curve: Literal["P-256", "P-384", "P-521"] = "P-256",
        key_format: KeyFormat = KeyFormat.PEM,
    ) -> KeyPair:
        """
        Generate an ECDSA key pair.

        Args:
            curve: Elliptic curve to use (default: P-256)
            key_format: Output format (default: PEM)

        Returns:
            KeyPair object with private and public keys

        Raises:
            KeyGenerationError: If key generation fails
        """
        try:
            # Map curve names to cryptography curves
            curve_map = {
                "P-256": ec.SECP256R1(),
                "P-384": ec.SECP384R1(),
                "P-521": ec.SECP521R1(),
            }

            if curve not in curve_map:
                raise KeyGenerationError(f"Unsupported curve: {curve}")

            # Generate private key
            private_key = ec.generate_private_key(
                curve_map[curve],
                backend=default_backend(),
            )

            # Generate public key
            public_key = private_key.public_key()

            # Serialize to PEM format
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # Determine algorithm based on curve
            algorithm_map = {
                "P-256": "ES256",
                "P-384": "ES384",
                "P-521": "ES512",
            }

            return KeyPair(
                private_key=private_pem.decode("utf-8"),
                public_key=public_pem.decode("utf-8"),
                algorithm=algorithm_map[curve],  # type: ignore
                key_type=KeyType.ECDSA,
                format=key_format,
            )

        except Exception as e:
            raise KeyGenerationError(f"Failed to generate ECDSA key pair: {e}") from e

    @staticmethod
    def extract_public_key_from_private(
        private_key_path: Path,
    ) -> str:
        """
        Extract public key from a private key file.

        Args:
            private_key_path: Path to private key file

        Returns:
            Public key as PEM string

        Raises:
            KeyGenerationError: If extraction fails
        """
        try:
            private_pem = private_key_path.read_bytes()

            # Try to load as RSA
            try:
                private_key = serialization.load_pem_private_key(
                    private_pem,
                    password=None,
                    backend=default_backend(),
                )
            except Exception:
                raise KeyGenerationError("Failed to load private key")

            public_key = private_key.public_key()  # type: ignore

            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            return public_pem.decode("utf-8")

        except Exception as e:
            raise KeyGenerationError(f"Failed to extract public key: {e}") from e

    @staticmethod
    def save_keypair(
        keypair: KeyPair,
        directory: Path,
        prefix: str = "key",
    ) -> tuple[Path, Path]:
        """
        Save key pair to files.

        Args:
            keypair: KeyPair object to save
            directory: Directory to save keys in
            prefix: Prefix for key files

        Returns:
            Tuple of (private_key_path, public_key_path)
        """
        return keypair.save_to_files(directory, prefix)

    @staticmethod
    def load_key_from_file(path: Path) -> str:
        """
        Load a key from a file.

        Args:
            path: Path to key file

        Returns:
            Key contents as string

        Raises:
            KeyGenerationError: If loading fails
        """
        try:
            return path.read_text()
        except Exception as e:
            raise KeyGenerationError(f"Failed to load key from {path}: {e}") from e

    @staticmethod
    def validate_key_permissions(path: Path) -> bool:
        """
        Check if key file has appropriate permissions (Unix only).

        Args:
            path: Path to key file

        Returns:
            True if permissions are secure, False otherwise
        """
        try:
            import stat

            # Get file permissions
            file_stat = path.stat()
            mode = file_stat.st_mode

            # Check if file is readable by group or others
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                return False

            return True
        except Exception:
            # If we can't check (e.g., on Windows), assume it's okay
            return True

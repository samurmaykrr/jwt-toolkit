"""Comprehensive tests for JWT decoder functionality."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from jwt_toolkit.core.decoder import JWTDecoder, TokenDecodeError


@pytest.fixture
def secret():
    """Test secret key."""
    return "test-secret-key-12345"


@pytest.fixture
def encoder(secret):
    """Simple encoder fixture for creating test tokens."""

    def _encode(payload, algorithm="HS256"):
        return jwt.encode(payload, secret, algorithm=algorithm)

    return _encode


@pytest.fixture
def decoder(secret):
    """Decoder fixture."""
    return JWTDecoder(secret=secret)


class TestJWTDecoder:
    """Tests for JWT decoding functionality."""

    def test_decode_valid_token_without_verification(self, encoder, decoder):
        """Test decoding a valid token without verification."""
        payload = {"sub": "user123", "name": "John Doe", "admin": True}
        token = encoder(payload)

        result = decoder.decode(token, verify=False)

        assert result.payload["sub"] == "user123"
        assert result.payload["name"] == "John Doe"
        assert result.payload["admin"] is True
        assert result.header["alg"] == "HS256"
        assert result.header["typ"] == "JWT"

    def test_decode_with_verification(self, encoder, decoder):
        """Test decoding with signature verification."""
        payload = {"sub": "user123"}
        token = encoder(payload)

        result = decoder.decode(token, verify=True)

        assert result.payload["sub"] == "user123"

    def test_decode_with_wrong_secret(self, encoder):
        """Test that wrong secret fails verification."""
        payload = {"sub": "user123"}
        token = encoder(payload)

        wrong_decoder = JWTDecoder(secret="wrong-secret")

        with pytest.raises(TokenDecodeError, match="Signature verification failed"):
            wrong_decoder.decode(token, verify=True)

    def test_decode_expired_token(self, encoder, decoder):
        """Test decoding an expired token."""
        exp_time = datetime.now(timezone.utc) - timedelta(hours=1)
        payload = {"sub": "user123", "exp": int(exp_time.timestamp())}
        token = encoder(payload)

        with pytest.raises(TokenDecodeError, match="expired"):
            decoder.decode(token, verify=True)

    def test_decode_token_with_future_exp(self, encoder, decoder):
        """Test decoding a token that hasn't expired."""
        exp_time = datetime.now(timezone.utc) + timedelta(hours=1)
        payload = {"sub": "user123", "exp": int(exp_time.timestamp())}
        token = encoder(payload)

        result = decoder.decode(token, verify=True)
        assert result.payload["sub"] == "user123"

    def test_decode_malformed_token(self, decoder):
        """Test decoding a malformed token."""
        with pytest.raises(TokenDecodeError):
            decoder.decode("not.a.valid.token")

    def test_get_header_only(self, encoder, decoder):
        """Test getting just the header."""
        payload = {"sub": "user123"}
        token = encoder(payload)

        header = decoder.get_header(token)

        assert header["alg"] == "HS256"
        assert header["typ"] == "JWT"

    def test_get_payload_only(self, encoder, decoder):
        """Test getting just the payload."""
        payload = {"sub": "user123", "role": "admin"}
        token = encoder(payload)

        result_payload = decoder.get_payload(token, verify=False)

        assert result_payload["sub"] == "user123"
        assert result_payload["role"] == "admin"

    def test_decode_token_with_standard_claims(self, encoder, decoder):
        """Test decoding token with all standard JWT claims."""
        now = datetime.now(timezone.utc)
        payload = {
            "iss": "test-issuer",
            "sub": "user123",
            "aud": "test-audience",
            "exp": int((now + timedelta(hours=1)).timestamp()),
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "jti": "unique-token-id",
        }
        token = encoder(payload)

        # Decode without verification to avoid audience validation
        result = decoder.decode(token, verify=False)

        assert result.payload["iss"] == "test-issuer"
        assert result.payload["sub"] == "user123"
        assert result.payload["aud"] == "test-audience"
        assert result.payload["jti"] == "unique-token-id"

    def test_extract_signature(self, encoder, decoder):
        """Test extracting signature from token."""
        payload = {"sub": "user123"}
        token = encoder(payload)

        signature = decoder._extract_signature(token)

        # Signature should be non-empty and the third part
        assert signature
        assert signature == token.split(".")[2]

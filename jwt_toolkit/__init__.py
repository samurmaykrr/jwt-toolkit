"""JWT Toolkit - A powerful CLI tool for JWT token operations."""

__version__ = "0.1.0"
__author__ = "Your Name"
__license__ = "MIT"

# Note: Imports are commented out to avoid errors before dependencies are installed
# Uncomment after running: pip install -e .

# from jwt_toolkit.core.decoder import JWTDecoder
# from jwt_toolkit.core.encoder import JWTEncoder
# from jwt_toolkit.core.validator import JWTValidator
# from jwt_toolkit.models.claims import JWTClaims
# from jwt_toolkit.models.token import DecodedToken, TokenValidationResult

__all__ = [
    "JWTDecoder",
    "JWTEncoder",
    "JWTValidator",
    "JWTClaims",
    "DecodedToken",
    "TokenValidationResult",
    "__version__",
]

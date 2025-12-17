# jwt-toolkit

A powerful Python CLI tool for decoding, generating, validating, and debugging JWT (JSON Web Token) tokens. Essential for developers working with JWT authentication systems.

## Features

- **Decode JWT tokens** - Inspect headers, payloads, and signatures with beautiful formatting
- **Generate JWT tokens** - Create tokens with custom claims and various algorithms
- **Validate JWT tokens** - Comprehensive validation including signature, expiration, and claim verification
- **Multiple algorithms** - Support for HS256/384/512, RS256/384/512, ES256/384/512, and PS256/384/512
- **Rich terminal output** - Beautiful tables and syntax highlighting using Rich
- **Clipboard support** - Copy/paste tokens directly from/to clipboard
- **Time-based claims** - Automatic handling and display of exp, iat, nbf claims
- **Extensive validation** - Check issuer, audience, subject, and custom claims

## Installation

```bash
# Install from PyPI (when published)
pip install jwt-toolkit

# Install from source
git clone https://github.com/yourusername/jwt-toolkit.git
cd jwt-toolkit
pip install -e .
```

## Quick Start

### Decode a Token

```bash
# Decode without verification (inspect only)
jwt-toolkit decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...

# Decode and verify signature with secret
jwt-toolkit decode <token> --verify --secret mysecret

# Decode and verify with public key file
jwt-toolkit decode <token> --verify --public-key public.pem

# Decode from clipboard
jwt-toolkit decode --from-clipboard

# Copy payload to clipboard
jwt-toolkit decode <token> --to-clipboard
```

### Generate a Token

```bash
# Basic token generation
jwt-toolkit generate --secret mysecret --subject user123

# Token with expiration
jwt-toolkit generate --secret mysecret --subject user123 --expires-in 3600

# Token with custom claims
jwt-toolkit generate --secret mysecret --claims '{"role":"admin","email":"user@example.com"}'

# Token from JSON file
jwt-toolkit generate --secret mysecret --claims-file claims.json

# Token with all standard claims
jwt-toolkit generate \
    --secret mysecret \
    --issuer "myapp" \
    --subject "user123" \
    --audience "api.example.com" \
    --expires-in 1h \
    --jwt-id "unique-id-123"

# RSA token generation
jwt-toolkit generate \
    --private-key private.pem \
    --algorithm RS256 \
    --subject user123

# Save to file
jwt-toolkit generate --secret mysecret --subject user123 --output token.txt

# Copy to clipboard
jwt-toolkit generate --secret mysecret --subject user123 --to-clipboard
```

### Validate a Token

```bash
# Basic validation
jwt-toolkit validate <token> --secret mysecret

# Validate with public key
jwt-toolkit validate <token> --public-key public.pem

# Validate with expected claims
jwt-toolkit validate <token> \
    --secret mysecret \
    --issuer "myapp" \
    --audience "api.example.com" \
    --subject "user123"

# Skip signature verification (only check claims)
jwt-toolkit validate <token> --no-verify-signature

# Allow leeway for time-based claims (in seconds)
jwt-toolkit validate <token> --secret mysecret --leeway 30
```

## Supported Algorithms

| Algorithm | Type | Key Type |
|-----------|------|----------|
| HS256 | HMAC | Symmetric (secret) |
| HS384 | HMAC | Symmetric (secret) |
| HS512 | HMAC | Symmetric (secret) |
| RS256 | RSA | Asymmetric (RSA keys) |
| RS384 | RSA | Asymmetric (RSA keys) |
| RS512 | RSA | Asymmetric (RSA keys) |
| ES256 | ECDSA | Asymmetric (EC keys) |
| ES384 | ECDSA | Asymmetric (EC keys) |
| ES512 | ECDSA | Asymmetric (EC keys) |
| PS256 | RSA-PSS | Asymmetric (RSA keys) |
| PS384 | RSA-PSS | Asymmetric (RSA keys) |
| PS512 | RSA-PSS | Asymmetric (RSA keys) |

## Examples

### Working with Claims Files

Create a `claims.json` file:

```json
{
  "sub": "user123",
  "name": "John Doe",
  "email": "john@example.com",
  "role": "admin",
  "permissions": ["read", "write", "delete"]
}
```

Generate token from file:

```bash
jwt-toolkit generate --secret mysecret --claims-file claims.json --expires-in 1h
```

### Duration Formats

The `--expires-in` option supports multiple formats:

```bash
# Seconds
jwt-toolkit generate --secret mysecret --expires-in 3600

# Minutes (m), Hours (h), Days (d)
jwt-toolkit generate --secret mysecret --expires-in 30m
jwt-toolkit generate --secret mysecret --expires-in 2h
jwt-toolkit generate --secret mysecret --expires-in 7d

# Combined
jwt-toolkit generate --secret mysecret --expires-in 1h30m
```

### Debugging Invalid Tokens

When a token fails validation, jwt-toolkit provides detailed error messages:

```bash
$ jwt-toolkit validate <expired-token> --secret mysecret
✗ Token is invalid

Errors:
  • Token has expired (exp: 1640000000, now: 1640100000)
```

## Output Format

jwt-toolkit displays tokens with beautiful formatting:

```
┏━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Header                 ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━┛
{
  "alg": "HS256",
  "typ": "JWT"
}

┏━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Payload                ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━┛
{
  "sub": "user123",
  "name": "John Doe",
  "iat": 1640000000,
  "exp": 1640003600
}

Standard Claims
┏━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┓
┃ Claim ┃ Value                          ┃ Description     ┃
┡━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━┩
│ sub │ user123                         │ Subject         │
│ iat │ 1640000000 (2021-12-20...)      │ Issued At       │
│ exp │ 1640003600 (2021-12-20...) 1h  │ Expiration Time │
└─────┴─────────────────────────────────┴─────────────────┘
```

## Development

### Setup Development Environment

```bash
# Clone the repository
git clone https://github.com/yourusername/jwt-toolkit.git
cd jwt-toolkit

# Install with development dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run tests with coverage
pytest --cov=jwt_toolkit --cov-report=html

# Format code
black .

# Lint code
ruff check .

# Type check
mypy jwt_toolkit
```

### Project Structure

```
jwt-toolkit/
├── jwt_toolkit/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli/                 # CLI commands
│   │   ├── app.py          # Main app
│   │   ├── decode.py       # Decode command
│   │   ├── generate.py     # Generate command
│   │   └── validate.py     # Validate command
│   ├── core/               # Core functionality
│   │   ├── decoder.py      # JWT decoding
│   │   ├── encoder.py      # JWT generation
│   │   ├── validator.py    # JWT validation
│   │   └── key_manager.py  # Key management
│   ├── models/             # Pydantic models
│   │   ├── token.py
│   │   ├── claims.py
│   │   └── keys.py
│   ├── output/             # Output formatters
│   │   └── table.py
│   └── utils/              # Utilities
│       ├── time_utils.py
│       └── clipboard.py
├── tests/                   # Test suite
└── pyproject.toml          # Project config
```

## API Usage

jwt-toolkit can also be used as a Python library:

```python
from jwt_toolkit import JWTDecoder, JWTEncoder, JWTValidator
from datetime import datetime, timedelta, timezone

# Decode a token
decoder = JWTDecoder(secret="mysecret")
decoded = decoder.decode(token, verify=True)
print(decoded.payload)

# Generate a token
encoder = JWTEncoder(secret="mysecret", algorithm="HS256")
payload = {
    "sub": "user123",
    "exp": int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
}
token = encoder.encode(payload)

# Validate a token
validator = JWTValidator(secret="mysecret")
result = validator.validate(
    token,
    expected_issuer="myapp",
    expected_audience="api.example.com"
)
if result.is_valid:
    print("Token is valid!")
else:
    print(f"Errors: {result.errors}")
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- Built with [PyJWT](https://pyjwt.readthedocs.io/)
- CLI powered by [Typer](https://typer.tiangolo.com/)
- Beautiful output with [Rich](https://rich.readthedocs.io/)
- Data validation with [Pydantic](https://pydantic-docs.helpmanual.io/)

## Support

If you encounter any issues or have questions, please [open an issue](https://github.com/yourusername/jwt-toolkit/issues) on GitHub.

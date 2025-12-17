# jwt-toolkit - JWT Token Utility

## Project Overview
A Python CLI tool for decoding, generating, validating, and debugging JWT tokens. Essential for developers working with JWT authentication systems.

## Core Features

### Phase 1: Basic Operations
- **Decode & Inspect**
  - Decode JWT without verification
  - Pretty-print header, payload, and signature
  - Display claims in human-readable format
  - Show token expiration time (with time remaining)
  - Highlight standard claims (iss, sub, aud, exp, iat, nbf, jti)

- **Validation**
  - Verify signature with secret/public key
  - Check expiration (exp claim)
  - Check not-before (nbf claim)
  - Validate issuer (iss claim)
  - Validate audience (aud claim)
  - Custom claim validation

- **Generation**
  - Generate tokens with custom claims
  - Support HS256, HS384, HS512 (HMAC)
  - Support RS256, RS384, RS512 (RSA)
  - Support ES256, ES384, ES512 (ECDSA)
  - Set expiration (exp)
  - Set custom claims via CLI or JSON file

### Phase 2: Advanced Features
- **Token Comparison**
  - Compare two tokens side-by-side
  - Highlight differences in claims
  - Show which token is newer/older

- **Batch Operations**
  - Decode multiple tokens from file
  - Validate multiple tokens
  - Generate multiple tokens with templates

- **Debugging Tools**
  - Check why token is invalid (expired, bad signature, etc.)
  - Suggest fixes for common issues
  - Show signature verification details

- **Key Management**
  - Generate RSA key pairs
  - Generate ECDSA key pairs
  - Convert between key formats (PEM, JWK)
  - Extract public key from private key

### Phase 3: Developer Experience
- **Interactive Mode**
  - REPL for quick token operations
  - History of decoded tokens
  - Quick re-generation with modifications

- **Integration Features**
  - Export claims as environment variables
  - Output in multiple formats (JSON, YAML, table)
  - Pipe-friendly output
  - Shell completion

- **Templates**
  - Save common token templates
  - Share templates via files
  - Variables in templates

## Technology Stack

### Core Dependencies
```python
PyJWT>=2.8.0                # JWT encoding/decoding
cryptography>=42.0.0        # Cryptographic operations
rich>=13.7.0                # Terminal UI and tables
typer>=0.12.0               # CLI framework
pydantic>=2.6.0             # Data validation
python-dateutil>=2.8.2      # Date handling
```

### Additional Libraries
```python
pyperclip>=1.8.2            # Clipboard operations
tabulate>=0.9.0             # Alternative table formatting
prompt-toolkit>=3.0.43      # Interactive REPL
pygments>=2.17.0            # Syntax highlighting
pyyaml>=6.0.1               # YAML support
```

## Project Structure

```
jwt-toolkit/
├── jwt_toolkit/
│   ├── __init__.py
│   ├── __main__.py          # Entry point
│   ├── cli/
│   │   ├── __init__.py
│   │   ├── app.py           # Main Typer app
│   │   ├── decode.py        # Decode command
│   │   ├── generate.py      # Generate command
│   │   ├── validate.py      # Validate command
│   │   ├── compare.py       # Compare command
│   │   └── keys.py          # Key management commands
│   ├── core/
│   │   ├── __init__.py
│   │   ├── decoder.py       # JWT decoding logic
│   │   ├── encoder.py       # JWT encoding logic
│   │   ├── validator.py     # Validation logic
│   │   └── key_manager.py   # Key generation and management
│   ├── models/
│   │   ├── __init__.py
│   │   ├── token.py         # Token models (Pydantic)
│   │   ├── claims.py        # Claim models
│   │   └── keys.py          # Key models
│   ├── output/
│   │   ├── __init__.py
│   │   ├── formatter.py     # Output formatter base class
│   │   ├── table.py         # Rich table output
│   │   ├── json.py          # JSON output
│   │   └── yaml.py          # YAML output
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── time_utils.py    # Time calculations
│   │   ├── clipboard.py     # Clipboard operations
│   │   └── validators.py    # Custom validators
│   └── repl/
│       ├── __init__.py
│       └── interactive.py   # Interactive REPL mode
├── tests/
│   ├── __init__.py
│   ├── test_decoder.py
│   ├── test_encoder.py
│   ├── test_validator.py
│   ├── test_cli.py
│   └── fixtures/
│       ├── tokens.py        # Test tokens
│       └── keys/            # Test keys
├── docs/
│   ├── quickstart.md
│   ├── commands.md
│   └── examples.md
├── pyproject.toml
├── README.md
├── LICENSE
└── .github/
    └── workflows/
        ├── test.yml
        └── publish.yml
```

## Implementation Best Practices

### 1. Clean Code Architecture
```python
# Use protocols for dependency injection
from typing import Protocol

class TokenDecoder(Protocol):
    def decode(self, token: str, verify: bool = True) -> dict:
        ...

class JWTDecoder:
    def __init__(self, secret: str | None = None):
        self.secret = secret

    def decode(self, token: str, verify: bool = True) -> dict:
        return jwt.decode(
            token,
            self.secret,
            options={"verify_signature": verify}
        )
```

### 2. Pydantic Models
```python
from pydantic import BaseModel, Field, field_validator
from datetime import datetime, timezone

class JWTClaims(BaseModel):
    """Standard JWT claims"""
    iss: str | None = Field(None, description="Issuer")
    sub: str | None = Field(None, description="Subject")
    aud: str | list[str] | None = Field(None, description="Audience")
    exp: int | None = Field(None, description="Expiration time")
    iat: int | None = Field(None, description="Issued at")
    nbf: int | None = Field(None, description="Not before")
    jti: str | None = Field(None, description="JWT ID")

    @field_validator("exp", "iat", "nbf")
    @classmethod
    def validate_timestamp(cls, v: int | None) -> int | None:
        if v is not None and v < 0:
            raise ValueError("Timestamp must be positive")
        return v

    def is_expired(self) -> bool:
        if self.exp is None:
            return False
        return datetime.now(timezone.utc).timestamp() > self.exp

    def time_until_expiry(self) -> str:
        if self.exp is None:
            return "Never expires"

        now = datetime.now(timezone.utc).timestamp()
        diff = self.exp - now

        if diff < 0:
            return "Expired"

        hours = int(diff // 3600)
        minutes = int((diff % 3600) // 60)
        return f"{hours}h {minutes}m"
```

### 3. Rich Terminal Output
```python
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
import json

class TokenFormatter:
    def __init__(self):
        self.console = Console()

    def display_token(self, header: dict, payload: dict, signature: str):
        """Display decoded token with rich formatting"""

        # Header
        header_json = json.dumps(header, indent=2)
        header_syntax = Syntax(header_json, "json", theme="monokai")
        self.console.print(Panel(header_syntax, title="[bold cyan]Header[/]"))

        # Payload
        payload_json = json.dumps(payload, indent=2)
        payload_syntax = Syntax(payload_json, "json", theme="monokai")
        self.console.print(Panel(payload_syntax, title="[bold green]Payload[/]"))

        # Claims table
        self.display_claims_table(payload)

        # Signature
        self.console.print(Panel(signature, title="[bold yellow]Signature[/]"))

    def display_claims_table(self, payload: dict):
        """Display standard claims in a table"""
        table = Table(title="Standard Claims", show_header=True)
        table.add_column("Claim", style="cyan")
        table.add_column("Value", style="green")
        table.add_column("Description", style="dim")

        standard_claims = {
            "iss": "Issuer",
            "sub": "Subject",
            "aud": "Audience",
            "exp": "Expiration Time",
            "iat": "Issued At",
            "nbf": "Not Before",
            "jti": "JWT ID"
        }

        for claim, description in standard_claims.items():
            if claim in payload:
                value = payload[claim]

                # Format timestamps
                if claim in ["exp", "iat", "nbf"] and isinstance(value, int):
                    dt = datetime.fromtimestamp(value, tz=timezone.utc)
                    value = f"{value} ({dt.isoformat()})"

                table.add_row(claim, str(value), description)

        self.console.print(table)
```

### 4. CLI Design with Typer
```python
import typer
from typing_extensions import Annotated
from pathlib import Path

app = typer.Typer(
    name="jwt-toolkit",
    help="JWT Token Utility - Decode, validate, and generate JWT tokens",
    add_completion=True,
)

@app.command()
def decode(
    token: Annotated[str, typer.Argument(help="JWT token to decode")],
    verify: Annotated[bool, typer.Option("--verify/--no-verify", help="Verify signature")] = False,
    secret: Annotated[str | None, typer.Option("--secret", "-s", help="Secret key for verification")] = None,
    public_key: Annotated[Path | None, typer.Option("--public-key", "-p", help="Public key file for verification")] = None,
    output: Annotated[str, typer.Option("--output", "-o", help="Output format")] = "table",
    clipboard: Annotated[bool, typer.Option("--clipboard", "-c", help="Copy payload to clipboard")] = False,
):
    """Decode and display a JWT token"""
    try:
        decoder = JWTDecoder(secret=secret, public_key=public_key)
        result = decoder.decode(token, verify=verify)

        formatter = get_formatter(output)
        formatter.display(result)

        if clipboard:
            copy_to_clipboard(result.payload)
            typer.echo("Payload copied to clipboard!", err=True)

    except jwt.ExpiredSignatureError:
        typer.echo("Error: Token has expired", err=True)
        raise typer.Exit(1)
    except jwt.InvalidSignatureError:
        typer.echo("Error: Invalid signature", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(1)

@app.command()
def generate(
    claims: Annotated[str | None, typer.Option("--claims", "-c", help="Claims as JSON string")] = None,
    claims_file: Annotated[Path | None, typer.Option("--claims-file", "-f", help="Claims from JSON file")] = None,
    secret: Annotated[str, typer.Option("--secret", "-s", help="Secret key")] = None,
    algorithm: Annotated[str, typer.Option("--algorithm", "-a", help="Algorithm")] = "HS256",
    expires_in: Annotated[int | None, typer.Option("--expires-in", "-e", help="Expiration in seconds")] = None,
    issuer: Annotated[str | None, typer.Option("--issuer", help="Issuer claim")] = None,
    subject: Annotated[str | None, typer.Option("--subject", help="Subject claim")] = None,
    audience: Annotated[str | None, typer.Option("--audience", help="Audience claim")] = None,
    output_file: Annotated[Path | None, typer.Option("--output-file", "-o", help="Save to file")] = None,
):
    """Generate a new JWT token"""
    encoder = JWTEncoder(secret=secret, algorithm=algorithm)

    # Build claims
    payload = {}

    if claims:
        payload.update(json.loads(claims))

    if claims_file:
        with open(claims_file) as f:
            payload.update(json.load(f))

    if issuer:
        payload["iss"] = issuer
    if subject:
        payload["sub"] = subject
    if audience:
        payload["aud"] = audience

    if expires_in:
        payload["exp"] = int((datetime.now(timezone.utc) + timedelta(seconds=expires_in)).timestamp())

    token = encoder.encode(payload)

    if output_file:
        output_file.write_text(token)
        typer.echo(f"Token saved to {output_file}", err=True)
    else:
        typer.echo(token)

@app.command()
def validate(
    token: Annotated[str, typer.Argument(help="JWT token to validate")],
    secret: Annotated[str | None, typer.Option("--secret", "-s")] = None,
    public_key: Annotated[Path | None, typer.Option("--public-key", "-p")] = None,
    issuer: Annotated[str | None, typer.Option("--issuer")] = None,
    audience: Annotated[str | None, typer.Option("--audience")] = None,
):
    """Validate a JWT token"""
    validator = JWTValidator(secret=secret, public_key=public_key)

    result = validator.validate(
        token,
        expected_issuer=issuer,
        expected_audience=audience,
    )

    if result.is_valid:
        typer.echo("✓ Token is valid", err=True)
    else:
        typer.echo(f"✗ Token is invalid: {result.error}", err=True)
        raise typer.Exit(1)
```

### 5. Error Handling
```python
class JWTToolkitError(Exception):
    """Base exception for jwt-toolkit"""
    pass

class TokenDecodeError(JWTToolkitError):
    """Error decoding token"""
    pass

class TokenValidationError(JWTToolkitError):
    """Error validating token"""
    pass

class KeyError(JWTToolkitError):
    """Error with cryptographic keys"""
    pass

# Usage
try:
    result = decoder.decode(token)
except jwt.ExpiredSignatureError as e:
    raise TokenValidationError("Token has expired") from e
except jwt.InvalidSignatureError as e:
    raise TokenValidationError("Invalid signature") from e
except Exception as e:
    raise TokenDecodeError(f"Failed to decode token: {e}") from e
```

### 6. Testing Strategy
```python
import pytest
from jwt_toolkit.core.decoder import JWTDecoder
from jwt_toolkit.core.encoder import JWTEncoder
import jwt
from datetime import datetime, timedelta, timezone

@pytest.fixture
def secret():
    return "test-secret-key"

@pytest.fixture
def encoder(secret):
    return JWTEncoder(secret=secret, algorithm="HS256")

@pytest.fixture
def decoder(secret):
    return JWTDecoder(secret=secret)

def test_encode_decode(encoder, decoder):
    """Test encoding and decoding a token"""
    payload = {"sub": "user123", "name": "John Doe"}
    token = encoder.encode(payload)

    result = decoder.decode(token, verify=True)

    assert result["sub"] == "user123"
    assert result["name"] == "John Doe"

def test_expired_token(encoder, decoder):
    """Test that expired tokens are rejected"""
    payload = {
        "sub": "user123",
        "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp())
    }
    token = encoder.encode(payload)

    with pytest.raises(jwt.ExpiredSignatureError):
        decoder.decode(token, verify=True)

def test_invalid_signature(encoder):
    """Test that tokens with invalid signatures are rejected"""
    payload = {"sub": "user123"}
    token = encoder.encode(payload)

    # Create decoder with different secret
    wrong_decoder = JWTDecoder(secret="wrong-secret")

    with pytest.raises(jwt.InvalidSignatureError):
        wrong_decoder.decode(token, verify=True)

@pytest.mark.parametrize("algorithm,key_type", [
    ("HS256", "secret"),
    ("HS384", "secret"),
    ("HS512", "secret"),
    ("RS256", "rsa"),
    ("ES256", "ec"),
])
def test_algorithms(algorithm, key_type):
    """Test different signing algorithms"""
    # Test implementation
    pass
```

### 7. CLI Usage Examples
```bash
# Decode a token (no verification)
jwt-toolkit decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...

# Decode and verify with secret
jwt-toolkit decode <token> --verify --secret mysecret

# Decode and verify with public key
jwt-toolkit decode <token> --verify --public-key public.pem

# Generate a token
jwt-toolkit generate \
    --secret mysecret \
    --issuer "myapp" \
    --subject "user123" \
    --expires-in 3600 \
    --claims '{"role": "admin"}'

# Generate from claims file
jwt-toolkit generate --secret mysecret --claims-file claims.json

# Validate a token
jwt-toolkit validate <token> \
    --secret mysecret \
    --issuer "myapp" \
    --audience "api.example.com"

# Compare two tokens
jwt-toolkit compare <token1> <token2>

# Generate RSA key pair
jwt-toolkit keys generate-rsa --bits 2048 --output ./keys

# Interactive mode
jwt-toolkit repl
```

## Performance Considerations
1. **Lazy Loading**: Only import heavy dependencies when needed
2. **Caching**: Cache parsed tokens in REPL mode
3. **Streaming**: Handle large token batches efficiently
4. **Async Support**: For future web integration

## Security Best Practices
1. **Never log secrets**: Redact secrets in logs and errors
2. **Secure key storage**: Warn about storing keys insecurely
3. **Key permissions**: Check file permissions on key files
4. **Constant-time comparison**: Use secure comparison for signatures
5. **Input validation**: Validate all user inputs

## Distribution
1. **PyPI**: Publish to PyPI for `pip install jwt-toolkit`
2. **GitHub Releases**: Tagged releases with changelog
3. **Homebrew**: Create formula for macOS users
4. **Docker**: Containerized version
5. **Snapcraft**: For Linux users

## Documentation
1. **README**: Quick start, installation, basic examples
2. **CLI Help**: Comprehensive `--help` for all commands
3. **Examples**: Real-world use cases
4. **API Docs**: Sphinx documentation for library use
5. **Video Tutorial**: Quick walkthrough

## Success Metrics
- Decode token in < 10ms
- 100% test coverage
- Support all common algorithms (HS256, RS256, ES256)
- 1000+ PyPI downloads in first month
- Active community usage and contributions

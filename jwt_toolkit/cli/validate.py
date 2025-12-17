"""CLI command for validating JWT tokens."""

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from typing_extensions import Annotated

from jwt_toolkit.core.validator import JWTValidator
from jwt_toolkit.output.table import TokenFormatter

console = Console()
validate_app = typer.Typer(help="Validate JWT tokens")


@validate_app.command()
def validate(
    token: Annotated[str, typer.Argument(help="JWT token to validate")],
    secret: Annotated[
        Optional[str],
        typer.Option("--secret", "-s", help="Secret key for HMAC verification"),
    ] = None,
    public_key: Annotated[
        Optional[Path],
        typer.Option("--public-key", "-p", help="Public key file for RSA/ECDSA verification"),
    ] = None,
    issuer: Annotated[
        Optional[str],
        typer.Option("--issuer", help="Expected issuer (iss) claim"),
    ] = None,
    audience: Annotated[
        Optional[str],
        typer.Option("--audience", help="Expected audience (aud) claim"),
    ] = None,
    subject: Annotated[
        Optional[str],
        typer.Option("--subject", help="Expected subject (sub) claim"),
    ] = None,
    leeway: Annotated[
        int,
        typer.Option("--leeway", help="Leeway in seconds for time-based claims"),
    ] = 0,
    no_verify_signature: Annotated[
        bool,
        typer.Option("--no-verify-signature", help="Skip signature verification"),
    ] = False,
) -> None:
    """
    Validate a JWT token.

    Examples:
        jwt-toolkit validate YOUR_TOKEN --secret mysecret

        jwt-toolkit validate YOUR_TOKEN --public-key public.pem --issuer myapp

        jwt-toolkit validate YOUR_TOKEN --secret mysecret --audience api.example.com
    """
    try:
        # Create validator
        validator = JWTValidator(secret=secret, public_key=public_key)

        # Validate the token
        result = validator.validate(
            token,
            expected_issuer=issuer,
            expected_audience=audience,
            expected_subject=subject,
            leeway=leeway,
            verify_signature=not no_verify_signature,
        )

        # Display result
        formatter = TokenFormatter(console)
        formatter.display_validation_result(result)

        # Exit with appropriate code
        if not result.is_valid:
            raise typer.Exit(1)

    except Exception as e:
        console.print(f"[red]Error: {e}[/]")
        raise typer.Exit(1)


if __name__ == "__main__":
    validate_app()

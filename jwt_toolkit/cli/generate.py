"""CLI command for generating JWT tokens."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from typing_extensions import Annotated

from jwt_toolkit.core.encoder import JWTEncoder, TokenGenerationError
from jwt_toolkit.utils.clipboard import copy_to_clipboard, is_clipboard_available

console = Console()
generate_app = typer.Typer(help="Generate JWT tokens")


@generate_app.command()
def generate(
    claims: Annotated[
        Optional[str],
        typer.Option("--claims", "-c", help="Claims as JSON string"),
    ] = None,
    claims_file: Annotated[
        Optional[Path],
        typer.Option("--claims-file", "-f", help="Claims from JSON file"),
    ] = None,
    secret: Annotated[
        Optional[str],
        typer.Option("--secret", "-s", help="Secret key for HMAC algorithms"),
    ] = None,
    private_key: Annotated[
        Optional[Path],
        typer.Option("--private-key", "-k", help="Private key file for RSA/ECDSA algorithms"),
    ] = None,
    algorithm: Annotated[
        str,
        typer.Option("--algorithm", "-a", help="Signing algorithm"),
    ] = "HS256",
    expires_in: Annotated[
        Optional[str],
        typer.Option("--expires-in", "-e", help="Expiration time (e.g., 3600, 1h, 30m)"),
    ] = None,
    issuer: Annotated[
        Optional[str],
        typer.Option("--issuer", help="Issuer (iss) claim"),
    ] = None,
    subject: Annotated[
        Optional[str],
        typer.Option("--subject", help="Subject (sub) claim"),
    ] = None,
    audience: Annotated[
        Optional[str],
        typer.Option("--audience", help="Audience (aud) claim"),
    ] = None,
    jwt_id: Annotated[
        Optional[str],
        typer.Option("--jwt-id", help="JWT ID (jti) claim"),
    ] = None,
    output_file: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Save token to file"),
    ] = None,
    to_clipboard: Annotated[
        bool,
        typer.Option("--to-clipboard", help="Copy token to clipboard"),
    ] = False,
) -> None:
    """
    Generate a new JWT token.

    Examples:
        jwt-toolkit generate --secret mysecret --subject user123

        jwt-toolkit generate --secret mysecret --claims '{"role":"admin","email":"user@example.com"}'

        jwt-toolkit generate --secret mysecret --claims-file claims.json --expires-in 1h

        jwt-toolkit generate --private-key private.pem --algorithm RS256
    """
    try:
        # Validate that either secret or private_key is provided
        if not secret and not private_key:
            console.print("[red]Error: Either --secret or --private-key must be provided[/]")
            raise typer.Exit(1)

        # Create encoder
        encoder = JWTEncoder(secret=secret, private_key=private_key, algorithm=algorithm)

        # Build payload
        payload: dict = {}

        # Load claims from file if provided
        if claims_file:
            if not claims_file.exists():
                console.print(f"[red]Error: Claims file not found: {claims_file}[/]")
                raise typer.Exit(1)
            with open(claims_file) as f:
                payload.update(json.load(f))

        # Parse claims from JSON string if provided
        if claims:
            try:
                payload.update(json.loads(claims))
            except json.JSONDecodeError as e:
                console.print(f"[red]Error: Invalid JSON in claims: {e}[/]")
                raise typer.Exit(1)

        # Add standard claims
        if issuer:
            payload["iss"] = issuer
        if subject:
            payload["sub"] = subject
        if audience:
            payload["aud"] = audience
        if jwt_id:
            payload["jti"] = jwt_id

        # Add issued-at time
        payload["iat"] = int(datetime.now(timezone.utc).timestamp())

        # Add expiration if specified
        if expires_in:
            # Try to parse as integer (seconds) or duration string
            try:
                seconds = int(expires_in)
            except ValueError:
                # Try to parse as duration string (e.g., "1h", "30m")
                from jwt_toolkit.utils.time_utils import parse_duration

                try:
                    seconds = parse_duration(expires_in)
                except ValueError as e:
                    console.print(f"[red]Error: {e}[/]")
                    raise typer.Exit(1)

            exp_time = datetime.now(timezone.utc) + timedelta(seconds=seconds)
            payload["exp"] = int(exp_time.timestamp())

        if not payload:
            console.print(
                "[yellow]Warning: No claims specified. Generating token with empty payload.[/]"
            )

        # Generate token
        token = encoder.encode(payload)

        # Output token
        if output_file:
            output_file.write_text(token)
            console.print(f"[green]Token saved to {output_file}[/]")
        else:
            console.print(token)

        # Copy to clipboard if requested
        if to_clipboard:
            if not is_clipboard_available():
                console.print("[yellow]Warning: Clipboard not available[/]")
            else:
                copy_to_clipboard(token)
                console.print("[green]Token copied to clipboard[/]", err=True)

    except TokenGenerationError as e:
        console.print(f"[red]Error: {e}[/]")
        raise typer.Exit(1)
    except Exception as e:
        console.print(f"[red]Unexpected error: {e}[/]")
        raise typer.Exit(1)


if __name__ == "__main__":
    generate_app()

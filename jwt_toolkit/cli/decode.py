"""CLI command for decoding JWT tokens."""

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from typing_extensions import Annotated

from jwt_toolkit.core.decoder import JWTDecoder, TokenDecodeError
from jwt_toolkit.output.table import TokenFormatter
from jwt_toolkit.utils.clipboard import copy_to_clipboard, is_clipboard_available

console = Console()
decode_app = typer.Typer(help="Decode JWT tokens")


@decode_app.command()
def decode(
    token: Annotated[
        Optional[str],
        typer.Argument(help="JWT token to decode (or use --from-clipboard)"),
    ] = None,
    verify: Annotated[
        bool,
        typer.Option("--verify/--no-verify", help="Verify signature"),
    ] = False,
    secret: Annotated[
        Optional[str],
        typer.Option("--secret", "-s", help="Secret key for HMAC verification"),
    ] = None,
    public_key: Annotated[
        Optional[Path],
        typer.Option("--public-key", "-p", help="Public key file for RSA/ECDSA verification"),
    ] = None,
    from_clipboard: Annotated[
        bool,
        typer.Option("--from-clipboard", "-c", help="Read token from clipboard"),
    ] = False,
    to_clipboard: Annotated[
        bool,
        typer.Option("--to-clipboard", help="Copy payload to clipboard"),
    ] = False,
    show_signature: Annotated[
        bool,
        typer.Option("--show-signature/--no-signature", help="Show signature section"),
    ] = True,
) -> None:
    """
    Decode and display a JWT token.

    Examples:
        jwt-toolkit decode YOUR_TOKEN_HERE

        jwt-toolkit decode YOUR_TOKEN --verify --secret mysecret

        jwt-toolkit decode YOUR_TOKEN --verify --public-key public.pem

        jwt-toolkit decode --from-clipboard
    """
    try:
        # Get token from clipboard if requested
        if from_clipboard:
            if not is_clipboard_available():
                console.print("[red]Error: Clipboard not available[/]")
                raise typer.Exit(1)
            from jwt_toolkit.utils.clipboard import get_from_clipboard

            token = get_from_clipboard().strip()
            console.print("[dim]Token loaded from clipboard[/]\n")

        if not token:
            console.print("[red]Error: No token provided. Use argument or --from-clipboard[/]")
            raise typer.Exit(1)

        # Create decoder
        decoder = JWTDecoder(secret=secret, public_key=public_key)

        # Decode the token
        decoded = decoder.decode(token, verify=verify)

        # Display the token
        formatter = TokenFormatter(console)
        formatter.display_token(decoded, show_signature=show_signature)

        # Copy to clipboard if requested
        if to_clipboard:
            import json

            payload_json = json.dumps(decoded.payload, indent=2)
            copy_to_clipboard(payload_json)
            console.print("\n[green]Payload copied to clipboard[/]")

    except TokenDecodeError as e:
        console.print(f"[red]Error: {e}[/]")
        # If it's an expiration or signature error, we might have partial data
        if hasattr(e, "decoded_token"):
            console.print("\n[yellow]Partial token data:[/]")
            formatter = TokenFormatter(console)
            formatter.display_token(e.decoded_token, show_signature=show_signature)  # type: ignore
        raise typer.Exit(1)
    except Exception as e:
        console.print(f"[red]Unexpected error: {e}[/]")
        raise typer.Exit(1)


if __name__ == "__main__":
    decode_app()

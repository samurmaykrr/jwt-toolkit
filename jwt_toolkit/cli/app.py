"""Main CLI application entry point."""

import typer
from typing_extensions import Annotated

from jwt_toolkit import __version__
from jwt_toolkit.cli.compare import compare
from jwt_toolkit.cli.decode import decode
from jwt_toolkit.cli.generate import generate
from jwt_toolkit.cli.validate import validate

app = typer.Typer(
    name="jwt-toolkit",
    help="JWT Token Utility - Decode, validate, and generate JWT tokens",
    add_completion=True,
    rich_markup_mode="rich",
)


def version_callback(value: bool) -> None:
    """Display version information."""
    if value:
        typer.echo(f"jwt-toolkit version {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            callback=version_callback,
            is_eager=True,
            help="Show version and exit",
        ),
    ] = False,
) -> None:
    """
    JWT Toolkit - A comprehensive CLI tool for working with JWT tokens.

    Supports decoding, generating, and validating JWT tokens with various algorithms:
    - HMAC (HS256, HS384, HS512)
    - RSA (RS256, RS384, RS512)
    - ECDSA (ES256, ES384, ES512)
    """
    pass


# Register commands
app.command(name="compare")(compare)
app.command(name="decode")(decode)
app.command(name="generate")(generate)
app.command(name="validate")(validate)

if __name__ == "__main__":
    app()

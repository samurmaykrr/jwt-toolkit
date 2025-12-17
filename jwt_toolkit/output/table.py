"""Output formatter for displaying JWT tokens with rich formatting."""

import json
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from jwt_toolkit.models.claims import JWTClaims
from jwt_toolkit.models.token import DecodedToken
from jwt_toolkit.utils.time_utils import format_timestamp, time_until_timestamp


class TokenFormatter:
    """Formatter for displaying JWT tokens with rich terminal output."""

    def __init__(self, console: Console | None = None):
        """
        Initialize token formatter.

        Args:
            console: Rich Console instance (creates new one if not provided)
        """
        self.console = console or Console()

    def display_token(self, token: DecodedToken, show_signature: bool = True) -> None:
        """
        Display a decoded token with rich formatting.

        Args:
            token: Decoded token to display
            show_signature: Whether to show the signature section
        """
        # Display header
        self._display_header(token.header)

        # Display payload
        self._display_payload(token.payload)

        # Display claims table
        self._display_claims_table(token.payload)

        # Display signature if requested
        if show_signature:
            self._display_signature(token.signature)

    def _display_header(self, header: dict[str, Any]) -> None:
        """Display token header section."""
        header_json = json.dumps(header, indent=2)
        syntax = Syntax(header_json, "json", theme="monokai", line_numbers=False)
        panel = Panel(syntax, title="[bold cyan]Header[/]", border_style="cyan")
        self.console.print(panel)

    def _display_payload(self, payload: dict[str, Any]) -> None:
        """Display token payload section."""
        payload_json = json.dumps(payload, indent=2)
        syntax = Syntax(payload_json, "json", theme="monokai", line_numbers=False)
        panel = Panel(syntax, title="[bold green]Payload[/]", border_style="green")
        self.console.print(panel)

    def _display_signature(self, signature: str) -> None:
        """Display token signature section."""
        # Truncate long signatures for display
        display_sig = signature if len(signature) <= 80 else f"{signature[:77]}..."
        panel = Panel(display_sig, title="[bold yellow]Signature[/]", border_style="yellow")
        self.console.print(panel)

    def _display_claims_table(self, payload: dict[str, Any]) -> None:
        """Display standard claims in a formatted table."""
        try:
            claims = JWTClaims(**payload)
        except Exception:
            # If parsing fails, skip the claims table
            return

        table = Table(title="Standard Claims", show_header=True, header_style="bold magenta")
        table.add_column("Claim", style="cyan", no_wrap=True)
        table.add_column("Value", style="green")
        table.add_column("Description", style="dim")

        standard_claims = {
            "iss": ("Issuer", claims.iss),
            "sub": ("Subject", claims.sub),
            "aud": ("Audience", claims.aud),
            "exp": ("Expiration Time", claims.exp),
            "iat": ("Issued At", claims.iat),
            "nbf": ("Not Before", claims.nbf),
            "jti": ("JWT ID", claims.jti),
        }

        for claim_name, (description, value) in standard_claims.items():
            if value is not None:
                # Format the value
                formatted_value = self._format_claim_value(claim_name, value, claims)
                table.add_row(claim_name, formatted_value, description)

        if table.row_count > 0:
            self.console.print(table)

    def _format_claim_value(self, claim_name: str, value: Any, claims: JWTClaims) -> str:
        """Format claim value for display."""
        if claim_name in ["exp", "iat", "nbf"] and isinstance(value, int):
            dt_str = format_timestamp(value, "%Y-%m-%d %H:%M:%S UTC")

            if claim_name == "exp":
                time_info = claims.time_until_expiry()
                is_expired = claims.is_expired()
                color = "red" if is_expired else "green"
                return f"{value} ({dt_str}) [{color}]{time_info}[/]"
            elif claim_name == "nbf":
                is_future = claims.is_not_yet_valid()
                if is_future:
                    return f"{value} ({dt_str}) [yellow]Not yet valid[/]"
                return f"{value} ({dt_str}) [green]Valid[/]"
            else:  # iat
                return f"{value} ({dt_str})"

        if isinstance(value, list):
            return ", ".join(str(v) for v in value)

        return str(value)

    def display_validation_result(self, result: Any) -> None:
        """
        Display validation result with color coding.

        Args:
            result: TokenValidationResult to display
        """
        if result.is_valid:
            self.console.print("[bold green]✓ Token is valid[/]")
        else:
            self.console.print("[bold red]✗ Token is invalid[/]")
            if result.errors:
                self.console.print("\n[bold red]Errors:[/]")
                for error in result.errors:
                    self.console.print(f"  • {error}", style="red")

    def display_comparison(
        self,
        token1: DecodedToken,
        token2: DecodedToken,
        label1: str = "Token 1",
        label2: str = "Token 2",
    ) -> None:
        """
        Display a side-by-side comparison of two tokens.

        Args:
            token1: First decoded token
            token2: Second decoded token
            label1: Label for first token
            label2: Label for second token
        """
        self.console.print(f"\n[bold cyan]Comparing: {label1} vs {label2}[/]\n")

        # Compare headers
        self._compare_dicts("Header", token1.header, token2.header)

        # Compare payloads
        self._compare_dicts("Payload", token1.payload, token2.payload)

    def _compare_dicts(self, section: str, dict1: dict[str, Any], dict2: dict[str, Any]) -> None:
        """Compare two dictionaries and display differences."""
        table = Table(title=f"{section} Comparison", show_header=True)
        table.add_column("Field", style="cyan")
        table.add_column("Token 1", style="green")
        table.add_column("Token 2", style="yellow")
        table.add_column("Match", style="magenta")

        all_keys = set(dict1.keys()) | set(dict2.keys())

        for key in sorted(all_keys):
            val1 = dict1.get(key, "[dim]<missing>[/]")
            val2 = dict2.get(key, "[dim]<missing>[/]")

            match = "✓" if val1 == val2 else "✗"
            match_style = "green" if val1 == val2 else "red"

            table.add_row(key, str(val1), str(val2), f"[{match_style}]{match}[/]")

        self.console.print(table)

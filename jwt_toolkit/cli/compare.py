"""CLI command for comparing JWT tokens."""

from typing import Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from typing_extensions import Annotated

from jwt_toolkit.core.decoder import JWTDecoder

console = Console()
compare_app = typer.Typer(help="Compare JWT tokens")


@compare_app.command()
def compare(
    token1: Annotated[str, typer.Argument(help="First JWT token to compare")],
    token2: Annotated[str, typer.Argument(help="Second JWT token to compare")],
    secret: Annotated[
        str | None,
        typer.Option("--secret", "-s", help="Secret key for verification (optional)"),
    ] = None,
) -> None:
    """
    Compare two JWT tokens side-by-side.

    This command decodes two tokens and displays their headers and payloads
    side-by-side, highlighting differences. Useful for debugging token issues.

    Examples:
        jwt-toolkit compare TOKEN1 TOKEN2

        jwt-toolkit compare TOKEN1 TOKEN2 --secret mysecret
    """
    try:
        # Create decoder
        decoder = JWTDecoder(secret=secret)

        # Decode both tokens (without verification by default)
        decoded1 = decoder.decode(token1, verify=False)
        decoded2 = decoder.decode(token2, verify=False)

        # Display comparison
        console.print("\n[bold cyan]JWT Token Comparison[/]\n")

        # Compare headers
        _display_comparison_section(
            "Headers",
            decoded1.header,
            decoded2.header,
        )

        # Compare payloads
        _display_comparison_section(
            "Payload",
            decoded1.payload,
            decoded2.payload,
        )

        # Display signature comparison
        _display_signatures(decoded1.signature, decoded2.signature)

        # Summary
        _display_summary(decoded1, decoded2)

    except Exception as e:
        console.print(f"[red]Error: {e}[/]")
        raise typer.Exit(1)


def _display_comparison_section(
    title: str,
    data1: dict[str, Any],
    data2: dict[str, Any],
) -> None:
    """Display a comparison section (header or payload)."""
    table = Table(title=title, show_header=True, header_style="bold magenta")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Token 1", style="green")
    table.add_column("Token 2", style="blue")
    table.add_column("Match", justify="center")

    # Get all unique keys from both dicts
    all_keys = sorted(set(data1.keys()) | set(data2.keys()))

    for key in all_keys:
        val1 = data1.get(key)
        val2 = data2.get(key)

        # Format values
        val1_str = _format_value(val1)
        val2_str = _format_value(val2)

        # Check if they match
        if val1 == val2:
            match_icon = "✓"
            match_color = "green"
        else:
            match_icon = "✗"
            match_color = "red"

        # Highlight missing values
        if val1 is None:
            val1_str = "[dim italic]<missing>[/]"
        if val2 is None:
            val2_str = "[dim italic]<missing>[/]"

        table.add_row(
            key,
            val1_str,
            val2_str,
            f"[{match_color}]{match_icon}[/]",
        )

    console.print(table)
    console.print()


def _format_value(value: Any) -> str:
    """Format a value for display."""
    if value is None:
        return ""
    elif isinstance(value, dict):
        return str(value)
    elif isinstance(value, list):
        return str(value)
    elif isinstance(value, (int, float)):
        # For timestamps, show both raw and formatted
        if isinstance(value, int) and value > 1000000000:  # Likely a timestamp
            from datetime import datetime, timezone

            dt = datetime.fromtimestamp(value, tz=timezone.utc)
            return f"{value} ({dt.strftime('%Y-%m-%d %H:%M:%S UTC')})"
        return str(value)
    else:
        return str(value)


def _display_signatures(sig1: str, sig2: str) -> None:
    """Display signature comparison."""
    table = Table(title="Signatures", show_header=True, header_style="bold magenta")
    table.add_column("Token", style="cyan", no_wrap=True)
    table.add_column("Signature (first 40 chars)", style="yellow")
    table.add_column("Match", justify="center")

    match = sig1 == sig2
    match_icon = "✓" if match else "✗"
    match_color = "green" if match else "red"

    # Truncate signatures for display
    sig1_display = sig1[:40] + "..." if len(sig1) > 40 else sig1
    sig2_display = sig2[:40] + "..." if len(sig2) > 40 else sig2

    table.add_row("Token 1", sig1_display, "")
    table.add_row("Token 2", sig2_display, f"[{match_color}]{match_icon}[/]")

    console.print(table)
    console.print()


def _display_summary(decoded1: Any, decoded2: Any) -> None:
    """Display comparison summary."""
    # Count differences
    header_diffs = _count_differences(decoded1.header, decoded2.header)
    payload_diffs = _count_differences(decoded1.payload, decoded2.payload)
    sig_match = decoded1.signature == decoded2.signature

    # Create summary text
    summary_lines = []

    if header_diffs == 0 and payload_diffs == 0 and sig_match:
        summary_lines.append("[green]✓ Tokens are identical[/]")
    else:
        summary_lines.append("[yellow]Differences found:[/]")
        if header_diffs > 0:
            summary_lines.append(f"  • Headers: {header_diffs} field(s) differ")
        if payload_diffs > 0:
            summary_lines.append(f"  • Payload: {payload_diffs} field(s) differ")
        if not sig_match:
            summary_lines.append("  • Signatures differ")

    summary = Panel(
        "\n".join(summary_lines),
        title="Summary",
        border_style="cyan",
    )
    console.print(summary)


def _count_differences(data1: dict[str, Any], data2: dict[str, Any]) -> int:
    """Count the number of differences between two dictionaries."""
    all_keys = set(data1.keys()) | set(data2.keys())
    differences = 0

    for key in all_keys:
        if data1.get(key) != data2.get(key):
            differences += 1

    return differences


if __name__ == "__main__":
    compare_app()

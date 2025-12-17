"""Main entry point for the jwt-toolkit CLI application."""

import sys

from jwt_toolkit.cli.app import app


def main() -> None:
    """Main entry point for the CLI."""
    app()


if __name__ == "__main__":
    sys.exit(main())

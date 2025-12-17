"""Clipboard operations for JWT tokens."""

from typing import Any

try:
    import pyperclip

    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False


class ClipboardError(Exception):
    """Error performing clipboard operation."""

    pass


def copy_to_clipboard(content: str) -> None:
    """
    Copy content to system clipboard.

    Args:
        content: String to copy to clipboard

    Raises:
        ClipboardError: If clipboard operation fails
    """
    if not CLIPBOARD_AVAILABLE:
        raise ClipboardError(
            "Clipboard support not available. Install pyperclip: pip install pyperclip"
        )

    try:
        pyperclip.copy(content)
    except Exception as e:
        raise ClipboardError(f"Failed to copy to clipboard: {e}") from e


def get_from_clipboard() -> str:
    """
    Get content from system clipboard.

    Returns:
        Content from clipboard as string

    Raises:
        ClipboardError: If clipboard operation fails
    """
    if not CLIPBOARD_AVAILABLE:
        raise ClipboardError(
            "Clipboard support not available. Install pyperclip: pip install pyperclip"
        )

    try:
        content = pyperclip.paste()
        return content
    except Exception as e:
        raise ClipboardError(f"Failed to get from clipboard: {e}") from e


def is_clipboard_available() -> bool:
    """
    Check if clipboard operations are available.

    Returns:
        True if clipboard is available, False otherwise
    """
    return CLIPBOARD_AVAILABLE

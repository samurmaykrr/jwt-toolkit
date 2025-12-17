"""Utils package initialization."""

from jwt_toolkit.utils.clipboard import (
    ClipboardError,
    copy_to_clipboard,
    get_from_clipboard,
    is_clipboard_available,
)
from jwt_toolkit.utils.time_utils import (
    calculate_expiry_time,
    datetime_to_timestamp,
    format_time_ago,
    format_time_remaining,
    format_timestamp,
    get_current_timestamp,
    is_timestamp_expired,
    is_timestamp_future,
    parse_duration,
    time_until_timestamp,
    timestamp_to_datetime,
)

__all__ = [
    # Clipboard
    "copy_to_clipboard",
    "get_from_clipboard",
    "is_clipboard_available",
    "ClipboardError",
    # Time utilities
    "timestamp_to_datetime",
    "datetime_to_timestamp",
    "format_timestamp",
    "get_current_timestamp",
    "calculate_expiry_time",
    "time_until_timestamp",
    "format_time_remaining",
    "format_time_ago",
    "is_timestamp_expired",
    "is_timestamp_future",
    "parse_duration",
]

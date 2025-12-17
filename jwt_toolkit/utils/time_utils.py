"""Time-related utilities for JWT token operations."""

from datetime import datetime, timedelta, timezone
from typing import Any


def timestamp_to_datetime(timestamp: int) -> datetime:
    """
    Convert Unix timestamp to datetime object.

    Args:
        timestamp: Unix timestamp in seconds

    Returns:
        datetime object in UTC timezone
    """
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def datetime_to_timestamp(dt: datetime) -> int:
    """
    Convert datetime object to Unix timestamp.

    Args:
        dt: datetime object

    Returns:
        Unix timestamp in seconds
    """
    return int(dt.timestamp())


def format_timestamp(timestamp: int, fmt: str = "%Y-%m-%d %H:%M:%S %Z") -> str:
    """
    Format Unix timestamp as human-readable string.

    Args:
        timestamp: Unix timestamp in seconds
        fmt: strftime format string

    Returns:
        Formatted datetime string
    """
    dt = timestamp_to_datetime(timestamp)
    return dt.strftime(fmt)


def get_current_timestamp() -> int:
    """
    Get current time as Unix timestamp.

    Returns:
        Current Unix timestamp in seconds
    """
    return int(datetime.now(timezone.utc).timestamp())


def calculate_expiry_time(seconds: int) -> int:
    """
    Calculate expiry timestamp from current time.

    Args:
        seconds: Number of seconds from now

    Returns:
        Unix timestamp for expiry time
    """
    expiry = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return int(expiry.timestamp())


def time_until_timestamp(timestamp: int) -> str:
    """
    Calculate human-readable time remaining until timestamp.

    Args:
        timestamp: Target Unix timestamp

    Returns:
        Human-readable time difference string
    """
    now = datetime.now(timezone.utc).timestamp()
    diff = timestamp - now

    if diff < 0:
        return format_time_ago(abs(diff))

    return format_time_remaining(diff)


def format_time_remaining(seconds: float) -> str:
    """
    Format seconds as human-readable time remaining.

    Args:
        seconds: Number of seconds

    Returns:
        Formatted string like "2h 30m" or "45s"
    """
    if seconds < 0:
        return "Expired"

    if seconds < 60:
        return f"{int(seconds)}s"

    minutes = int(seconds // 60)
    if minutes < 60:
        remaining_seconds = int(seconds % 60)
        return f"{minutes}m {remaining_seconds}s"

    hours = int(seconds // 3600)
    if hours < 24:
        remaining_minutes = int((seconds % 3600) // 60)
        return f"{hours}h {remaining_minutes}m"

    days = int(seconds // 86400)
    remaining_hours = int((seconds % 86400) // 3600)
    return f"{days}d {remaining_hours}h"


def format_time_ago(seconds: float) -> str:
    """
    Format seconds as human-readable time ago.

    Args:
        seconds: Number of seconds in the past

    Returns:
        Formatted string like "2h 30m ago" or "45s ago"
    """
    if seconds < 60:
        return f"{int(seconds)}s ago"

    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes}m ago"

    hours = int(seconds // 3600)
    if hours < 24:
        return f"{hours}h ago"

    days = int(seconds // 86400)
    return f"{days}d ago"


def is_timestamp_expired(timestamp: int, leeway: int = 0) -> bool:
    """
    Check if a timestamp is in the past (expired).

    Args:
        timestamp: Unix timestamp to check
        leeway: Leeway in seconds (allows some grace period)

    Returns:
        True if timestamp is expired, False otherwise
    """
    now = get_current_timestamp()
    return now > (timestamp + leeway)


def is_timestamp_future(timestamp: int, leeway: int = 0) -> bool:
    """
    Check if a timestamp is in the future.

    Args:
        timestamp: Unix timestamp to check
        leeway: Leeway in seconds (allows some grace period)

    Returns:
        True if timestamp is in the future, False otherwise
    """
    now = get_current_timestamp()
    return now < (timestamp - leeway)


def parse_duration(duration_str: str) -> int:
    """
    Parse duration string to seconds.

    Supports formats like:
    - "30s" (30 seconds)
    - "5m" (5 minutes)
    - "2h" (2 hours)
    - "7d" (7 days)
    - "1h30m" (1 hour 30 minutes)

    Args:
        duration_str: Duration string to parse

    Returns:
        Number of seconds

    Raises:
        ValueError: If duration string is invalid
    """
    import re

    pattern = r"(\d+)([smhd])"
    matches = re.findall(pattern, duration_str.lower())

    if not matches:
        raise ValueError(f"Invalid duration format: {duration_str}")

    total_seconds = 0
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400}

    for value, unit in matches:
        total_seconds += int(value) * multipliers[unit]

    return total_seconds

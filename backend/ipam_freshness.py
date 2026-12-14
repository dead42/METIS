"""Validation of event times used for inventory freshness."""
from datetime import datetime, timezone


def trustworthy_observation_time(value, now=None):
    """Accept only explicit, non-future ISO-8601 instants; never infer a time."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        timestamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            return None
        timestamp = timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    if timestamp > (now or datetime.now(timezone.utc)):
        return None
    return timestamp

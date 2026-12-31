from datetime import datetime, timezone


def utc_now():
    """SQLite stores this application’s event timestamps as naive UTC."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

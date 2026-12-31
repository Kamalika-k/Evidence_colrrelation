"""Read visit records only from an explicitly imported, standalone SQLite snapshot."""

from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
import sqlite3


def read_visits(path):
    records, rejected = [], 0
    uri = Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        tables = {
            name
            for (name,) in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if {"urls", "visits"} <= tables:
            epoch, family = datetime(1601, 1, 1), "Chromium"
            query = "SELECT v.id,v.visit_time,u.url,u.title FROM visits v JOIN urls u ON u.id=v.url"
        elif {"moz_places", "moz_historyvisits"} <= tables:
            epoch, family = datetime(1970, 1, 1), "Firefox"
            query = "SELECT v.id,v.visit_date,u.url,u.title FROM moz_historyvisits v JOIN moz_places u ON u.id=v.place_id"
        else:
            raise ValueError(
                "Expected a Chromium History or Firefox places.sqlite snapshot"
            )
        for row_id, micros, url, title in db.execute(query):
            try:
                if not micros or int(micros) <= 0 or not isinstance(url, str):
                    raise ValueError
                stamp = epoch + timedelta(microseconds=int(micros))
                records.append(
                    dict(
                        timestamp=stamp.isoformat() + "Z",
                        event_type="visited",
                        source_type="browser",
                        browser=family,
                        visit_id=row_id,
                        url=url,
                        title=title if isinstance(title, str) else None,
                    )
                )
            except (ValueError, TypeError, OverflowError):
                rejected += 1
    return records, rejected

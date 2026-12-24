#!/usr/bin/env python3
"""Makes a small data file with real CVEs, so you can build a filter or webpage without running a collector.

  make_sample.py FILE

Dates are moved so that the newest is from today, because filters look at the last day, week and month.
"""
import datetime as dt, sqlite3, sys
from pathlib import Path

HERE = Path(__file__).parent
TIMES = {"cves": ("published", "updated"), "kev": ("added", "due"), "news": ("published",), "sources": ("last_ok",)}


def make(path):
    if Path(path).exists():
        raise FileExistsError(f"{path} already exists")
    db = sqlite3.connect(path)
    with db:
        db.executescript((HERE / "schema.sql").read_text() + (HERE / "sample.sql").read_text())
        made = db.execute("SELECT value FROM state WHERE key='scored_at'").fetchone()[0]
        days = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(made)).days
        move = lambda text: (dt.date.fromisoformat(text[:10]) + dt.timedelta(days=days)).isoformat() + text[10:]
        db.create_function("move", 1, lambda text: text and move(text))
        for table, columns in TIMES.items():
            db.execute(f"UPDATE {table} SET {','.join(f'{c}=move({c})' for c in columns)}")
        db.execute("UPDATE state SET value=move(value) WHERE key='scored_at'")
    db.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        make(sys.argv[1])
    except FileExistsError as err:
        sys.exit(str(err))

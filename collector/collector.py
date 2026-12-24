#!/usr/bin/env python3
"""Collects vulnerability data from free public sources into SQLite and scores it.

  collector.py --db PATH run            keep running on the staggered schedule
  collector.py --db PATH once [SOURCE]  update one source, or all of them, then exit
  collector.py --db PATH score          recalculate scores after changing settings.json
  collector.py --db PATH status         show when each source last updated
"""
import argparse, json, logging, math, sys, time
from pathlib import Path

from database import iso, now, open_db
from ranker import rescore
from sources import SOURCES, register_sources

log = logging.getLogger("collector")


def update(db, cfg, name):
    """Update one source and rescore. A failure is recorded and never stops the other sources."""
    began = time.monotonic()
    with db:
        db.execute("UPDATE sources SET last_try=? WHERE name=?", (iso(now()), name))
    try:
        note = SOURCES[name](db, cfg)
        changed = rescore(db, cfg)
        with db:
            db.execute("UPDATE sources SET last_ok=?,last_error=NULL,note=? WHERE name=?", (iso(now()), note, name))
        log.info("%s: %s, %d scores changed, %.1fs", name, note, changed, time.monotonic() - began)
        return True
    except Exception as e:
        db.rollback()
        with db:
            db.execute("UPDATE sources SET last_error=? WHERE name=?", (f"{iso(now())} {e!r}"[:500], name))
        log.exception("%s failed, will retry next cycle", name)
        return False


def next_run(after, offset, cycle):
    """First moment later than `after` (epoch seconds) that falls on this source's slot."""
    period, slot = cycle * 60, offset * 60
    return (math.floor((after - slot) / period) + 1) * period + slot


def first_updates(db, cfg, waits=(15, 30, 60)):
    """Update everything at startup. The network may not be ready right after a restart, so try failures again soon."""
    failed = [n for n in SOURCES if not update(db, cfg, n)]
    for wait in waits:
        if not failed:
            break
        log.info("trying %s again in %d seconds", ", ".join(failed), wait)
        time.sleep(wait)
        failed = [n for n in failed if not update(db, cfg, n)]


def run(db, load_cfg):
    cfg = load_cfg()
    first_updates(db, cfg)
    due = {n: next_run(time.time(), cfg["minute_offsets"][n], cfg["cycle_minutes"]) for n in SOURCES}
    while True:
        name = min(due, key=due.get)
        time.sleep(max(0, due[name] - time.time()))
        try:
            cfg = load_cfg()
        except (OSError, ValueError) as e:
            log.error("settings.json can't be read, keeping the previous settings: %s", e)
        update(db, cfg, name)
        due[name] = next_run(time.time(), cfg["minute_offsets"][name], cfg["cycle_minutes"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    ap.add_argument("--settings", default=str(Path(__file__).with_name("settings.json")))
    ap.add_argument("command", choices=["run", "once", "score", "status"])
    ap.add_argument("source", nargs="?", choices=list(SOURCES))
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    load_cfg = lambda: json.loads(Path(a.settings).read_text())
    db = open_db(a.db)
    register_sources(db)
    if a.command == "run":
        run(db, load_cfg)
    elif a.command == "once":
        ok = [update(db, load_cfg(), n) for n in ([a.source] if a.source else SOURCES)]
        sys.exit(0 if all(ok) else 1)
    elif a.command == "score":
        print(rescore(db, load_cfg()), "scores changed")
    else:
        for row in db.execute("SELECT name,last_ok,note,last_error FROM sources"):
            print("{}: last updated {}, {}{}".format(*row[:3], f", ERROR {row[3]}" if row[3] else ""))
        print(db.execute("SELECT count(*) FROM cves").fetchone()[0], "CVEs,", db.execute("SELECT count(*) FROM pending").fetchone()[0], "waiting for a retry")


if __name__ == "__main__":
    main()

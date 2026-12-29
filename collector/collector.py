#!/usr/bin/env python3
"""Collects vulnerability data from free public sources into SQLite and scores it.

  collector.py --db PATH run            keep running on the staggered schedule
  collector.py --db PATH once [SOURCE]  update one source, or all of them, then exit
  collector.py --db PATH score          recalculate scores after changing settings.json
  collector.py --db PATH status         show when each source last updated
"""
import argparse
import json
import logging
import math
import sqlite3
import sys
import time
from pathlib import Path

from database import iso, now, open_db, open_to_read
from ranker import rescore
from sources import QUICK_TRIES, SOURCES, register_sources

log = logging.getLogger("collector")


# The numbers that settings.json must have, by group. ranker.py explains the ones that decide scores
NEEDED = {
    "minute_offsets": tuple(SOURCES),
    "weights": ("severity", "usage", "prevalence", "publicity"),
    "usage": ("confirmed_attacks", "ready_made_exploit", "public_exploit", "epss_factor"),
    "publicity": ("half_life_days", "window_days", "full_marks_at", "votes_per_extra_point"),
}
ABOVE_ZERO = ("cycle_minutes", "half_life_days", "full_marks_at", "votes_per_extra_point")  # scores or times divide by these


def load_settings(path):
    """Read settings.json. Raises ValueError if it lacks something that a newer version needs, or can't be used."""
    cfg = json.loads(Path(path).read_text())

    def check(group, where, names):
        """Check that group is an object, and that each of the names in it is a number."""
        if not isinstance(group, dict):
            raise ValueError(f"{where or 'the file'} must be an object, with names and values in curly brackets")
        for name in names:
            full, value = f"{where} {name}".strip(), group.get(name)
            if name not in group:
                raise ValueError(f"{full} is missing")
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:  # not isinstance: True is an int too
                raise ValueError(f"{full} must be a number that isn't negative, not {json.dumps(value)}")
            if name in ABOVE_ZERO and value == 0:
                raise ValueError(f"{full} must be more than 0")

    check(cfg, "", ("cycle_minutes", "unscored_severity", *(["no_data_share"] if "no_data_share" in cfg else [])))
    for where, names in NEEDED.items():
        check(cfg.get(where, {}), where, names)
    stories = cfg["publicity"].get("story_value")
    check(stories, "publicity story_value", stories or ())
    if sum(cfg["weights"][part] for part in NEEDED["weights"] if part != "prevalence") == 0:
        raise ValueError("weights needs a part other than prevalence that is more than 0")
    return cfg


def update(db, cfg, name):
    """Update one source and rescore. A failure is recorded and never stops the other sources."""
    began = time.monotonic()
    with db:
        db.execute("UPDATE sources SET last_try=? WHERE name=?", (iso(now()), name))
    try:
        note = SOURCES[name](db, cfg)
        changed = rescore(db, cfg)
        with db:
            db.execute("UPDATE sources SET last_ok=?,last_error=NULL,note=? WHERE name=?",
                       (iso(now()), note, name))
        log.info("%s: %s, %d scores changed, %.1fs", name, note, changed, time.monotonic() - began)
        return True
    except Exception as e:
        db.rollback()
        with db:
            db.execute("UPDATE sources SET last_error=? WHERE name=?",
                       (f"{iso(now())} {e!r}"[:500], name))
        log.exception("%s failed, will retry next cycle", name)
        return False


def next_run(after, offset, cycle):
    """First moment later than `after` (epoch seconds) that is `offset` minutes into a cycle of `cycle` minutes."""
    period, slot = cycle * 60, offset * 60
    return (math.floor((after - slot) / period) + 1) * period + slot


def first_updates(db, cfg, waits=(15, 30, 60)):
    """Update everything at startup. The network may not be ready right after a restart, so try failures again soon.

    waits is how many seconds to wait before each new try. After that, the normal schedule takes over.
    """
    failed = [n for n in SOURCES if not update(db, cfg, n)]
    for wait in waits:
        if not failed:
            break
        log.info("trying %s again in %d seconds", ", ".join(failed), wait)
        time.sleep(wait)
        failed = [n for n in failed if not update(db, cfg, n)]


def run(db, settings):
    """Keep every source current, one at a time, each at its own minute. Reads the settings again before each update."""
    cfg = load_settings(settings)
    first_updates(db, cfg)
    due = {name: next_run(time.time(), cfg["minute_offsets"][name], cfg["cycle_minutes"]) for name in SOURCES}
    while True:
        name = min(due, key=due.get)
        time.sleep(max(0, due[name] - time.time()))
        try:
            cfg = load_settings(settings)
        except (OSError, ValueError) as e:
            log.error("settings.json can't be used, keeping the previous settings: %s", e)
        update(db, cfg, name)
        due[name] = next_run(time.time(), cfg["minute_offsets"][name], cfg["cycle_minutes"])


def print_status(db):
    for name, last_ok, note, error in db.execute("SELECT name,last_ok,note,last_error FROM sources"):
        print(f"{name}: last updated {last_ok or 'never'}" + (f", {note}" if note else "")
              + (f", ERROR {error}" if error else ""))
    cves = db.execute("SELECT count(*) FROM cves").fetchone()[0]
    waiting, stuck = db.execute("SELECT count(*),count(CASE WHEN tries>=? THEN 1 END) FROM pending", (QUICK_TRIES,)).fetchone()
    print(f"{cves} CVEs, {waiting} changed ones still to download"
          + (f", {stuck} of which failed at least {QUICK_TRIES} times" if stuck else ""))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True, help="the data file; it is created if it doesn't exist")
    ap.add_argument("--settings", default=str(Path(__file__).with_name("settings.json")),
                    help="default: settings.json next to this program")
    ap.add_argument("command", choices=["run", "once", "score", "status"])
    ap.add_argument("source", nargs="?", choices=list(SOURCES), help="only for once")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    if args.command == "status":  # only looks, so it doesn't need to be allowed to write
        if not Path(args.db).is_file():
            sys.exit(f"collector: there is no data file at {args.db}")
        try:
            return print_status(open_to_read(args.db))
        except sqlite3.Error as e:
            sys.exit(f"collector: can't read {args.db}: {e}")
    try:
        db = open_db(args.db)
    except sqlite3.Error as e:
        sys.exit(f"collector: can't use {args.db}: {e}")
    register_sources(db)
    if args.command != "status":
        try:
            load_settings(args.settings)
        except (OSError, ValueError) as e:
            sys.exit(f"collector: can't use {args.settings}: {e}")
    if args.command == "run":
        run(db, args.settings)
    elif args.command == "once":
        cfg = load_settings(args.settings)
        ok = [update(db, cfg, name) for name in ([args.source] if args.source else SOURCES)]
        sys.exit(0 if all(ok) else 1)
    else:
        print(rescore(db, load_settings(args.settings)), "scores changed")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)  # stopped with Ctrl+C

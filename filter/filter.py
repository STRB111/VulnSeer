#!/usr/bin/env python3
"""Finds vulnerabilities in a ranked data file. Works on this computer only and never uses the network.

  filter.py find DATA [WORDS...] [--time 30d] [--show exploited] [--limit 20] [--json]
                          print the matches, highest score first
  filter.py answer DATA   read questions from standard input and write answers to standard output, one JSON object
                          a line. This is how a webpage uses the filter. See format/filter.schema.json.

It keeps a search index next to the data file, or wherever --index says. The first run takes a while to build it.
"""
import argparse, json, logging, sqlite3, sys, threading, time
from contextlib import closing

from index import open_index, read_only, sync
from search import MOST, SHOW, TIMES, answer

CHECK_SECONDS = 5
log = logging.getLogger("filter")


def reply(db, line):
    try:
        return answer(db, json.loads(line))
    except (ValueError, LookupError) as err:
        return {"error": str(err)}
    except Exception as err:
        log.exception("couldn't answer")
        return {"error": f"something went wrong: {err}"}


def keep_current(data, index):
    said = None
    while True:
        try:
            began = time.monotonic()
            if sync(data, index):
                log.info("index brought up to date in %.1fs", time.monotonic() - began)
            said = None
        except (sqlite3.Error, OSError, ValueError) as err:
            if str(err) != said:
                log.warning("couldn't update the index, will keep trying: %s", err)
            said = str(err)
        time.sleep(CHECK_SECONDS)


def answer_lines(data, index):
    with closing(open_index(index)) as db:
        threading.Thread(target=keep_current, args=(data, index), daemon=True).start()
        for line in sys.stdin.buffer:
            sys.stdout.buffer.write(json.dumps(reply(db, line)).encode() + b"\n")
            sys.stdout.buffer.flush()


def find(a, index):
    sync(a.data, index)
    with closing(open_index(index)) as db:
        found = answer(db, {"ask": "search", "q": " ".join(a.words), "time": a.time, "show": a.show, "limit": a.limit, "offset": a.offset})
    if a.json:
        print(json.dumps(found, indent=2))
        return
    with closing(sqlite3.connect(read_only(a.data), uri=True)) as data:
        for item in found["items"]:
            score, title, text = data.execute("SELECT score,title,description FROM cves WHERE id=?", (item["id"],)).fetchone()
            title = " ".join((title or text or "").split())
            title = "".join(c for c in title if c.isprintable())  # no terminal control codes
            print(f"{score or 0:5.1f}  {item['id']:<16}  {title[:90]}")
    print(f"{len(found['items'])} of {found['total']:,} matches", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--index", help="where to keep the search index (default: next to the data file)")
    commands = ap.add_subparsers(dest="command", required=True)
    commands.add_parser("answer").add_argument("data")
    f = commands.add_parser("find")
    f.add_argument("data")
    f.add_argument("words", nargs="*")
    f.add_argument("--time", choices=TIMES, default="all")
    f.add_argument("--show", choices=SHOW, action="append", default=[], help="can be given more than once")
    f.add_argument("--limit", type=int, default=20, help=f"up to {MOST}")
    f.add_argument("--offset", type=int, default=0)
    f.add_argument("--json", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s filter: %(message)s", stream=sys.stderr)
    index = a.index or f"{a.data}.filter.db"
    if a.command == "answer":
        return answer_lines(a.data, index)
    try:
        find(a, index)
    except (sqlite3.Error, OSError, ValueError, LookupError) as err:
        sys.exit(f"filter: {err}")


if __name__ == "__main__":
    main()

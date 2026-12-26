#!/usr/bin/env python3
"""Finds vulnerabilities in a ranked data file. Works on this computer only and never uses the network.

  filter.py find DATA [WORDS...] [--time 30d] [--show exploited] [--terms FILE] [--limit 20] [--json]
                          print the matches, highest score first. All words must match, and "or" separates
                          alternatives: cisco ios or fortinet. --terms finds what matches any line of a text file,
                          such as a list of the products you run
  filter.py show DATA CVE-2021-44228 [--json]
                          print everything about one CVE, and why it has its score
  filter.py answer DATA   read questions from standard input and write answers to standard output, one JSON object
                          a line. This is how a webpage uses the filter. See format/filter.schema.json.

find and answer keep a search index next to the data file, or wherever --index says. Building it takes about 10 seconds
the first time. After that only what changed is updated. Needs SQLite 3.43 or newer, which Python brings along or takes
from the system.
"""
import argparse, json, logging, sqlite3, sys, threading, time
from contextlib import closing

from index import open_index, read_only, sync
from search import MOST, SHOW, TIMES, answer, match_words
from show import about, as_text, printable

CHECK_SECONDS = 5  # how often to look whether the data file has been scored again
log = logging.getLogger("filter")


def add_versions(found, data, in_full=False):
    """Add the affected versions to each item of an answer: one short line, and in full if asked for.

    The index doesn't have them, because nothing searches them. They come from the data file.
    """
    with closing(sqlite3.connect(read_only(data), uri=True)) as db:
        for item in found["items"]:
            # The collector may have removed a CVE since the index was made
            row = db.execute("SELECT versions FROM cves WHERE id=?", (item["id"],)).fetchone()
            item["versions"] = row and row[0] or ""
            if in_full:
                item["affected"] = [
                    {"vendor": vendor, "product": product, "package": package, "versions": json.loads(versions),
                     "unaffected": json.loads(unaffected), "others": others}
                    for vendor, product, package, versions, unaffected, others in db.execute("""SELECT vendor, product,
                        package, versions, unaffected, others FROM affected WHERE cve=? ORDER BY n""", (item["id"],))]
    return found


def reply(db, data, line):
    """The answer to one line of input. Every line gets one, because the webpage counts on it."""
    try:
        return add_versions(answer(db, json.loads(line)), data)
    except (ValueError, LookupError) as err:
        return {"error": str(err)}
    except Exception as err:
        log.exception("couldn't answer")
        return {"error": f"something went wrong: {err}"}


def keep_current(data, index):
    """Keep the index up to date for as long as the program runs. Meant for a thread of its own."""
    said = None  # the last problem that was logged, so that it isn't repeated every few seconds
    while True:
        try:
            began = time.monotonic()
            if sync(data, index):
                log.info("index brought up to date in %.1fs", time.monotonic() - began)
            said = None
        except Exception as err:  # giving up on any error would leave the answers silently out of date
            if str(err) != said:
                log.warning("couldn't update the index, will keep trying: %s", err)
            said = str(err)
        time.sleep(CHECK_SECONDS)


def answer_lines(data, index):
    """Answer questions from standard input until it closes. Until the first index is ready, the answer is an error."""
    with closing(open_index(index)) as db:
        threading.Thread(target=keep_current, args=(data, index), daemon=True).start()
        for line in sys.stdin.buffer:
            sys.stdout.buffer.write(json.dumps(reply(db, data, line)).encode() + b"\n")
            sys.stdout.buffer.flush()


def read_terms(path):
    """The search terms in a text file, one on each line. Empty lines and lines that start with # are skipped."""
    terms = []
    with open(path, encoding="utf-8-sig") as file:  # -sig, because some Windows programs put a mark at the start
        for number, line in enumerate(file, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if not match_words(line):
                raise ValueError(f"line {number} of {path} has nothing to search for: {line}")
            terms.append(line)
    if not terms:
        raise ValueError(f"there are no search terms in {path}")
    return terms


def find(a, index):
    """Print the CVEs that match the options in a."""
    local = {"terms": read_terms(a.terms)} if a.terms else {}
    sync(a.data, index)
    question = {"ask": "search", "q": " ".join(a.words), "time": a.time, "show": a.show,
                "limit": a.limit, "offset": a.offset}
    with closing(open_index(index)) as db:
        found = answer(db, question, **local)
    if a.json:
        print(json.dumps(add_versions(found, a.data, in_full=True), indent=2))
        return
    # The index has no text to show, so that comes from the data file. A title can be missing, see format/schema.sql.
    details = """SELECT c.score, coalesce(nullif(c.title,''), nullif(k.name,''), c.description, ''), c.versions
        FROM cves c LEFT JOIN kev k ON k.id=c.id WHERE c.id=?"""
    with closing(sqlite3.connect(read_only(a.data), uri=True)) as data:
        for item in found["items"]:
            # The collector may have removed a CVE since the search
            score, title, versions = data.execute(details, (item["id"],)).fetchone() or (0, "", None)
            print(f"{score or 0:5.1f}  {item['id']:<16}  {printable(title)[:90]}")
            print(f"{'':25}Affects: {printable(versions or '') or 'versions not given'}")
    print(f"{len(found['items'])} of {found['total']:,} matches", file=sys.stderr)


def show(a):
    """Print everything about the CVE in a."""
    cve = about(a.data, a.cve)
    add_versions({"items": [cve]}, a.data, in_full=True)
    print(json.dumps(cve, indent=2) if a.json else as_text(cve))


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
    f.add_argument("--terms", metavar="FILE", help="a text file with one search on each line, of which any must match")
    f.add_argument("--limit", type=int, default=20, help=f"up to {MOST}")
    f.add_argument("--offset", type=int, default=0)
    f.add_argument("--json", action="store_true")
    s = commands.add_parser("show")
    s.add_argument("data")
    s.add_argument("cve")
    s.add_argument("--json", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s filter: %(message)s", stream=sys.stderr)
    index = a.index or f"{a.data}.filter.db"
    try:
        if a.command == "answer":
            answer_lines(a.data, index)
        elif a.command == "show":
            show(a)
        else:
            find(a, index)
    except (sqlite3.Error, OSError, ValueError, LookupError) as err:
        sys.exit(f"filter: {err}")


if __name__ == "__main__":
    main()

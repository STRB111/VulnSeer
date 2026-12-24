#!/usr/bin/env python3
"""Checks that a component you wrote fits with the others.

  check.py data FILE              check a data file that your collector made
  check.py filter "COMMAND" FILE  check a filter, using a data file that is known to be good
"""
import json, queue, shlex, sqlite3, subprocess, sys, threading, time
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).parent
TIME = "{0} IS NOT NULL AND {0}!='' AND (julianday({0}) IS NULL OR {0} NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*')"
ROWS = [  # table, what is wrong, SQL that finds it
    ("cves", "id isn't a CVE number in capitals", "id NOT GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*' OR substr(id,10) GLOB '*[^0-9]*' OR length(id)>28 OR id IS NULL"),
    ("cves", "score isn't a number from 0 to 100", "typeof(score) NOT IN ('real','integer') OR score NOT BETWEEN 0 AND 100"),
    ("cves", "cvss isn't NULL or a number from 0 to 10", "cvss IS NOT NULL AND (typeof(cvss) NOT IN ('real','integer') OR cvss NOT BETWEEN 0 AND 10)"),
    ("cves", "the parts don't add up to the score", "severity_pts IS NOT NULL AND abs(coalesce(severity_pts,0)+coalesce(usage_pts,0)+coalesce(publicity_pts,0)+coalesce(prevalence_pts,0)-score)>0.05"),
    ("cves", "exploitation isn't active, poc, none or NULL", "exploitation NOT IN ('active','poc','none')"),
    ("cves", "automatable isn't yes, no or NULL", "automatable NOT IN ('yes','no')"),
    ("cves", "published is missing", "published IS NULL OR published=''"),
    ("epss", "probability or percentile isn't from 0 to 1", "probability IS NULL OR percentile IS NULL OR probability NOT BETWEEN 0 AND 1 OR percentile NOT BETWEEN 0 AND 1"),
    ("news", "url doesn't start with https://", "url NOT LIKE 'https://%' OR url IS NULL"),
    ("news_cves", "the story isn't in news", "NOT EXISTS(SELECT 1 FROM news n WHERE n.source=news_cves.source AND n.key=news_cves.key)"),
    *[(t, f"{c} isn't a time or date", TIME.format(c)) for t, c in (("cves", "published"), ("cves", "updated"), ("kev", "added"), ("kev", "due"), ("news", "published"), ("sources", "last_ok"))]]


def columns(db):
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    return {t: {r[1] for r in db.execute(f"SELECT * FROM pragma_table_info('{t}')")} for t in tables if t.isidentifier()}


def check_data(path):
    """Everything wrong with a data file, as a list of sentences."""
    if not Path(path).is_file():
        return [f"there is no file at {path}"]
    wanted = sqlite3.connect(":memory:")
    wanted.executescript((HERE / "schema.sql").read_text())
    db = sqlite3.connect(f"file:{quote(str(Path(path).resolve()))}?mode=ro", uri=True)
    try:
        have, wrong = columns(db), []
        for table, names in columns(wanted).items():
            if table not in have:
                wrong.append(f"there is no table {table}")
            elif names - have[table]:
                wrong.append(f"table {table} has no column {', '.join(sorted(names - have[table]))}")
        if wrong:
            return wrong
        for table, what, sql in ROWS:
            n, example = db.execute(f"SELECT count(*), min({'cve' if table == 'news_cves' else 'key' if table == 'news' else 'name' if table == 'sources' else 'id'}) FROM {table} WHERE {sql}").fetchone()
            if n:
                wrong.append(f"{table}: {what} in {n:,} rows, such as {example}")
        state = dict(db.execute("SELECT key,value FROM state"))
        if str(state.get("format")) != "1":
            wrong.append("state: format must be 1")
        for key in ("scored_at", "rules"):
            if not state.get(key):
                wrong.append(f"state: {key} is missing")
        if state.get("scored_at") and db.execute(f"SELECT {TIME.format('?1')}", (state["scored_at"],)).fetchone()[0]:
            wrong.append("state: scored_at isn't a time")
        if "settings" in state:
            try:
                json.loads(state["settings"])
            except (TypeError, ValueError):
                wrong.append("state: settings isn't JSON")
        return wrong
    except sqlite3.Error as err:
        return [f"the file can't be read as an SQLite database: {err}"]
    finally:
        db.close()
        wanted.close()


def check_filter(command, path, patience=120):
    """Everything wrong with a filter's answers about a data file."""
    db = sqlite3.connect(f"file:{quote(str(Path(path).resolve()))}?mode=ro", uri=True)
    scores = dict(db.execute("SELECT id,score FROM cves"))
    facts = {"exploited": "SELECT id FROM cves WHERE exploitation='active' UNION SELECT id FROM kev", "unscored": "SELECT id FROM cves WHERE cvss IS NULL"}
    facts = {k: {r[0] for r in db.execute(sql)} & set(scores) for k, sql in facts.items()}
    db.close()
    process = subprocess.Popen([*command, str(Path(path).resolve())], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    lines, wrong = queue.Queue(), []

    def listen():
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    listener = threading.Thread(target=listen, daemon=True)
    listener.start()

    def ask(**question):
        try:
            process.stdin.write(json.dumps(question).encode() + b"\n")
            process.stdin.flush()
            line = lines.get(timeout=10)
        except (OSError, queue.Empty):
            line = None
        if line is None:
            raise EOFError(f"no answer to {json.dumps(question)} within 10 seconds")
        answer = json.loads(line)
        if not isinstance(answer, dict):
            raise ValueError(f"the answer to {json.dumps(question)} isn't an object")
        return answer

    def search(**question):
        answer = ask(ask="search", **question)
        problem = shape(answer, {"id": str, "new": bool, "rise": (int, float)})
        if not problem and type(answer.get("total")) is not int:
            problem = "total isn't a whole number"
        if not problem and not {i["id"] for i in answer["items"]} <= set(scores):
            problem = "some of the CVEs aren't in the data file"
        if not problem and len(answer["items"]) > question.get("limit", 50):
            problem = "there are more items than the limit"
        if problem:
            raise ValueError(f"search {json.dumps(question)}: {problem}")
        return answer["total"], [i["id"] for i in answer["items"]]

    try:
        stop = time.monotonic() + patience
        while "error" in ask(ask="search") and time.monotonic() < stop:
            time.sleep(0.5)
        total, ids = search(limit=200)
        if total != len(scores):
            wrong.append(f"a search for everything finds {total:,} CVEs, but the data file has {len(scores):,}")
        got = [scores[i] or 0 for i in ids]
        if got != sorted(got, reverse=True) or (got and got[0] != max(s or 0 for s in scores.values())):
            wrong.append("the highest scores don't come first")
        if search(limit=1, offset=1)[1] != ids[1:2]:
            wrong.append("offset doesn't skip items")
        for name, right in facts.items():
            total, ids = search(show=[name], limit=200)
            if total != len(right) or not set(ids) <= right:
                wrong.append(f"show {name} finds {total:,} CVEs, but should find {len(right):,}")
        if ids and ids[0] not in search(q=ids[0], limit=200)[1]:
            wrong.append(f"a search for {ids[0]} doesn't find it")
        if search(q="zzqxjv nosuchword")[0]:
            wrong.append("a search for words that aren't there finds something")
        for name in ("new", "news", "changed"):
            search(show=[name])
        for window in ("30d", "1y"):
            search(time=window)
        answer = ask(ask="events", limit=200)
        problem = shape(answer, {"id": str, "kind": str, "at": str})
        if not problem and any(i["kind"] not in ("published", "attacks", "news") for i in answer["items"]):
            problem = "unknown kind"
        if not problem and [i["at"] for i in answer["items"]] != sorted((i["at"] for i in answer["items"]), reverse=True):
            problem = "the newest don't come first"
        if problem:
            wrong.append(f"events: {problem}")
        if "error" not in ask(ask="something else"):
            wrong.append("a question that makes no sense must get an error")
        process.stdin.close()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            wrong.append("it doesn't end when standard input closes")
    except (EOFError, ValueError) as err:
        wrong.append(str(err))
    finally:
        process.kill()
        process.wait()
        listener.join()
        process.stdout.close()
        try:
            process.stdin.close()
        except OSError:
            pass  # it stopped before reading everything
    return wrong


def shape(answer, fields):
    if "error" in answer:
        return f"it says {answer['error']!r}"
    if not isinstance(answer.get("items"), list):
        return "items isn't a list"
    for item in answer["items"]:
        for name, kind in fields.items():
            if not isinstance(item, dict) or not isinstance(item.get(name), kind):
                return f"an item has no proper {name}: {json.dumps(item)[:200]}"


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "data":
        wrong = check_data(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "filter":
        wrong = [f"the data file itself: {w}" for w in check_data(sys.argv[3])] or check_filter(shlex.split(sys.argv[2]), sys.argv[3])
    else:
        sys.exit(__doc__)
    print("\n".join(wrong) if wrong else "Everything fits.")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()

"""Answers searches from the index. format/filter.schema.json describes the questions and answers."""
import datetime as dt, re, time

from index import state

TIMES = {"30d": 30, "1y": 365, "all": None}
SHOW = ("exploited", "new", "news", "unscored", "changed")
BIG_RISE = 5
MOST = 200
QUERY_SECONDS = 5
# The score each CVE had before its first rise since a given time. SQLite takes the score from the row with the lowest time.
RISES = "SELECT id, score, min(at) FROM rises WHERE at>=? GROUP BY id"


def since(days):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")


def yesterday():
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def conditions(q, window, show, news_days):
    """The conditions as SQL and its values. None means nothing can match."""
    where, args = [], []

    def add(sql, *a):
        where.append(sql)
        args.extend(a)
    if q:
        words = re.findall(r"[^\W_]+", q)[:8]
        if not words:
            return None
        add("i.n IN (SELECT rowid FROM words WHERE words MATCH ?)", " AND ".join(f'"{w}"' + ("*" if len(w) > 2 else "") for w in words))
    if TIMES[window]:
        add("i.active>=?", since(TIMES[window]))
    if "exploited" in show:
        add("i.exploited")
    if "new" in show:
        add("i.published>=?", since(7))
    if "news" in show:
        add("i.n IN (SELECT n FROM news WHERE published>=?)", since(news_days))
    if "unscored" in show:
        add("i.unscored")
    if "changed" in show:
        add(f"(i.published>=? OR i.id IN (SELECT i.id FROM ({RISES}) r JOIN items i USING(id) WHERE i.score-r.score>={BIG_RISE}))", yesterday(), yesterday())
    return " AND ".join(where) or "1", args


def search(db, news_days, q="", time="all", show=(), limit=50, offset=0):
    """The matching CVEs, highest score first, and how each has changed since yesterday."""
    found = conditions(q, time, show, news_days)
    if found is None:
        return {"total": 0, "items": []}
    where, args = found
    total = db.execute(f"SELECT count(*) FROM items i WHERE {where}", args).fetchone()[0]
    rows = db.execute(f"SELECT i.id,i.score,i.published FROM items i WHERE {where} ORDER BY i.score DESC, i.n LIMIT ? OFFSET ?", (*args, limit, offset)).fetchall()
    before = {r["id"]: r["score"] for r in db.execute(RISES, (yesterday(),))}
    return {"total": total, "items": [{"id": r["id"], "new": r["published"] >= yesterday(),
                                       "rise": max(0, round((r["score"] or 0) - before.get(r["id"], r["score"] or 0), 2))} for r in rows]}


def events(db, news_days, q="", show=(), limit=50):
    """What happened to the matching CVEs, newest first. A CVE can come up again when it is reported as used in attacks."""
    found = conditions(q, "all", show, news_days)
    if found is None:
        return {"items": []}
    where, args = found
    if "news" in show:
        queries = [("news", f"SELECT min(s.published) at, i.id, i.n FROM news s JOIN items i USING(n) WHERE s.published>=? AND {where} GROUP BY i.n", (since(news_days), *args))]
    elif "exploited" in show:
        queries = [("attacks", f"SELECT coalesce(i.kev_added,i.published) at, i.id, i.n FROM items i WHERE {where}", args)]
    else:
        queries = [("published", f"SELECT i.published at, i.id, i.n FROM items i WHERE {where}", args),
                   ("attacks", f"SELECT i.kev_added at, i.id, i.n FROM items i WHERE i.kev_added IS NOT NULL AND {where}", args)]
    rows = [(r["at"], kind, r["n"], r["id"]) for kind, sql, a in queries for r in db.execute(f"{sql} ORDER BY at DESC LIMIT ?", (*a, limit)) if r["at"]]
    return {"items": [{"id": i, "kind": kind, "at": at} for at, kind, _, i in sorted(rows, reverse=True)[:limit]]}


KINDS = {"search": (search, {"q", "time", "show", "limit", "offset"}), "events": (events, {"q", "show", "limit"})}


def answer(db, question):
    """Answer one question, such as {"ask": "search", "q": "apache"}. Raises ValueError if the question makes no sense."""
    if not isinstance(question, dict) or question.get("ask") not in KINDS:
        raise ValueError('a question needs "ask" to be "search" or "events"')
    view, known = KINDS[question["ask"]]
    options = {k: v for k, v in question.items() if k != "ask"}
    if set(options) - known:
        raise ValueError(f"unknown: {', '.join(sorted(set(options) - known))}")
    if not isinstance(options.get("q", ""), str) or options.get("time", "all") not in TIMES:
        raise ValueError(f"q must be text, and time one of {', '.join(TIMES)}")
    if not isinstance(options.get("show", []), (list, tuple)) or any(s not in SHOW for s in options.get("show", [])):
        raise ValueError(f"show must be a list of {', '.join(SHOW)}")
    for name, low, high in (("limit", 1, MOST), ("offset", 0, 2 ** 53)):
        if name in options and not (type(options[name]) is int and low <= options[name] <= high):
            raise ValueError(f"{name} must be a whole number from {low} to {high}")
    about = state(db)
    if not about.get("scored_at"):
        raise LookupError("the search index isn't ready yet")
    stop = time.monotonic() + QUERY_SECONDS
    db.set_progress_handler(lambda: time.monotonic() > stop, 20000)
    try:
        return {"scored_at": about["scored_at"], "rises_since": about["rises_since"], **view(db, int(about["news_days"]), **options)}
    finally:
        db.set_progress_handler(None, 0)

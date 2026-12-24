"""Answers searches from the index. format/filter.schema.json describes the questions and answers."""
import datetime as dt, re, time

from index import state

TIMES = {"30d": 30, "1y": 365, "all": None}  # the choices for "time", in days
SHOW = ("exploited", "new", "news", "unscored", "changed")  # the choices for "show"
NEW_DAYS = 7  # how long a CVE counts as new
BIG_RISE = 5  # how many points a score must rise in a day to count as changed
MOST = 200  # the highest limit
MOST_WORDS = 100  # the most words in a search, to keep a pasted page of text from slowing everyone down
QUERY_SECONDS = 5  # stop a search that takes longer. The webpage gives up after 10


def day(days_ago):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days_ago)).strftime("%Y-%m-%d")


def yesterday():
    """The time 24 hours ago."""
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def match_words(q, most=None):
    """The search words as a query for the full-text index, or None if q has no words.

    The word "or" separates alternatives, and within one all words must match: "cisco ios or fortinet" finds CVEs with
    both cisco and ios, and CVEs with fortinet. More than most words raise ValueError.
    """
    alternatives, count = [], 0
    for text in re.split(r"(?<!\S)or(?!\S)", q, flags=re.I):  # only as a word of its own, so not in "either-or"
        # Only letters and digits are kept, so nothing in q can act as search syntax. The start of a word is enough to
        # match, except for words of one or two letters, which would match far too much.
        words = list(dict.fromkeys(re.findall(r"[^\W_]+", text)))
        count += len(words)
        if words:
            alternatives.append("(" + " AND ".join(f'"{w}"' + ("*" if len(w) > 2 else "") for w in words) + ")")
    if most and count > most:
        raise ValueError(f"a search can have up to {most} words")
    return " OR ".join(alternatives) or None


def list_matches(db, terms):
    """Put the CVEs that match at least one of the terms in the temporary table listed.

    Each term is a search of its own, so there can be any number of them.
    """
    db.execute("CREATE TEMP TABLE listed(n INTEGER PRIMARY KEY)")
    db.executemany("INSERT OR IGNORE INTO listed SELECT rowid FROM words WHERE words MATCH ?",
                   [(match,) for match in map(match_words, terms) if match])


def conditions(q, window, show, news_days):
    """The conditions as SQL about items i, and the values for its question marks. None means nothing can match."""
    where, args = [], []

    def add(sql, *values):
        where.append(sql)
        args.extend(values)

    if q:
        match = match_words(q, MOST_WORDS)
        if not match:
            return None
        add("i.n IN (SELECT rowid FROM words WHERE words MATCH ?)", match)
    if TIMES[window]:
        add("i.active>=?", day(TIMES[window]))
    if "exploited" in show:
        add("i.exploited")
    if "new" in show:
        add("i.published>=?", day(NEW_DAYS))
    if "news" in show:
        add("i.n IN (SELECT n FROM news WHERE published>=?)", day(news_days))
    if "unscored" in show:
        add("i.unscored")
    if "changed" in show:
        # As in scores_before: with min(at), SQLite takes r.score from the row with the lowest time
        add(f"""(i.published>=? OR i.id IN (
            SELECT id FROM (SELECT id, score, min(at) FROM rises WHERE at>=? GROUP BY id) r JOIN items now USING(id)
            WHERE now.score-r.score>={BIG_RISE}))""", yesterday(), yesterday())
    return " AND ".join(where) or "1", args


def scores_before(db, ids, start):
    """The score that each of these CVEs had before its first rise since start. CVEs that didn't rise are left out."""
    # With min(at), SQLite takes score from the row with the lowest time
    rows = db.execute(f"""SELECT id, score, min(at) FROM rises
        WHERE id IN ({",".join("?" * len(ids))}) AND at>=? GROUP BY id""", (*ids, start))
    return {r["id"]: r["score"] for r in rows}


def search(db, news_days, q="", time="all", show=(), limit=50, offset=0, terms=None):
    """The matching CVEs, highest score first, and how each has changed since yesterday. With terms, a list of searches,
    a CVE must also match at least one of those."""
    found = conditions(q, time, show, news_days)
    if found is None:
        return {"total": 0, "items": []}
    where, args = found
    if terms is not None:
        list_matches(db, terms)
        where += " AND i.n IN (SELECT n FROM listed)"
    total = db.execute(f"SELECT count(*) FROM items i WHERE {where}", args).fetchone()[0]
    rows = db.execute(f"""SELECT i.id,i.score,i.published FROM items i WHERE {where}
        ORDER BY i.score DESC, i.n LIMIT ? OFFSET ?""", (*args, limit, offset)).fetchall()
    start = yesterday()
    before = scores_before(db, [r["id"] for r in rows], start)
    items = []
    for r in rows:
        score = r["score"] or 0
        rise = max(0, round(score - before.get(r["id"], score), 2))  # it can have dropped again since it rose
        items.append({"id": r["id"], "new": r["published"] >= start, "rise": rise})
    return {"total": total, "items": items}


def events(db, news_days, q="", show=(), limit=50):
    """What happened to the matching CVEs, newest first. A CVE can come up twice: when it is published, and when it is
    reported as used in attacks. With "news" or "exploited" in show, each CVE comes up once, for that reason."""
    found = conditions(q, "all", show, news_days)
    if found is None:
        return {"items": []}
    where, args = found
    if "news" in show:
        queries = [("news", f"""SELECT min(s.published) at, i.id, i.n FROM news s JOIN items i USING(n)
            WHERE s.published>=? AND {where} GROUP BY i.n""", (day(news_days), *args))]
    elif "exploited" in show:
        # Some are known to be used in attacks without a date for it
        queries = [
            ("attacks", f"SELECT coalesce(i.kev_added,i.published) at, i.id, i.n FROM items i WHERE {where}", args)]
    else:
        queries = [
            ("published", f"SELECT i.published at, i.id, i.n FROM items i WHERE {where}", args),
            ("attacks", f"""SELECT i.kev_added at, i.id, i.n FROM items i
                WHERE i.kev_added IS NOT NULL AND {where}""", args)]
    happened = []
    for kind, sql, values in queries:
        rows = db.execute(f"{sql} ORDER BY at DESC LIMIT ?", (*values, limit))
        happened += [(r["at"], kind, r["n"], r["id"]) for r in rows if r["at"]]
    happened.sort(reverse=True)
    return {"items": [{"id": id_, "kind": kind, "at": at} for at, kind, _, id_ in happened[:limit]]}


# The function that answers each kind of question, and the options it takes
KINDS = {"search": (search, {"q", "time", "show", "limit", "offset"}), "events": (events, {"q", "show", "limit"})}


def check(options, known):
    """Raise ValueError if an option isn't known or has a value that makes no sense."""
    if unknown := set(options) - known:
        raise ValueError(f"unknown: {', '.join(sorted(unknown))}")
    if not isinstance(options.get("q", ""), str):
        raise ValueError("q must be text")
    if options.get("time", "all") not in tuple(TIMES):  # a tuple, because looking up a list in a dictionary fails
        raise ValueError(f"time must be one of {', '.join(TIMES)}")
    show = options.get("show", [])
    if not isinstance(show, (list, tuple)) or any(s not in SHOW for s in show):
        raise ValueError(f"show must be a list of {', '.join(SHOW)}")
    for name, low, high in (("limit", 1, MOST), ("offset", 0, 2 ** 53)):
        # Not isinstance, because True and False are ints too
        if name in options and not (type(options[name]) is int and low <= options[name] <= high):
            raise ValueError(f"{name} must be a whole number from {low} to {high}")


def answer(db, question, **local):
    """Answer one question, such as {"ask": "search", "q": "apache"}. Raises ValueError if the question makes no sense,
    and LookupError if the index is still empty. local has options that a question can't: the terms of search. They come
    from the person at this computer, so there is no time limit with them."""
    if not isinstance(question, dict) or question.get("ask") not in tuple(KINDS):
        raise ValueError('a question needs "ask" to be "search" or "events"')
    view, known = KINDS[question["ask"]]
    options = {k: v for k, v in question.items() if k != "ask"}
    check(options, known)
    about = state(db)
    if not about.get("scored_at"):
        raise LookupError("the search index isn't ready yet")
    stop = time.monotonic() + QUERY_SECONDS
    if not local:
        db.set_progress_handler(lambda: time.monotonic() > stop, 20000)  # SQLite stops the query when this returns True
    try:
        found = view(db, float(about["news_days"]), **options, **local)
        return {"scored_at": about["scored_at"], "rises_since": about["rises_since"], **found}
    finally:
        db.set_progress_handler(None, 0)

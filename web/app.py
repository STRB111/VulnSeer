#!/usr/bin/env python3
"""Public website for the vulnerability ranking. Reads the collector's database and never writes to it.

  app.py --db PATH --settings PATH [--host 0.0.0.0] [--port 8080]
"""
import argparse, collections, datetime as dt, email.utils, gzip, hashlib, json, logging, re, sqlite3, threading, time
from html import escape
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode

HERE = Path(__file__).parent
UTC = dt.timezone.utc
PER_PAGE = 50
COUNT_CAP = 10_000
MAX_PAGE = 200
CACHE_SECONDS = 60
QUERY_SECONDS = 5
FEED_ITEMS = 200
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,19}", re.I)
SITE = "Vulnerabilities ranked by risk"
PARTS = [("sev", "severity", "Severity"), ("use", "usage", "Use in attacks"),
         ("prev", "prevalence", "Number of users"), ("pub", "publicity", "Publicity")]
SOURCES = {"cve": ("CVE List", "https://www.cve.org/"), "kev": ("CISA known exploited list", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
           "epss": ("EPSS", "https://www.first.org/epss/"), "hn": ("Hacker News", "https://news.ycombinator.com/"),
           "cisa": ("CISA advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories"),
           "certeu": ("CERT-EU advisories", "https://cert.europa.eu/publications/security-advisories"),
           "ncsc": ("UK NCSC", "https://www.ncsc.gov.uk/news"),
           "installs": ("Install counts", "https://popcon.debian.org/")}
WINDOWS = {"30d": ("Last 30 days", 30), "1y": ("Last year", 365), "all": ("All time", None)}
FILTERS = {"exploited": "Used in attacks", "new": "Published this week", "news": "In the news", "unscored": "No severity rating yet"}
CHANGED = "changed"  # the switch on the ranking page, kept in the address like a filter
SHOW = [*FILTERS, CHANGED]
BIG_RISE = 5
log = logging.getLogger("web")


# ---------- small helpers ----------

e = lambda s: escape(str(s), quote=True)
now = lambda: dt.datetime.now(UTC)


def parse_time(s):
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def day(s):
    try:
        t = parse_time(s)
    except (ValueError, AttributeError):
        return "unknown date"
    return f"{t:%b} {t.day}, {t.year}"


def plural(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def ago(s):
    minutes = int((now() - parse_time(s)).total_seconds() // 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return plural(minutes, "minute") + " ago"
    return plural(minutes // 60, "hour") + " ago" if minutes < 2880 else plural(minutes // 1440, "day") + " ago"


def percent(p):
    return "under 1%" if p < .01 else "over 99%" if p > .99 else f"{p * 100:.0f}%"


def points(n):
    return f"{n or 0:.1f}".removesuffix(".0")


def known(s):
    return "" if (s or "").strip().lower() in ("", "n/a", "unknown", "unspecified") else s.strip()


def name_of(row, short=True):
    """Older records have no title, so use CISA's name or the start of the description."""
    text = known(row["title"]) or known(row["kev_name"]) or " ".join((row["description"] or "").split())
    limit = 120 if short or not (known(row["title"]) or known(row["kev_name"])) else 300
    return (text[:limit - 3].rsplit(" ", 1)[0] + "…" if len(text) > limit else text) or row["id"]


# ---------- database ----------

class Data:
    def __init__(self, db_path, settings_path):
        self.db_path, self.settings_path = Path(db_path).resolve(), Path(settings_path)
        self.ranks, self.ranks_at, self.lock = {}, None, threading.Lock()

    def connect(self):
        # While the collector is stopped its WAL files are gone, and this user may not create them.
        # Nothing is being written then, so the file can be read as it is.
        idle = not Path(f"{self.db_path}-wal").exists()
        db = sqlite3.connect(f"file:{quote(str(self.db_path))}?mode=ro{'&immutable=1' if idle else ''}", uri=True, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=1")
        db.execute("PRAGMA mmap_size=536870912")
        stop = time.monotonic() + QUERY_SECONDS
        db.set_progress_handler(lambda: time.monotonic() > stop, 20000)
        return db

    def settings(self):
        return json.loads(self.settings_path.read_text())

    def rank(self, db, score):
        """Position among every CVE. Equal scores share a position."""
        at = scored_at(db)
        with self.lock:
            if at != self.ranks_at or score not in self.ranks:
                ranks, seen = {}, 0
                for s, n in db.execute("SELECT score,count(*) FROM cves GROUP BY score ORDER BY score DESC"):
                    ranks[s] = seen + 1
                    seen += n
                self.ranks, self.ranks_at = ranks, at
            return self.ranks.get(score)


def scored_at(db):
    row = db.execute("SELECT value FROM state WHERE key='scored_at'").fetchone()
    return row[0] if row else None


ROW = """SELECT c.*, k.name kev_name, k.added kev_added, k.due kev_due, k.ransomware kev_ransomware, k.action kev_action,
  e.probability epss, e.percentile epss_percentile,
  (SELECT count(*) FROM news_cves n JOIN news s USING(source,key) WHERE n.cve=c.id AND s.published>=?) stories
  FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id WHERE """


def since(days):
    return (now() - dt.timedelta(days=days)).strftime("%Y-%m-%d")


def search_expression(q):
    words = re.findall(r"[^\W_]+", q)[:8]
    return " AND ".join(f'"{w}"' + ("*" if len(w) > 2 else "") for w in words)


def conditions(q, window, filters, news_days):
    """Every condition is a set of row ids, so a scan can walk one small index and stay fast. None means nothing can match."""
    where, args = [], []
    def within(sql, *a):
        where.append(f"rowid IN ({sql})")
        args.extend(a)
    if q:
        expression = search_expression(q)
        if not expression:
            return None
        within("SELECT rowid FROM cves_fts WHERE cves_fts MATCH ?", expression)
    if WINDOWS[window][1]:
        within("SELECT rowid FROM cves WHERE last_activity>=?", since(WINDOWS[window][1]))
    if "exploited" in filters:
        within("SELECT rowid FROM cves WHERE exploitation='active' UNION SELECT c.rowid FROM kev JOIN cves c USING(id)")
    if "new" in filters:
        within("SELECT rowid FROM cves WHERE published>=?", since(7))
    if "news" in filters:
        within("SELECT c.rowid FROM news s JOIN news_cves n USING(source,key) JOIN cves c ON c.id=n.cve WHERE s.published>=?", since(news_days))
    if "unscored" in filters:
        within("SELECT rowid FROM cves WHERE cvss IS NULL")
    if CHANGED in filters:
        within(f"SELECT rowid FROM cves WHERE published>=? UNION SELECT c.rowid FROM ({RISES}) r JOIN cves c USING(id) WHERE c.score-r.score>={BIG_RISE}", yesterday(), yesterday())
    return where, args


# The score each CVE had before its first rise since a given time. SQLite takes the score from the row with the lowest time.
RISES = "SELECT id, score, min(at) FROM rises WHERE at>=? GROUP BY id"


def yesterday():
    return (now() - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def change_label(row, before):
    if row["published"] >= yesterday():
        return "New"
    rise = (row["score"] or 0) - before.get(row["id"], row["score"] or 0)
    return f"Up {rise:.0f} points" if rise >= BIG_RISE else ""


def find(db, q, window, filters, page, news_days):
    found = conditions(q, window, filters, news_days)
    if found is None:
        return [], 0
    where, args = found
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = db.execute(f"SELECT count(*) FROM (SELECT 1 FROM cves INDEXED BY cves_score{clause} LIMIT {COUNT_CAP + 1})", args).fetchone()[0]
    ids = [r[0] for r in db.execute(f"SELECT rowid FROM cves INDEXED BY cves_score{clause} ORDER BY score DESC LIMIT ? OFFSET ?",
                                    (*args, PER_PAGE, (page - 1) * PER_PAGE))]
    rows = rows_by_id(db, ids, news_days)
    return [rows[i] for i in ids if i in rows], total


def rows_by_id(db, ids, news_days):
    return {r["rid"]: r for r in db.execute(ROW.replace("SELECT c.*", "SELECT c.rowid rid, c.*", 1) + f"c.rowid IN ({','.join('?' * len(ids))})", (since(news_days), *ids))}


def events(db, q, filters, news_days):
    """What a feed reports, newest first: (date, kind, row id). A CVE can come up again when CISA lists it as used in attacks."""
    found = conditions(q, "all", filters, news_days)
    if found is None:
        return []
    where, args = found
    match = "".join(" AND " + w.replace("rowid IN", "c.rowid IN", 1) for w in where)
    if "news" in filters:
        queries = [("news", f"""SELECT min(s.published) at, c.rowid FROM news s JOIN news_cves n USING(source,key) JOIN cves c ON c.id=n.cve
                    WHERE s.published>=?{match} GROUP BY c.rowid""", (since(news_days), *args))]
    elif "exploited" in filters:
        queries = [("attacks", f"SELECT coalesce(k.added,c.published) at, c.rowid FROM cves c LEFT JOIN kev k USING(id) WHERE 1{match}", args)]
    else:
        queries = [("published", f"SELECT c.published at, c.rowid FROM cves c INDEXED BY cves_published WHERE c.published>''{match}", args),
                   ("attacks", f"SELECT k.added at, c.rowid FROM kev k CROSS JOIN cves c USING(id) WHERE 1{match}", args)]
    out = [(r[0], kind, r[1]) for kind, sql, a in queries for r in db.execute(f"{sql} ORDER BY at DESC LIMIT {FEED_ITEMS}", a) if r[0]]
    return sorted(out, reverse=True)[:FEED_ITEMS]


# ---------- pages ----------

def layout(title, body, here="", description="", noindex=False, feed=""):
    robots = '<meta name="robots" content="noindex">' if noindex else ""
    if feed:
        robots += f'<link rel="alternate" type="application/rss+xml" title="{e(title)}" href="{e(feed)}">'
    nav = "".join(f'<a href="{u}"{" aria-current=page" if u == here else ""}>{t}</a>' for u, t in (("/", "Ranking"), ("/how-we-rank", "How we rank")))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><meta name="description" content="{e(description[:300])}">{robots}
<link rel="icon" href="/static/icon.svg" type="image/svg+xml"><link rel="stylesheet" href="/static/style.css?v={STYLE_VERSION}"></head><body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="in"><a class="brand" href="/">{SITE}</a><nav aria-label="Main">{nav}</nav></div></header>
<main id="main" class="in">{body}</main>
<footer><div class="in"><p>Data from the CVE List, CISA, EPSS by FIRST, Hacker News, CERT-EU, the UK NCSC, WordPress.org, PyPI and Debian Popularity Contest. This site isn't affiliated with or endorsed by any of them.</p>
<p>CERT-EU advisory titles are used under <a href="https://creativecommons.org/licenses/by/4.0/" rel="noopener">CC BY 4.0</a>. Contains public sector information licensed under the <a href="https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/" rel="noopener">Open Government Licence v3.0</a>.</p>
<p>Scores are a guide to what to look at first. Check the vendor's advisory before you act.</p></div></footer></body></html>"""


def bar(row):
    values = [(c, row[k + "_pts"] or 0) for c, k, _ in PARTS]
    return ('<svg class="bar" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">' +
            "".join(f'<rect class="f-{c}" x="{sum(v for _, v in values[:i]):.2f}" width="{v:.2f}" height="10"/>' for i, (c, v) in enumerate(values)) + "</svg>")


def exploited(row):
    return bool(row["kev_added"]) or row["exploitation"] == "active"


def why(row):
    out = [row["id"], "no severity rating yet" if row["cvss"] is None else f"severity {row['cvss']:.1f}"]
    if row["kev_added"]:
        out.append(f"used in attacks, on the CISA list since {day(row['kev_added'])}")
    elif row["exploitation"] == "active":
        out.append("used in attacks")
    elif row["exploitation"] == "poc":
        out.append("exploit code is public")
    if (row["epss"] or 0) >= .1 and not exploited(row):
        out.append(f"{percent(row['epss'])} chance of attack within 30 days")
    if row["stories"]:
        out.append(plural(row["stories"], "recent story or advisory", "recent stories and advisories"))
    return ", ".join(out)


def default_window(q, filters):
    return "all" if q or CHANGED in filters else "30d"


def list_url(q="", window=None, filters=(), page=1):
    query = {}
    if q:
        query["q"] = q
    if window and window != default_window(q, filters):
        query["time"] = window
    if filters:
        query["show"] = ",".join(f for f in SHOW if f in filters)
    if page > 1:
        query["page"] = page
    return "/" + ("?" + urlencode(query) if query else "")


def feed_url(q, filters):
    query = {"q": q} if q else {}
    if set(filters) & set(FILTERS):
        query["show"] = ",".join(f for f in FILTERS if f in filters)
    return "/feed" + ("?" + urlencode(query) if query else "")


def read_search(params):
    q = " ".join(params.get("q", "").replace("\0", " ").split())[:100]
    return q, [f for f in SHOW if f in params.get("show", "").split(",")]


def stale_warning(db, cfg):
    limit = max(60, cfg.get("cycle_minutes", 20) * 3)
    late = [SOURCES[r["name"]][0] for r in db.execute("SELECT name,last_ok FROM sources") if r["name"] in SOURCES
            and (not r["last_ok"] or (now() - parse_time(r["last_ok"])).total_seconds() > limit * 60)]
    return f'<p class="warn">Some data may be out of date. We haven\'t been able to update: {e(", ".join(late))}.</p>' if late else ""


def list_page(data, db, params):
    cfg = data.settings()
    q, filters = read_search(params)
    if CVE_RE.fullmatch(q) and db.execute("SELECT 1 FROM cves WHERE id=?", (q.upper(),)).fetchone():
        return redirect("/cve/" + q.upper())
    window = params.get("time") if params.get("time") in WINDOWS else default_window(q, filters)
    page = min(MAX_PAGE, max(1, int(params["page"]))) if re.fullmatch(r"\d{1,6}", params.get("page", "")) else 1
    rows, total = find(db, q, window, filters, page, cfg["publicity"]["window_days"])
    hidden = "".join(f'<input type="hidden" name="{k}" value="{e(v)}">' for k, v in
                     (("time", params.get("time") if window == params.get("time") else ""), ("show", ",".join(filters))) if v)
    windows = "".join(f'<a href="{e(list_url(q, k, filters))}"{" class=on aria-current=true" if k == window else ""}>{t}</a>' for k, (t, _) in WINDOWS.items())
    shows = "".join(f'<a href="{e(list_url(q, window, [x for x in filters if x != f] if f in filters else filters + [f]))}"'
                    f'{" class=on aria-current=true" if f in filters else ""}>{t}</a>' for f, t in FILTERS.items())
    changed = CHANGED in filters
    switch = (f'<a class="switch{" on" if changed else ""}" href="{e(list_url(q, None, [f for f in filters if f != CHANGED] if changed else filters + [CHANGED]))}">'
              f'<i aria-hidden="true"></i>What\'s changed since yesterday: {"on" if changed else "off"}</a>')
    labels, note = {}, ""
    if changed:
        before = dict(db.execute(f"SELECT id, score FROM ({RISES})", (yesterday(),)))
        labels = {r["id"]: change_label(r, before) for r in rows}
        started = db.execute("SELECT value FROM state WHERE key='rises_since'").fetchone()
        if started and started[0] > yesterday():
            note = f" We started tracking score changes {ago(started[0])}, so earlier jumps aren't shown."
    tag = lambda r: f'<b class="tag">{labels[r["id"]]}</b> ' if labels.get(r["id"]) else ""
    items = "".join(f"""<li><span class="rk">{n:,}</span><span class="sc num">{r['score'] or 0:.0f}</span>
<span><a class="ti" href="/cve/{e(r['id'])}">{e(name_of(r))}</a><span class="why">{tag(r)}{e(why(r))}</span></span>{bar(r)}</li>""" for n, r in enumerate(rows, (page - 1) * PER_PAGE + 1))
    if not items:
        wider = f' <a href="{e(list_url(q, "all", filters))}">Look at all time instead</a>.' if window != "all" else ""
        items = f'<div class="empty"><p>{"Nothing here has changed since yesterday. Switch that off to see every match." if changed else "Nothing matches. Try fewer words or remove a filter."}{wider}</p><p><a href="/">Start over</a></p></div>'
    else:
        items = f'<ol class="list">{items}</ol>'
    count = f"more than {COUNT_CAP:,} vulnerabilities" if total > COUNT_CAP else plural(total, "vulnerability", "vulnerabilities")
    first = (page - 1) * PER_PAGE
    shown = f"{first + 1:,} to {first + len(rows):,} of {count}" if rows else count
    at = scored_at(db)
    links = (f'<a rel="prev" href="{e(list_url(q, window, filters, page - 1))}">Previous page</a>' if page > 1 else "<span></span>") + \
            (f'<a rel="next" href="{e(list_url(q, window, filters, page + 1))}">Next page</a>' if total > first + PER_PAGE and page < MAX_PAGE else "")
    legend = "".join(f'<span><i class="{c}"></i>{t}</span>' for c, _, t in PARTS)
    feed = feed_url(q, filters) if q or set(filters) - {CHANGED} else ""
    follow = (f'<a href="{e(feed)}">Follow this search by RSS</a>. Copy the link into a feed reader to hear about new matches.' if feed
              else "Search for a product to get an RSS feed of its new vulnerabilities.")
    heading = f"Results for “{e(q)}”" if q else "What's changed since yesterday" if changed else "What to look at first"
    about = (f"CVEs published in the last 24 hours, and older ones whose score rose by {BIG_RISE} points or more.{note}" if changed
             else "Every published CVE, scored out of 100. Severity counts most, then use in real attacks, the product's number of users, and publicity.")
    body = f"""<h1>{heading}</h1>
<p class="lead">{about} <a href="/how-we-rank">See how it works</a>.</p>
{stale_warning(db, cfg)}
<form class="search" action="/" role="search"><input type="search" name="q" value="{e(q)}" maxlength="100" placeholder="Product, vendor or CVE number" aria-label="Search vulnerabilities">{hidden}<button>Search</button></form>
<div class="filters"><div class="group"><span>Active in</span>{windows}</div><div class="group"><span>Only show</span>{shows}</div>{switch}</div>
<p class="follow">{follow}</p>
<div class="meta"><span>{shown}{'. Scores updated ' + ago(at) if at else ''}</span><span class="legend">{legend}</span></div>
{items}<nav class="pages" aria-label="Pages">{links}</nav>"""
    return ok(layout(f"{q} - {SITE}" if q else SITE, body, "/", "Published CVEs ranked by severity, use in attacks, number of users, and publicity. Updated every 20 minutes.",
                     noindex=bool(q or filters or page > 1), feed=feed))


def xml(s):
    """Escaped text without the control characters that XML doesn't allow."""
    return e(re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", str(s)))


def feed_page(data, db, arg):
    base, params = arg
    q, filters = read_search(params)
    filters = [f for f in filters if f != CHANGED]  # a feed only reports what's new anyway
    news_days = data.settings()["publicity"]["window_days"]
    found = events(db, q, filters, news_days)
    rows = rows_by_id(db, list({rid for _, _, rid in found}), news_days)
    items = ""
    for at, kind, rid in found:
        r = rows.get(rid)
        try:
            date = email.utils.format_datetime(parse_time(at).astimezone(UTC), usegmt=True)
        except ValueError:
            continue
        if not r:
            continue
        lead = {"attacks": "Used in attacks: ", "news": "In the news: "}.get(kind, "")
        # The id never changes, so a reader shows each event once even when the score moves.
        items += f"""<item><title>{xml(lead + r['id'] + ': ' + name_of(r))}</title><link>{xml(base)}/cve/{xml(r['id'])}</link>
<guid isPermaLink="false">{xml(r['id'])}-{kind}</guid><pubDate>{date}</pubDate>
<description>{xml(f"Scored {r['score'] or 0:.0f} out of 100. {why(r)}. {' '.join((r['description'] or '').split())[:1000]}")}</description></item>
"""
    about = " and ".join([f"“{q}”"] * bool(q) + [FILTERS[f].lower() for f in filters]) or "all vulnerabilities"
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>{xml(about[:1].upper() + about[1:])} - {xml(SITE)}</title>
<link>{xml(base + list_url(q, None, filters))}</link><description>{xml(f"New CVEs for {about}, and ones newly reported as used in attacks.")}</description>
<language>en</language><ttl>20</ttl><atom:link href="{xml(base + feed_url(q, filters))}" rel="self" type="application/rss+xml"/>
{items}</channel></rss>"""
    return "200 OK", [("Content-Type", "application/rss+xml; charset=utf-8"), ("Cache-Control", "public, max-age=600")], body.encode()


def rating_word(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"


def cve_page(data, db, cve):
    cfg = data.settings()
    r = db.execute(ROW + "c.id=?", (since(cfg["publicity"]["window_days"]), cve)).fetchone()
    if not r:
        return missing(f"{cve} isn't in our data. It may be reserved, rejected or not published yet.", f"https://www.cve.org/CVERecord?id={cve}")
    cols = r.keys()
    title, vendor, product = name_of(r, short=False), known(r["vendor"]), known(r["product"])
    by = "the organization that reported it" if r["cvss_by"] == "CNA" else "CISA" if r["cvss_by"] == "CISA-ADP" else r["cvss_by"]
    severity = (f"No rating published yet. Counted as {cfg['unscored_severity']:.1f} for now." if r["cvss"] is None
                else f"CVSS {r['cvss_version']} rating of {r['cvss']:.1f} out of 10 ({rating_word(r['cvss'])}), set by {by}.")
    attacks = {"active": "CISA has confirmed attacks.", "poc": "Exploit code is public.", "none": "CISA found no sign of attacks when it checked."}.get(r["exploitation"], "CISA hasn't assessed this one.")
    if r["kev_added"]:
        attacks = f"CISA has confirmed attacks and listed it on {day(r['kev_added'])}."
        if (r["kev_ransomware"] or "").lower() == "known":
            attacks += " It has been used in ransomware attacks."
    if r["automatable"] == "yes":
        attacks += " Attacks can be automated."
    attacks += " No EPSS score yet." if r["epss"] is None else f" EPSS puts the chance of attack in the next 30 days at {percent(r['epss'])}, higher than {int(r['epss_percentile'] * 100)}% of CVEs."
    middle = "so it gets a middle score for now." if cfg.get("no_data_share") else "so it earns no points here."
    if r["epss"] is None and r["exploitation"] is None and not r["kev_added"]:
        attacks = f"We have no data on attacks yet, {middle}"
    prevalence = (r["prevalence_note"] if "prevalence_note" in cols else None) or "We have no data on how many people use this product, so this part is left out and the others count for more."
    prevalence = re.sub(r"^Estimated to be (.*)$", r"We estimate this product is \1. This is our own estimate, not a count.", prevalence)
    prevalence = prevalence.rstrip(".") + "."
    window = cfg["publicity"]["window_days"]
    publicity = plural(r["stories"], "story or advisory", "stories and advisories") + f" in the last {window} days." if r["stories"] else f"No stories or advisories found in the last {window} days."
    texts = {"severity": severity, "usage": attacks, "prevalence": prevalence, "publicity": publicity}
    left_out = r["prevalence_pts"] is None
    limits = weights(cfg, left_out)
    earned = lambda k: "Not counted" if k == "prevalence" and left_out else f"<strong>{points(r[k + '_pts'])}</strong> of {points(limits[k])}"
    parts = "".join(f'<tr><th scope="row"><i class="{c}"></i>{t}</th><td>{e(texts[k])}</td><td>{earned(k)}</td></tr>'
                    for c, k, t in PARTS if k in cfg["weights"])
    stories = db.execute("SELECT s.* FROM news_cves n JOIN news s USING(source,key) WHERE n.cve=? ORDER BY s.published DESC LIMIT 20", (cve,)).fetchall()
    news = "".join(f"""<li><a href="{e(s['url'])}" rel="noopener nofollow">{e(s['title'] or s['url'])}</a><small>{e(SOURCES.get(s['source'], (s['source'],))[0])}, {day(s['published'])}{', ' + plural(s['votes'], 'vote') if s['source'] == 'hn' else ''}</small></li>"""
                   for s in stories if s["url"].startswith("https://"))
    action = ""
    if r["kev_added"] and r["kev_action"]:
        due = f" US federal agencies had to do this by {day(r['kev_due'])}." if r["kev_due"] and r["kev_due"] < since(0) else f" US federal agencies must do this by {day(r['kev_due'])}." if r["kev_due"] else ""
        action = f'<h2>What CISA says to do</h2><p class="prose">{e(r["kev_action"])}{due}</p>'
    facts = "".join(f"<dt>{t}</dt><dd>{e(v)}</dd>" for t, v in (("Vendor", vendor), ("Product", product), ("Published", day(r["published"])), ("Record updated", day(r["updated"]))) if v)
    rank = data.rank(db, r["score"])
    body = f"""<p class="back"><a href="/">All vulnerabilities</a></p>
<div class="hero"><div><p class="id">{e(cve)}</p><h1>{e(title)}</h1></div>
<div class="total"><span class="num">{r['score'] or 0:.0f}</span> out of 100{bar(r)}<p>Ranked {rank or 0:,} of all CVEs. Equal scores share a rank.</p></div></div>
<div class="cols"><div><h2>Why it has this score</h2><table class="parts"><tbody>{parts}</tbody></table>{action}
<h2>Description</h2><p class="text">{e(r['description'] or 'The record has no English description.')}</p>
{'<h2>In the news</h2><ul class="stories">' + news + '</ul>' if news else ''}</div>
<aside><h2>Details</h2><dl class="facts">{facts}</dl><h2>Look it up</h2><ul class="links">
<li><a href="https://www.cve.org/CVERecord?id={e(cve)}" rel="noopener">Official CVE record</a></li>
<li><a href="https://nvd.nist.gov/vuln/detail/{e(cve)}" rel="noopener">US National Vulnerability Database</a></li>
</ul></aside></div>"""
    return ok(layout(f"{cve}: {title}", body, description=" ".join((r["description"] or title).split())))


def weights(cfg, no_users=False):
    """The most points each part can earn. Without data on the number of users, the other parts make up the 100."""
    used = {k: v for k, v in cfg["weights"].items() if not (no_users and k == "prevalence")}
    return {k: v * 100 / sum(used.values()) for k, v in used.items()}


def rules_page(data, db, _):
    cfg = data.settings()
    w, u, p = weights(cfg), cfg["usage"], cfg["publicity"]
    shares = [(c, w[k], t) for c, k, t in PARTS if k in w]
    x, rects = 0, ""
    for c, v, _t in shares:
        rects += f'<rect class="f-{c}" x="{x:.2f}" width="{v:.2f}" height="10"/>'
        x += v
    offsets, cycle = cfg["minute_offsets"], cfg["cycle_minutes"]
    status = {r["name"]: r["last_ok"] for r in db.execute("SELECT name,last_ok FROM sources")}
    sources = "".join(f"<tr><td><a href=\"{u_}\" rel=\"noopener\">{t}</a></td><td>{USED_FOR[k]}</td><td>{', '.join(f':{m:02d}' for m in range(offsets[k] % cycle, 60, cycle))}</td><td>{ago(status[k]) if status.get(k) else 'not yet'}</td></tr>"
                      for k, (t, u_) in SOURCES.items() if k in offsets)
    prevalence = f"""<h2>Number of users, up to {points(w['prevalence'])} points</h2>
<p>The more people use a product, the more points it earns. Nobody publishes user counts for everything, so we use the best free sign for each kind of product:</p>
<ul><li>WordPress plugins: active installs from WordPress.org. 100,000 sites earn {points(w['prevalence'] * .6)} points, and 10 million earn {points(w['prevalence'])}.</li>
<li>Python packages: monthly downloads from PyPI. 1 million earn {points(w['prevalence'] * .4)} points, and 1 billion earn {points(w['prevalence'])}.</li>
<li>Other open-source software: the share of Debian computers that have it, among those that report what they have installed. This earns up to {points(w['prevalence'] * .8)} points.</li>
<li>Well-known commercial products: <strong>our own estimates</strong>, because no free counts exist. Very widely used earns {points(w['prevalence'])} points, widely used {points(w['prevalence'] * .8)}, and commonly used {points(w['prevalence'] * .5)}.</li></ul>
<p>If a product has both a Debian count and an estimate, the higher one counts.</p>""" if "prevalence" in w else ""
    share, others = cfg.get("no_data_share") or 0, weights(cfg, True)
    left_out = f"""<p>Number of users works differently. With no count or estimate, we leave it out and score the CVE on the other parts, scaled up to make 100. Severity then earns up to {points(others['severity'])} points, and use in attacks and publicity up to {points(others['usage'])} and {points(others['publicity'])}. For example, {points((100 - w['prevalence']) * .8)} points out of {points(100 - w['prevalence'])} becomes a score of 80.</p>""" if "prevalence" in w else ""
    no_data = f"""<h2>When we have no data</h2>
<p>A gap in the data doesn't mean a flaw is safe, so severity and use in attacks get a set value until we know more:</p>
<ul><li>Severity: no rating yet counts as {cfg['unscored_severity']:.1f} out of 10, which earns {points(cfg['unscored_severity'] * w['severity'] / 10)} of {points(w['severity'])} points.</li>
<li>Use in attacks: with nothing from CISA or EPSS, it earns {points(w['usage'] * share)} of {points(w['usage'])} points.</li></ul>
{left_out}
<p>No stories means no publicity, so that earns 0. The page for each CVE says when data was missing.</p>"""
    body = f"""<h1>How we rank</h1><p class="lead">Each CVE gets a score out of 100, made of {len(shares)} parts. A higher score means look at it sooner.</p>
<svg class="weights" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">{rects}</svg>
<p class="legend">{''.join(f'<span><i class="{c}"></i>{t}: {points(v)} points</span>' for c, v, t in shares)}</p>
<div class="prose">
<h2>Severity, up to {points(w['severity'])} points</h2>
<p>The CVSS rating, which runs from 0 to 10, times {points(w['severity'] / 10)}. A 9.8 earns {points(9.8 * w['severity'] / 10)} points. We use the rating from the organization that reported the CVE. If it gave none, we use CISA's. When there are several CVSS versions, the newest counts.</p>
<p>Many new CVEs have no rating yet. We count those as {cfg['unscored_severity']:.1f} and say so on their page.</p>
<h2>Use in attacks, up to {points(w['usage'])} points</h2>
<p>We look at three signs, and only the strongest counts:</p>
<ul><li>CISA has confirmed attacks: {points(w['usage'] * u['confirmed_attacks'])} points.</li>
<li>Exploit code is public: {points(w['usage'] * u['public_exploit'])} points.</li>
<li>EPSS, an estimate of the chance of attack in the next 30 days: up to {points(w['usage'] * u['epss_factor'])} points. A 50% chance earns {points(w['usage'] * u['epss_factor'] / 2)}.</li></ul>
{prevalence}
<h2>Publicity, up to {points(w['publicity'])} points</h2>
<p>We count posts on Hacker News, and advisories and news from CISA, CERT-EU and the UK's National Cyber Security Centre, that name the CVE.</p>
<ul><li>An official advisory counts twice as much as a Hacker News post. A post counts more as it gains votes.</li>
<li>A story that names several CVEs is shared between them. If it names four, each gets half its value.</li>
<li>Each story loses half its value every {plural(p['half_life_days'], 'day')} and stops counting after {plural(p['window_days'], 'day')}.</li></ul>
{no_data}
<h2>What the list shows first</h2>
<p>The front page shows CVEs that were active in the last 30 days: newly published, newly added to CISA's list, or in the news. Without that limit, old CVEs with top ratings would fill the first pages. Choose "All time" to see them. Searches cover all time unless you narrow them.</p>
<h2>What's changed since yesterday</h2>
<p>Switch this on above the ranking to see only CVEs published in the last 24 hours, and older ones whose score rose by {BIG_RISE} points or more in that time. A score can rise when a rating arrives, attacks are confirmed or an advisory comes out. If we change how we score, tracking starts again, so our own changes don't look like news.</p>
<h2>What the score can't tell you</h2>
<p>It doesn't know what you run. A lower-ranked flaw in a system you expose to the internet can matter more than the top of this list. The data also has gaps: ratings can arrive late, and attacks can go unreported.</p></div>
<h2>Where the data comes from</h2><p class="prose">Sources take turns, so they never all update at once. Scores are recalculated after each one.</p>
<div class="scroll"><table class="src"><thead><tr><th>Source</th><th>Used for</th><th>Checked each hour at</th><th>Last updated</th></tr></thead><tbody>{sources}</tbody></table></div>"""
    return ok(layout(f"How we rank - {SITE}", body, "/how-we-rank", "How the vulnerability score is calculated and where the data comes from."))


USED_FOR = {"cve": "CVE details, severity ratings and signs of attack", "kev": "Confirmed attacks and what to do", "epss": "Chance of attack, published once a day", "hn": "Publicity", "cisa": "Publicity", "certeu": "Publicity", "ncsc": "Publicity",
            "installs": "Number of users, from WordPress.org, PyPI and Debian, once a day"}


# ---------- HTTP ----------

def ok(html, status="200 OK"):
    return status, [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", f"public, max-age={CACHE_SECONDS}")], html.encode()


def redirect(url):
    return "302 Found", [("Location", url), ("Cache-Control", "no-store")], b""


def message(status, heading, text, extra=""):
    s, headers, body = ok(layout(heading, f"<h1>{heading}</h1><p class=lead>{e(text)}</p>{extra}<p><a href='/'>Go to the ranking</a></p>", noindex=True), status)
    return s, [headers[0], ("Cache-Control", "no-store")], body


def missing(text="That page doesn't exist.", record=None):
    return message("404 Not Found", "Not found", text, f'<p><a href="{e(record)}" rel="noopener">Check the official record</a></p>' if record else "")


SECURITY = [("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin")]
TYPES = {".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8"}
STATIC = {f.name: f.read_bytes() for f in (HERE / "static").iterdir() if f.suffix in TYPES}
STYLE_VERSION = hashlib.sha256(STATIC["style.css"]).hexdigest()[:10]


def site_address(environ):
    """Feeds need full links. This follows the address the visitor used, so it works on any domain."""
    host = environ.get("HTTP_HOST", "")
    host = host if re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?", host) else "localhost"
    return f"{'https' if environ.get('wsgi.url_scheme') == 'https' else 'http'}://{host}"


class App:
    def __init__(self, db, settings):
        self.data = Data(db, settings)
        self.cache, self.lock = collections.OrderedDict(), threading.Lock()

    def page(self, path, query, base=""):
        if path.startswith("/static/"):
            name = path[8:]
            if name not in STATIC:
                return missing()
            return "200 OK", [("Content-Type", TYPES[Path(name).suffix]), ("Cache-Control", "public, max-age=604800")], STATIC[name]
        if path == "/robots.txt":
            return "200 OK", [("Content-Type", "text/plain"), ("Cache-Control", "public, max-age=3600")], b"User-agent: *\nDisallow: /*?\n"
        cve = path[5:].upper() if path.startswith("/cve/") else ""
        if path in ("/", "/feed"):
            params = {k: v[0] for k, v in parse_qs(query[:2000], max_num_fields=20).items()}
        if path == "/feed":
            key, view, arg = (path, base, params.get("q", ""), params.get("show", "")), feed_page, (base, params)
        elif path == "/":
            key, view, arg = ("/", *(params.get(k, "") for k in ("q", "time", "show", "page"))), list_page, params
        elif path == "/how-we-rank":
            key, view, arg = (path,), rules_page, None
        elif CVE_RE.fullmatch(cve):
            if path != "/cve/" + cve:
                return redirect("/cve/" + cve)
            key, view, arg = (path,), cve_page, cve
        elif path == "/health":
            key, view, arg = None, lambda data, db, _: ("200 OK", [("Content-Type", "text/plain"), ("Cache-Control", "no-store")], f"scored {scored_at(db)}\n".encode()), None
        else:
            return missing()
        with self.lock:
            hit = self.cache.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        db = self.data.connect()
        try:
            result = view(self.data, db, arg)
        finally:
            db.close()
        if key and result[0].startswith("200"):
            with self.lock:
                self.cache[key] = (time.monotonic() + CACHE_SECONDS, result)
                self.cache.move_to_end(key)
                while len(self.cache) > 1000:
                    self.cache.popitem(last=False)
        return result

    def __call__(self, environ, start_response):
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO") or "/"
        try:
            if method not in ("GET", "HEAD"):
                status, headers, body = message("405 Method Not Allowed", "Not allowed", "This site is read-only.")
                headers = headers + [("Allow", "GET, HEAD")]
            else:
                status, headers, body = self.page(path, environ.get("QUERY_STRING", ""), site_address(environ))
        except (sqlite3.Error, OSError) as err:
            log.error("%s: %r", path, err)
            status, headers, body = message("503 Service Unavailable", "Back soon", "The data can't be read right now. Please try again in a minute.")
            headers = headers + [("Retry-After", "60")]
        except ValueError as err:
            log.warning("%s: %r", path, err)
            status, headers, body = message("400 Bad Request", "That didn't work", "The address has something in it that we can't read.")
        except Exception:
            log.exception("%s failed", path)
            status, headers, body = message("500 Internal Server Error", "Something went wrong", "The page couldn't be made. Please try again.")
        headers = list(headers)
        if path == "/feed" and status.startswith("200"):
            # Feed readers ask often, so tell them when nothing has changed instead of sending it all again.
            tag = f'W/"{hashlib.sha256(body).hexdigest()[:20]}"'
            headers.append(("ETag", tag))
            if tag in environ.get("HTTP_IF_NONE_MATCH", ""):
                start_response("304 Not Modified", headers + [("Vary", "Accept-Encoding"), *SECURITY])
                return [b""]
        if len(body) > 1000 and "gzip" in environ.get("HTTP_ACCEPT_ENCODING", "") and not path.endswith(".woff2"):
            body = gzip.compress(body, 5)
            headers.append(("Content-Encoding", "gzip"))
        headers += [("Vary", "Accept-Encoding"), ("Content-Length", str(len(body))), *SECURITY]
        start_response(status, headers)
        return [b"" if method == "HEAD" else body]


def main():
    from waitress import serve
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    ap.add_argument("--settings", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("waitress.queue").setLevel(logging.ERROR)
    serve(App(a.db, a.settings), host=a.host, port=a.port, threads=8, ident=None,
          trusted_proxy="*", trusted_proxy_headers={"x-forwarded-proto"}, clear_untrusted_proxy_headers=True)  # only decides http or https in feed links


if __name__ == "__main__":
    main()

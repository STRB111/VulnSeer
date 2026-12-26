"""The front page: the ranking and, with a filter, its search box, filters and switch."""
import datetime as dt, re
from urllib.parse import urlencode

from data import news_days, rows_by_id, settings, state
from layout import PARTS, SITE, bar, layout, ok, redirect
from text import affects, ago, e, explained, name_of, now, parse_time, plural, why

PER_PAGE = 50
COUNT_CAP = 10_000  # above this the page says "more than"
MAX_SEARCH = 200  # the longest search, in characters, so at most 100 words, which every filter must take
MAX_PAGE = 200  # far pages are slow to find, and nobody reads them
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,19}", re.I)
# The choices a filter understands (see format/filter.schema.json), with their names for people
WINDOWS = {"30d": "Last 30 days", "1y": "Last year", "all": "All time"}
FILTERS = {"exploited": "Used in attacks", "new": "Published this week", "news": "In the news", "unscored": "No severity rating yet"}
EXAMPLE = "cisco or fortinet or citrix"  # shown under the search box
CHANGED = "changed"  # shown as a switch, but kept in the address like a filter
SHOW = [*FILTERS, CHANGED]
BIG_RISE = 5  # the filter's rule for "changed", repeated here to explain it


# ---------- addresses ----------

def default_window(q, filters):
    """A search covers all time. The front page doesn't, because old CVEs with top ratings would fill it."""
    return "all" if q or CHANGED in filters else "30d"


def list_url(q="", window=None, filters=(), page=1):
    """The address of a list. It leaves out whatever is the default, to stay short."""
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
    """The RSS address of a search. "Changed" is left out, because a feed only reports what is new anyway."""
    query = {"q": q} if q else {}
    if set(filters) & set(FILTERS):
        query["show"] = ",".join(f for f in FILTERS if f in filters)
    return "/feed" + ("?" + urlencode(query) if query else "")


def feed_for(q, filters):
    """The feed to offer on a list, or "" on the front page, where a feed of every new CVE would be too much."""
    return feed_url(q, filters) if q or set(filters) - {CHANGED} else ""


def read_search(params):
    """The search words and filters from an address, without anything the page doesn't know."""
    q = " ".join(params.get("q", "").replace("\0", " ").split())[:MAX_SEARCH]
    return q, [f for f in SHOW if f in params.get("show", "").split(",")]


# ---------- parts of the page ----------

def stale_warning(db, cfg):
    """Says which sources have missed three updates in a row, and at least an hour."""
    limit = max(60, cfg.get("cycle_minutes", 20) * 3)
    late = [r["title"] or r["name"] for r in db.execute("SELECT name,title,last_ok FROM sources ORDER BY rowid")
            if not r["last_ok"] or (now() - parse_time(r["last_ok"])).total_seconds() > limit * 60]
    if not late:
        return ""
    return f'<p class="warn">Some data may be out of date. We haven\'t been able to update: {e(", ".join(late))}.</p>'


def choice(url, text, on):
    return f'<a href="{e(url)}"{" class=on aria-current=true" if on else ""}>{text}</a>'


def controls(params, q, window, filters):
    """The search box, the filters and the link to the feed. They are links and a form, so they work without JavaScript."""
    # A new search keeps the filters, and keeps the time only if the visitor chose it.
    keep = {"time": window if params.get("time") == window else "", "show": ",".join(filters)}
    hidden = "".join(f'<input type="hidden" name="{k}" value="{e(v)}">' for k, v in keep.items() if v)
    without = lambda name: [f for f in filters if f != name]
    windows = "".join(choice(list_url(q, k, filters), text, k == window) for k, text in WINDOWS.items())
    shows = "".join(choice(list_url(q, window, without(f) if f in filters else [*filters, f]), text, f in filters)
                    for f, text in FILTERS.items())
    changed = CHANGED in filters
    switch_url = list_url(q, None, without(CHANGED) if changed else [*filters, CHANGED])
    feed = feed_for(q, filters)
    if feed:
        follow = f'<a href="{e(feed)}">Follow this search by RSS</a>. Copy the link into a feed reader to hear about new matches.'
    else:
        follow = "Search for a product to get an RSS feed of its new vulnerabilities."
    return f"""<form class="search" action="/" role="search"><input type="search" name="q" value="{e(q)}" maxlength="{MAX_SEARCH}" placeholder="Product, vendor or CVE number" aria-label="Search vulnerabilities">{hidden}<button>Search</button></form>
<p class="hint">Use “or” to search for several things at once, such as <a href="{e(list_url(EXAMPLE))}">{e(EXAMPLE)}</a>.</p>
<div class="filters"><div class="group"><span>Active in</span>{windows}</div><div class="group"><span>Only show</span>{shows}</div>\
<a class="switch{" on" if changed else ""}" href="{e(switch_url)}"><i aria-hidden="true"></i>What's changed since yesterday: {"on" if changed else "off"}</a></div>
<p class="follow">{follow}</p>"""


def change_label(item):
    """What to say about a CVE when only changes are shown. item comes from the filter."""
    if item["new"]:
        return "New"
    return f"Up {item['rise']:.0f} points" if item["rise"] >= BIG_RISE else ""


def list_item(number, row, label):
    tag = f'<b class="tag">{label}</b> ' if label else ""
    versions = f'<span class="why">{e(affects(row))}</span>' if affects(row) else ""
    return f"""<li><span class="rk">{number:,}</span><span class="sc num">{row['score'] or 0:.0f}</span>
<span><a class="ti" href="/cve/{e(row['id'])}">{e(name_of(row))}</a><span class="why">{tag}{e(why(row))}</span>{versions}</span>{bar(row)}</li>"""


def nothing_found(q, window, filters, searching):
    if not searching:
        text = "There are no vulnerabilities here."
    elif CHANGED in filters:
        text = "Nothing here has changed since yesterday. Switch that off to see every match."
    else:
        text = "Nothing matches. Try fewer words or remove a filter."
    wider = f' <a href="{e(list_url(q, "all", filters))}">Look at all time instead</a>.' if window != "all" else ""
    return f'<div class="empty"><p>{text}{wider}</p><p><a href="/">Start over</a></p></div>'


def introduction(cfg, changed, tracked):
    """The sentence under the heading. tracked is when the filter began to keep track of score changes."""
    if changed:
        text = f"CVEs published in the last 24 hours, and older ones whose score rose by {BIG_RISE} points or more."
        if tracked and now() - parse_time(tracked) < dt.timedelta(days=1):
            text += f" We started tracking score changes {ago(tracked)}, so earlier jumps aren't shown."
    elif explained(cfg):
        text = ("Every published CVE, scored out of 100. Severity counts most, then use in real attacks, "
                "the product's number of users, and publicity.")
    else:
        text = "Every CVE in the data, highest score first."
    return text + (' <a href="/how-we-rank">See how it works</a>.' if explained(cfg) else "")


# ---------- the page ----------

def top_list(db, first, days):
    """The whole ranking, for a page without a filter."""
    total = db.execute("SELECT count(*) FROM cves").fetchone()[0]
    ids = [r["id"] for r in db.execute("SELECT id FROM cves ORDER BY score DESC LIMIT ? OFFSET ?", (PER_PAGE, first))]
    rows = rows_by_id(db, ids, days)
    return [rows[i] for i in ids], total


def list_page(site, db, params):
    cfg = settings(db)
    page = int(params["page"]) if re.fullmatch(r"[0-9]{1,6}", params.get("page", "")) else 1
    page = min(MAX_PAGE, max(1, page))
    first = (page - 1) * PER_PAGE
    q, filters, window, labels, tracked = "", [], "all", {}, None
    if site.filter:
        q, filters = read_search(params)
        if CVE_RE.fullmatch(q) and db.execute("SELECT 1 FROM cves WHERE id=?", (q.upper(),)).fetchone():
            return redirect("/cve/" + q.upper())
        window = params.get("time") if params.get("time") in WINDOWS else default_window(q, filters)
        found = site.filter.ask("search", q=q, time=window, show=filters, limit=PER_PAGE, offset=first)
        # The filter only gives numbers. The rest comes from the data file, which may have lost a CVE in the meantime.
        by_id = rows_by_id(db, [item["id"] for item in found["items"]], news_days(cfg))
        rows, total = [by_id[item["id"]] for item in found["items"] if item["id"] in by_id], found["total"]
        tracked = found.get("rises_since")
        if CHANGED in filters:
            labels = {item["id"]: change_label(item) for item in found["items"]}
    else:
        rows, total = top_list(db, first, news_days(cfg))
    last = min(MAX_PAGE, max(1, -(-total // PER_PAGE)))
    if page > last:  # from an old link, or because fewer match now
        return redirect(list_url(q, window if site.filter else None, filters, last))

    if rows:
        items = "".join(list_item(n, r, labels.get(r["id"])) for n, r in enumerate(rows, first + 1))
        items = f'<ol class="list">{items}</ol>'
    else:
        items = nothing_found(q, window, filters, site.filter)
    count = f"more than {COUNT_CAP:,} vulnerabilities" if total > COUNT_CAP else plural(total, "vulnerability", "vulnerabilities")
    shown = f"{first + 1:,} to {first + len(rows):,} of {count}" if rows else count
    scored = state(db, "scored_at")
    if scored:
        shown += f". Scores updated {ago(scored)}"
    legend = "".join(f'<span><i class="{css}"></i>{name}</span>' for css, _, name in PARTS)
    page_url = lambda n: e(list_url(q, window if site.filter else None, filters, n))
    previous = f'<a rel="prev" href="{page_url(page - 1)}">Previous page</a>' if page > 1 else "<span></span>"
    more = total > first + PER_PAGE and page < MAX_PAGE
    following = f'<a rel="next" href="{page_url(page + 1)}">Next page</a>' if more else ""
    heading = f"Results for “{e(q)}”" if q else "What's changed since yesterday" if CHANGED in filters else "What to look at first"
    body = f"""<h1>{heading}</h1>
<p class="lead">{introduction(cfg, CHANGED in filters, tracked)}</p>
{stale_warning(db, cfg)}
{controls(params, q, window, filters) if site.filter else ""}
<div class="meta"><span>{shown}</span><span class="legend">{legend}</span></div>
{items}<nav class="pages" aria-label="Pages">{previous}{following}</nav>"""
    description = "Published CVEs ranked by severity, use in attacks, number of users, and publicity."
    if "cycle_minutes" in cfg:
        description += f" Updated every {plural(cfg['cycle_minutes'], 'minute')}."
    return ok(layout(
        f"{q} - {SITE}" if q else f"{SITE} - Vulnerabilities ranked by risk", body, "/", description,
        noindex=bool(q or filters or page > 1), feed=feed_for(q, filters) if site.filter else ""))

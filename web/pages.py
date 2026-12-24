"""The web pages, written as plain HTML without any JavaScript."""
import datetime as dt, hashlib, re
from pathlib import Path
from urllib.parse import urlencode

from data import ROW, news_days, rows_by_id, settings, state
from text import ago, day, e, known, name_of, now, parse_time, percent, plural, points, rating_word, since, why

HERE = Path(__file__).parent
PER_PAGE = 50
COUNT_CAP = 10_000
MAX_PAGE = 200
CACHE_SECONDS = 60
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,19}", re.I)
SITE = "Vulnerabilities ranked by risk"
PARTS = [("sev", "severity", "Severity"), ("use", "usage", "Use in attacks"),
         ("prev", "prevalence", "Number of users"), ("pub", "publicity", "Publicity")]
WINDOWS = {"30d": "Last 30 days", "1y": "Last year", "all": "All time"}
FILTERS = {"exploited": "Used in attacks", "new": "Published this week", "news": "In the news", "unscored": "No severity rating yet"}
CHANGED = "changed"  # the switch on the ranking page, kept in the address like a filter
SHOW = [*FILTERS, CHANGED]
BIG_RISE = 5  # the filter's rule for "changed", repeated here to explain it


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
    late = [r["title"] or r["name"] for r in db.execute("SELECT name,title,last_ok FROM sources ORDER BY rowid")
            if not r["last_ok"] or (now() - parse_time(r["last_ok"])).total_seconds() > limit * 60]
    return f'<p class="warn">Some data may be out of date. We haven\'t been able to update: {e(", ".join(late))}.</p>' if late else ""


def top_list(db, page, days):
    """The whole ranking, for a page without a filter."""
    total = db.execute("SELECT count(*) FROM cves").fetchone()[0]
    ids = [r[0] for r in db.execute("SELECT id FROM cves ORDER BY score DESC LIMIT ? OFFSET ?", (PER_PAGE, (page - 1) * PER_PAGE))]
    rows = rows_by_id(db, ids, days)
    return [rows[i] for i in ids], total


def change_label(item):
    return "New" if item["new"] else f"Up {item['rise']:.0f} points" if item["rise"] >= BIG_RISE else ""


def controls(params, q, window, filters):
    """The search box, the filters and the link to the feed."""
    hidden = "".join(f'<input type="hidden" name="{k}" value="{e(v)}">' for k, v in
                     (("time", params.get("time") if window == params.get("time") else ""), ("show", ",".join(filters))) if v)
    windows = "".join(f'<a href="{e(list_url(q, k, filters))}"{" class=on aria-current=true" if k == window else ""}>{t}</a>' for k, t in WINDOWS.items())
    shows = "".join(f'<a href="{e(list_url(q, window, [x for x in filters if x != f] if f in filters else filters + [f]))}"'
                    f'{" class=on aria-current=true" if f in filters else ""}>{t}</a>' for f, t in FILTERS.items())
    changed = CHANGED in filters
    switch = (f'<a class="switch{" on" if changed else ""}" href="{e(list_url(q, None, [f for f in filters if f != CHANGED] if changed else filters + [CHANGED]))}">'
              f'<i aria-hidden="true"></i>What\'s changed since yesterday: {"on" if changed else "off"}</a>')
    feed = feed_for(q, filters)
    follow = (f'<a href="{e(feed)}">Follow this search by RSS</a>. Copy the link into a feed reader to hear about new matches.' if feed
              else "Search for a product to get an RSS feed of its new vulnerabilities.")
    return f"""<form class="search" action="/" role="search"><input type="search" name="q" value="{e(q)}" maxlength="100" placeholder="Product, vendor or CVE number" aria-label="Search vulnerabilities">{hidden}<button>Search</button></form>
<div class="filters"><div class="group"><span>Active in</span>{windows}</div><div class="group"><span>Only show</span>{shows}</div>{switch}</div>
<p class="follow">{follow}</p>"""


def feed_for(q, filters):
    return feed_url(q, filters) if q or set(filters) - {CHANGED} else ""


def list_page(site, db, params):
    cfg = settings(db)
    page = min(MAX_PAGE, max(1, int(params["page"]))) if re.fullmatch(r"\d{1,6}", params.get("page", "")) else 1
    q, filters, window, labels, tracked = "", [], "all", {}, None
    if site.filter:
        q, filters = read_search(params)
        if CVE_RE.fullmatch(q) and db.execute("SELECT 1 FROM cves WHERE id=?", (q.upper(),)).fetchone():
            return redirect("/cve/" + q.upper())
        window = params.get("time") if params.get("time") in WINDOWS else default_window(q, filters)
        found = site.filter.ask("search", q=q, time=window, show=filters, limit=PER_PAGE, offset=(page - 1) * PER_PAGE)
        by_id, total = rows_by_id(db, [i["id"] for i in found["items"]], news_days(cfg)), found["total"]
        rows = [by_id[i["id"]] for i in found["items"] if i["id"] in by_id]
        labels, tracked = {i["id"]: change_label(i) for i in found["items"]}, found.get("rises_since")
    else:
        rows, total = top_list(db, page, news_days(cfg))
    changed = CHANGED in filters
    tag = lambda r: f'<b class="tag">{labels[r["id"]]}</b> ' if changed and labels.get(r["id"]) else ""
    items = "".join(f"""<li><span class="rk">{n:,}</span><span class="sc num">{r['score'] or 0:.0f}</span>
<span><a class="ti" href="/cve/{e(r['id'])}">{e(name_of(r))}</a><span class="why">{tag(r)}{e(why(r))}</span></span>{bar(r)}</li>""" for n, r in enumerate(rows, (page - 1) * PER_PAGE + 1))
    if items:
        items = f'<ol class="list">{items}</ol>'
    elif not site.filter:
        items = '<div class="empty"><p>There are no vulnerabilities here.</p><p><a href="/">Start over</a></p></div>'
    else:
        wider = f' <a href="{e(list_url(q, "all", filters))}">Look at all time instead</a>.' if window != "all" else ""
        items = f'<div class="empty"><p>{"Nothing here has changed since yesterday. Switch that off to see every match." if changed else "Nothing matches. Try fewer words or remove a filter."}{wider}</p><p><a href="/">Start over</a></p></div>'
    count = f"more than {COUNT_CAP:,} vulnerabilities" if total > COUNT_CAP else plural(total, "vulnerability", "vulnerabilities")
    first = (page - 1) * PER_PAGE
    shown = f"{first + 1:,} to {first + len(rows):,} of {count}" if rows else count
    at = state(db, "scored_at")
    links = (f'<a rel="prev" href="{e(list_url(q, window if site.filter else None, filters, page - 1))}">Previous page</a>' if page > 1 else "<span></span>") + \
            (f'<a rel="next" href="{e(list_url(q, window if site.filter else None, filters, page + 1))}">Next page</a>' if total > first + PER_PAGE and page < MAX_PAGE else "")
    legend = "".join(f'<span><i class="{c}"></i>{t}</span>' for c, _, t in PARTS)
    heading = f"Results for “{e(q)}”" if q else "What's changed since yesterday" if changed else "What to look at first"
    note = f" We started tracking score changes {ago(tracked)}, so earlier jumps aren't shown." if tracked and now() - parse_time(tracked) < dt.timedelta(days=1) else ""
    about = (f"CVEs published in the last 24 hours, and older ones whose score rose by {BIG_RISE} points or more.{note}" if changed
             else "Every published CVE, scored out of 100. Severity counts most, then use in real attacks, the product's number of users, and publicity." if explained(cfg)
             else "Every CVE in the data, highest score first.")
    how = ' <a href="/how-we-rank">See how it works</a>.' if explained(cfg) else ""
    body = f"""<h1>{heading}</h1>
<p class="lead">{about}{how}</p>
{stale_warning(db, cfg)}
{controls(params, q, window, filters) if site.filter else ""}
<div class="meta"><span>{shown}{'. Scores updated ' + ago(at) if at else ''}</span><span class="legend">{legend}</span></div>
{items}<nav class="pages" aria-label="Pages">{links}</nav>"""
    return ok(layout(f"{q} - {SITE}" if q else SITE, body, "/", "Published CVEs ranked by severity, use in attacks, number of users, and publicity. Updated every 20 minutes.",
                     noindex=bool(q or filters or page > 1), feed=feed_for(q, filters) if site.filter else ""))


def explained(cfg):
    """Whether the data says how it was scored, in the form that "How we rank" can explain."""
    return all(k in cfg for k in ("weights", "usage", "publicity", "unscored_severity"))


def cve_page(site, db, cve):
    cfg = settings(db)
    r = db.execute(ROW + "c.id=?", (since(news_days(cfg)), cve)).fetchone()
    if not r:
        return missing(f"{cve} isn't in our data. It may be reserved, rejected or not published yet.", f"https://www.cve.org/CVERecord?id={cve}")
    cols = r.keys()
    title, vendor, product = name_of(r, short=False), known(r["vendor"]), known(r["product"])
    by = "the organization that reported it" if r["cvss_by"] == "CNA" else "CISA" if r["cvss_by"] == "CISA-ADP" else r["cvss_by"]
    severity = ("No rating published yet." + (f" Counted as {cfg['unscored_severity']:.1f} for now." if explained(cfg) else "") if r["cvss"] is None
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
    window = news_days(cfg)
    publicity = plural(r["stories"], "story or advisory", "stories and advisories") + f" in the last {window} days." if r["stories"] else f"No stories or advisories found in the last {window} days."
    texts = {"severity": severity, "usage": attacks, "prevalence": prevalence, "publicity": publicity}
    left_out = r["prevalence_pts"] is None
    limits = weights(cfg, left_out) if explained(cfg) else {}
    earned = lambda k: "Not counted" if k == "prevalence" and left_out else f"<strong>{points(r[k + '_pts'])}</strong>" + (f" of {points(limits[k])}" if limits else "")
    parts = "".join(f'<tr><th scope="row"><i class="{c}"></i>{t}</th><td>{e(texts[k])}</td><td>{earned(k)}</td></tr>'
                    for c, k, t in PARTS if not explained(cfg) or k in cfg["weights"])
    stories = db.execute("SELECT s.*, o.title source_title FROM news_cves n JOIN news s USING(source,key) LEFT JOIN sources o ON o.name=s.source WHERE n.cve=? ORDER BY s.published DESC LIMIT 20", (cve,)).fetchall()
    news = "".join(f"""<li><a href="{e(s['url'])}" rel="noopener nofollow">{e(s['title'] or s['url'])}</a><small>{e(s['source_title'] or s['source'])}, {day(s['published'])}{', ' + plural(s['votes'], 'vote') if s['votes'] else ''}</small></li>"""
                   for s in stories if s["url"].startswith("https://"))
    action = ""
    if r["kev_added"] and r["kev_action"]:
        due = f" US federal agencies had to do this by {day(r['kev_due'])}." if r["kev_due"] and r["kev_due"] < since(0) else f" US federal agencies must do this by {day(r['kev_due'])}." if r["kev_due"] else ""
        action = f'<h2>What CISA says to do</h2><p class="prose">{e(r["kev_action"])}{due}</p>'
    facts = "".join(f"<dt>{t}</dt><dd>{e(v)}</dd>" for t, v in (("Vendor", vendor), ("Product", product), ("Published", day(r["published"])), ("Record updated", day(r["updated"]))) if v)
    rank = site.data.rank(db, r["score"])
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


def rules_page(site, db, _):
    cfg = settings(db)
    if not explained(cfg):
        return message("404 Not Found", "How we rank", "This data doesn't say how it was scored.")
    w, u, p = weights(cfg), cfg["usage"], cfg["publicity"]
    shares = [(c, w[k], t) for c, k, t in PARTS if k in w]
    x, rects = 0, ""
    for c, v, _t in shares:
        rects += f'<rect class="f-{c}" x="{x:.2f}" width="{v:.2f}" height="10"/>'
        x += v
    offsets, cycle = cfg.get("minute_offsets", {}), cfg.get("cycle_minutes", 20)
    link = lambda r: f'<a href="{e(r["url"])}" rel="noopener">{e(r["title"] or r["name"])}</a>' if (r["url"] or "").startswith("https://") else e(r["title"] or r["name"])
    minutes = lambda k: ", ".join(f":{m:02d}" for m in range(offsets[k] % cycle, 60, cycle)) if k in offsets else ""
    sources = "".join(f"<tr><td>{link(r)}</td><td>{e(r['used_for'] or '')}</td><td>{minutes(r['name'])}</td><td>{ago(r['last_ok']) if r['last_ok'] else 'not yet'}</td></tr>"
                      for r in db.execute("SELECT * FROM sources ORDER BY rowid"))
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
    about_filter = f"""<h2>What the list shows first</h2>
<p>The front page shows CVEs that were active in the last 30 days: newly published, newly added to CISA's list, or in the news. Without that limit, old CVEs with top ratings would fill the first pages. Choose "All time" to see them. Searches cover all time unless you narrow them.</p>
<h2>What's changed since yesterday</h2>
<p>Switch this on above the ranking to see only CVEs published in the last 24 hours, and older ones whose score rose by {BIG_RISE} points or more in that time. A score can rise when a rating arrives, attacks are confirmed or an advisory comes out. If we change how we score, tracking starts again, so our own changes don't look like news.</p>""" if site.filter else ""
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
{about_filter}
<h2>What the score can't tell you</h2>
<p>It doesn't know what you run. A lower-ranked flaw in a system you expose to the internet can matter more than the top of this list. The data also has gaps: ratings can arrive late, and attacks can go unreported.</p></div>
<h2>Where the data comes from</h2><p class="prose">Sources take turns, so they never all update at once. Scores are recalculated after each one.</p>
<div class="scroll"><table class="src"><thead><tr><th>Source</th><th>Used for</th><th>Checked each hour at</th><th>Last updated</th></tr></thead><tbody>{sources}</tbody></table></div>"""
    return ok(layout(f"How we rank - {SITE}", body, "/how-we-rank", "How the vulnerability score is calculated and where the data comes from."))


def ok(html, status="200 OK"):
    return status, [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", f"public, max-age={CACHE_SECONDS}")], html.encode()


def redirect(url):
    return "302 Found", [("Location", url), ("Cache-Control", "no-store")], b""


def message(status, heading, text, extra=""):
    s, headers, body = ok(layout(heading, f"<h1>{heading}</h1><p class=lead>{e(text)}</p>{extra}<p><a href='/'>Go to the ranking</a></p>", noindex=True), status)
    return s, [headers[0], ("Cache-Control", "no-store")], body


def missing(text="That page doesn't exist.", record=None):
    return message("404 Not Found", "Not found", text, f'<p><a href="{e(record)}" rel="noopener">Check the official record</a></p>' if record else "")
TYPES = {".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8"}
STATIC = {f.name: f.read_bytes() for f in (HERE / "static").iterdir() if f.suffix in TYPES}
STYLE_VERSION = hashlib.sha256(STATIC["style.css"]).hexdigest()[:10]

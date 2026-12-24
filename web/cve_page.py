"""The page about one CVE: what it is, and why it has its score."""
import json, re

from data import ROW, news_days, settings
from layout import PARTS, bar, layout, missing, ok
from text import day, e, explained, known, max_points, name_of, no_data_share, percent, plural, points, rating_word, since

MOST_STORIES = 20
MOST_VERSIONS = 10  # the versions of a product, and
MOST_PRODUCTS = 10  # the products, that are shown before the visitor asks for the rest


# ---------- one sentence or two about each part of the score ----------

def about_severity(r, cfg):
    if r["cvss"] is None:
        return "No rating published yet." + (f" Counted as {cfg['unscored_severity']:.1f} for now." if explained(cfg) else "")
    version = f" {r['cvss_version']}" if r["cvss_version"] else ""
    by = {"CNA": "the organization that reported it", "CISA-ADP": "CISA"}.get(r["cvss_by"], r["cvss_by"])
    return f"CVSS{version} rating of {r['cvss']:.1f} out of 10 ({rating_word(r['cvss'])})" + (f", set by {by}." if by else ".")


def about_attacks(r, cfg):
    if r["epss"] is None and r["exploitation"] is None and not r["kev_added"] and not r["exploit"]:
        return "We have no data on attacks yet, " + ("so it gets a middle score for now." if no_data_share(cfg) else "so it earns no points here.")
    if r["kev_added"]:
        text = f"CISA has confirmed attacks and listed it on {day(r['kev_added'])}."
        if (r["kev_ransomware"] or "").lower() == "known":
            text += " It has been used in ransomware attacks."
    else:
        text = {"active": "CISA has confirmed attacks.", "poc": "Exploit code is public.",
                "none": "CISA found no sign of attacks when it checked."}.get(r["exploitation"], "CISA hasn't assessed this one.")
    if r["exploit"]:
        text += " Metasploit, a widely used testing tool, has a ready-made exploit."
    if r["automatable"] == "yes":
        text += " Attacks can be automated."
    if r["epss"] is None:
        return text + " No EPSS score yet."
    text += f" EPSS puts the chance of attack in the next 30 days at {percent(r['epss'])}"
    return text + (f", higher than {int(r['epss_percentile'] * 100)}% of CVEs." if r["epss_percentile"] is not None else ".")


def about_users(r):
    if not r["prevalence_note"]:
        return "We have no data on how many people use this product, so this part is left out and the others count for more."
    # The collector marks its own guesses this way. Say plainly that they are guesses.
    note = re.sub(r"^Estimated to be (.*)$", r"We estimate this product is \1. This is our own estimate, not a count.", r["prevalence_note"])
    return note.rstrip(".") + "."


def about_publicity(r, days):
    if not r["stories"]:
        return f"No stories or advisories found in the last {days} days."
    return plural(r["stories"], "story or advisory", "stories and advisories") + f" in the last {days} days."


# ---------- parts of the page ----------

def score_table(r, cfg):
    """One line for each part of the score, with the points it earned."""
    texts = {"severity": about_severity(r, cfg), "usage": about_attacks(r, cfg),
             "prevalence": about_users(r), "publicity": about_publicity(r, news_days(cfg))}
    no_users = r["prevalence_pts"] is None
    most = max_points(cfg, no_users) if explained(cfg) else {}
    lines = ""
    for css, part, name in PARTS:
        if explained(cfg) and part not in cfg["weights"]:
            continue
        if part == "prevalence" and no_users:
            earned = "Not counted"
        else:
            earned = f"<strong>{points(r[part + '_pts'])}</strong>" + (f" of {points(most[part])}" if most else "")
        lines += f'<tr><th scope="row"><i class="{css}"></i>{name}</th><td>{e(texts[part])}</td><td>{earned}</td></tr>'
    return f'<table class="parts"><tbody>{lines}</tbody></table>'


def what_to_do(r):
    if not (r["kev_added"] and r["kev_action"]):
        return ""
    due = ""
    if r["kev_due"]:
        due = f" US federal agencies {'had to' if r['kev_due'] < since(0) else 'must'} do this by {day(r['kev_due'])}."
    return f'<h2>What CISA says to do</h2><p class="prose">{e(r["kev_action"])}{due}</p>'


def version_list(versions):
    """Versions, one on each line. The rest of a long list opens with a click, which needs no JavaScript."""
    lines = [f"<span>{e(v)}</span>" for v in versions]
    more = len(lines) - MOST_VERSIONS
    rest = f'<details><summary>{more:,} more</summary>{"".join(lines[MOST_VERSIONS:])}</details>' if more > 0 else ""
    return "".join(lines[:MOST_VERSIONS]) + rest


def product_row(p):
    """One line of the table of affected versions."""
    name = " ".join(dict.fromkeys(filter(None, (p["product"] or p["vendor"], p["package"])))) or "Not named"
    affected, unaffected = json.loads(p["versions"]), json.loads(p["unaffected"])
    if p["others"] == "affected":
        affected.append("any version not listed" if affected or unaffected else "all versions")
    elif p["others"] == "unaffected" and affected:
        unaffected.append("any version not listed")
    return (f'<tr><th scope="row">{e(name)}</th><td>{version_list(affected) or "None listed"}</td>'
            f'<td>{version_list(unaffected) or "None listed"}</td></tr>')


def affected_versions(db, r):
    """The table of affected products and versions, or a sentence if the record doesn't give any."""
    if r["versions"] is None:
        return ""  # the collector hasn't read them yet
    rows = [product_row(p) for p in db.execute("SELECT * FROM affected WHERE cve=? ORDER BY n", (r["id"],))]
    if not rows:
        return ('<h2>Affected versions</h2><p class="prose">The CVE record doesn\'t list affected versions. '
                "The description may mention them.</p>")
    table = lambda lines: ('<div class="scroll"><table class="src versions"><thead><tr><th scope="col">Product</th><th scope="col">Affected</th>'
                           f'<th scope="col">Not affected</th></tr></thead><tbody>{"".join(lines)}</tbody></table></div>')
    more = len(rows) - MOST_PRODUCTS
    rest = f'<details><summary>{plural(more, "more product")}</summary>{table(rows[MOST_PRODUCTS:])}</details>' if more > 0 else ""
    return f"<h2>Affected versions</h2>{table(rows[:MOST_PRODUCTS])}{rest}"


def in_the_news(db, cve):
    stories = db.execute("""SELECT s.*, o.title source_title FROM news_cves n JOIN news s USING(source,key)
        LEFT JOIN sources o ON o.name=s.source WHERE n.cve=? ORDER BY s.published DESC LIMIT ?""", (cve, MOST_STORIES))
    items = ""
    for s in stories:
        if not (s["url"] or "").startswith("https://"):  # never link to something like javascript:
            continue
        votes = ", " + plural(s["votes"], "vote") if s["votes"] else ""
        items += (f'<li><a href="{e(s["url"])}" rel="noopener nofollow">{e(s["title"] or s["url"])}</a>'
                  f'<small>{e(s["source_title"] or s["source"])}, {day(s["published"])}{votes}</small></li>')
    return f'<h2>In the news</h2><ul class="stories">{items}</ul>' if items else ""


# ---------- the page ----------

def cve_page(site, db, cve):
    """cve is a number in capitals, already checked by app.py."""
    cfg = settings(db)
    record = f"https://www.cve.org/CVERecord?id={cve}"
    r = db.execute(ROW + "c.id=?", (since(news_days(cfg)), cve)).fetchone()
    if not r:
        return missing(f"{cve} isn't in our data. It may be reserved, rejected or not published yet.", record)
    title = name_of(r, short=False)
    details = {"Vendor": known(r["vendor"]), "Product": known(r["product"]),
               "Published": day(r["published"]), "Record updated": day(r["updated"])}
    facts = "".join(f"<dt>{name}</dt><dd>{e(value)}</dd>" for name, value in details.items() if value)
    exploit = ""
    if (r["exploit_url"] or "").startswith("https://"):
        exploit = f'\n<li><a href="{e(r["exploit_url"])}" rel="noopener nofollow">Metasploit module</a></li>'
    rank = site.data.rank(db, r["score"]) or 0
    body = f"""<p class="back"><a href="/">All vulnerabilities</a></p>
<div class="hero"><div><p class="id">{e(cve)}</p><h1>{e(title)}</h1></div>
<div class="total"><span class="num">{r['score'] or 0:.0f}</span> out of 100{bar(r)}<p>Ranked {rank:,} of all CVEs. Equal scores share a rank.</p></div></div>
<div class="cols"><div><h2>Why it has this score</h2>{score_table(r, cfg)}{what_to_do(r)}{affected_versions(db, r)}
<h2>Description</h2><p class="text">{e(r['description'] or 'The record has no English description.')}</p>
{in_the_news(db, cve)}</div>
<aside><h2>Details</h2><dl class="facts">{facts}</dl><h2>Look it up</h2><ul class="links">
<li><a href="{e(record)}" rel="noopener">Official CVE record</a></li>
<li><a href="https://nvd.nist.gov/vuln/detail/{e(cve)}" rel="noopener">US National Vulnerability Database</a></li>{exploit}
</ul></aside></div>"""
    return ok(layout(f"{cve}: {title}", body, description=" ".join((r["description"] or title).split())))

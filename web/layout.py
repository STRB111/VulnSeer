"""What every page shares: the frame around it, the score bar, simple messages and the static files."""
import hashlib
from pathlib import Path

from text import e

CACHE_SECONDS = 60  # how long browsers and app.py may keep a page
SITE = "VulnSeer"
# The parts of a score, in the order they are shown: CSS class, name in the data file, name for people
PARTS = [("sev", "severity", "Severity"), ("use", "usage", "Use in attacks"),
         ("prev", "prevalence", "Number of users"), ("pub", "publicity", "Publicity")]
TYPES = {".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8"}
STATIC = {f.name: f.read_bytes() for f in (Path(__file__).parent / "static").iterdir() if f.suffix in TYPES}
STYLE_VERSION = hashlib.sha256(STATIC["style.css"]).hexdigest()[:10]  # browsers fetch the style again when it changes


def layout(title, body, here="", description="", noindex=False, feed=""):
    """The whole HTML document. here is the address of the menu item to highlight, and feed the page's RSS address."""
    extra = '<meta name="robots" content="noindex">' if noindex else ""
    if feed:
        extra += f'<link rel="alternate" type="application/rss+xml" title="{e(title)}" href="{e(feed)}">'
    menu = (("/", "Ranking"), ("/how-we-rank", "How we rank"))
    nav = "".join(f'<a href="{u}"{" aria-current=page" if u == here else ""}>{t}</a>' for u, t in menu)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title><meta name="description" content="{e(description[:300])}">{extra}
<link rel="icon" href="/static/icon.svg" type="image/svg+xml"><link rel="stylesheet" href="/static/style.css?v={STYLE_VERSION}"></head><body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="in"><a class="brand" href="/">{SITE}</a><nav aria-label="Main">{nav}</nav></div></header>
<main id="main" class="in">{body}</main>
<footer><div class="in"><p>Data from the CVE List, CISA, EPSS by FIRST, Metasploit, Hacker News, CERT-EU, the UK NCSC, WordPress.org, PyPI and Debian Popularity Contest. This site isn't affiliated with or endorsed by any of them.</p>
<p>CERT-EU advisory titles are used under <a href="https://creativecommons.org/licenses/by/4.0/" rel="noopener">CC BY 4.0</a>. Contains public sector information licensed under the <a href="https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/" rel="noopener">Open Government Licence v3.0</a>. Metasploit module names are © Rapid7, Inc., used under the <a href="/static/metasploit-license.txt">BSD 3-clause licence</a>.</p>
<p>Scores are a guide to what to look at first. Check the vendor's advisory before you act.</p></div></footer></body></html>"""


def score_bar(parts):
    """The coloured strip that shows what a score is made of. parts is a list of (CSS class, points)."""
    x, rects = 0, ""
    for css, width in parts:
        rects += f'<rect class="f-{css}" x="{x:.2f}" width="{width:.2f}" height="10"/>'
        x += width
    return rects


def bar(row):
    rects = score_bar([(css, row[part + "_pts"] or 0) for css, part, _ in PARTS])
    return f'<svg class="bar" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">{rects}</svg>'


# Every page is a tuple of (status, headers, body)

def ok(html, status="200 OK"):
    headers = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", f"public, max-age={CACHE_SECONDS}")]
    return status, headers, html.encode()


def redirect(url):
    return "302 Found", [("Location", url), ("Cache-Control", "no-store")], b""


def message(status, heading, text, extra="", retry=None):
    """A page that only says something, such as an error. It isn't cached. extra is HTML. retry is after how many seconds a
    program may try again."""
    html = layout(heading, f"<h1>{e(heading)}</h1><p class=lead>{e(text)}</p>{extra}<p><a href='/'>Go to the ranking</a></p>", noindex=True)
    again = [("Retry-After", str(retry))] if retry else []
    return status, [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), *again], html.encode()


def missing(text="That page doesn't exist.", record=None):
    """The "not found" page. record is the address of the official record, if there may be one."""
    link = f'<p><a href="{e(record)}" rel="noopener">Check the official record</a></p>' if record else ""
    return message("404 Not Found", "Not found", text, link)

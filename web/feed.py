"""The RSS feed for any search. It needs a filter."""
import email.utils, re

from data import news_days, rows_by_id, settings
from layout import SITE
from list_page import CHANGED, FILTERS, feed_url, list_url, read_search
from text import UTC, affects, e, name_of, parse_time, why

FEED_ITEMS = 200


def xml(s):
    """Escaped text without the control characters that XML doesn't allow."""
    return e(re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", str(s)))


def feed_item(base, row, kind, at):
    """One thing that happened to a CVE, or "" if its date makes no sense."""
    try:
        date = email.utils.format_datetime(parse_time(at).astimezone(UTC), usegmt=True)
    except ValueError:
        return ""
    lead = {"attacks": "Used in attacks: ", "news": "In the news: "}.get(kind, "")
    title = f"{lead}{row['id']}: {name_of(row)}"
    description = " ".join((row["description"] or "").split())[:1000]
    versions = f"{affects(row)}. " if affects(row) else ""
    text = f"Scored {row['score'] or 0:.0f} out of 100. {why(row)}. {versions}{description}"
    # The guid never changes, so a reader shows each event once even when the score moves.
    return f"""<item><title>{xml(title)}</title><link>{xml(base)}/cve/{xml(row['id'])}</link>
<guid isPermaLink="false">{xml(row['id'])}-{xml(kind)}</guid><pubDate>{date}</pubDate>
<description>{xml(text)}</description></item>
"""


def feed_page(site, db, arg):
    """arg is the start of full links, such as https://example.org, and the parameters from the address."""
    base, params = arg
    q, filters = read_search(params)
    filters = [f for f in filters if f != CHANGED]  # a feed only reports what is new anyway
    events = site.filter.ask("events", q=q, show=filters, limit=FEED_ITEMS)["items"]
    rows = rows_by_id(db, list({event["id"] for event in events}), news_days(settings(db)))
    items = "".join(feed_item(base, rows[event["id"]], event["kind"], event["at"]) for event in events if event["id"] in rows)
    about = " and ".join([f"“{q}”"] * bool(q) + [FILTERS[f].lower() for f in filters]) or "all vulnerabilities"
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>{xml(about[:1].upper() + about[1:])} - {xml(SITE)}</title>
<link>{xml(base + list_url(q, None, filters))}</link><description>{xml(f"New CVEs for {about}, and ones newly reported as used in attacks.")}</description>
<language>en</language><ttl>20</ttl><atom:link href="{xml(base + feed_url(q, filters))}" rel="self" type="application/rss+xml"/>
{items}</channel></rss>"""
    return "200 OK", [("Content-Type", "application/rss+xml; charset=utf-8"), ("Cache-Control", "public, max-age=600")], body.encode()

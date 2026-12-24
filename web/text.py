"""Small helpers that turn data into readable, safe text."""
import datetime as dt
from html import escape

UTC = dt.timezone.utc
e = lambda s: escape(str(s), quote=True)
now = lambda: dt.datetime.now(UTC)


def parse_time(s):
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def since(days):
    return (now() - dt.timedelta(days=days)).strftime("%Y-%m-%d")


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


def rating_word(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"

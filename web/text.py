"""Small helpers that turn data into readable, safe text."""
import datetime as dt
from html import escape

UTC = dt.timezone.utc


def e(s):
    """Text that is safe to put in HTML. The name is short because every value on every page goes through it."""
    return escape(str(s), quote=True)


def now():
    return dt.datetime.now(UTC)


def parse_time(s):
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def since(days):
    """The date some days ago, to compare with dates and times in the data file."""
    return (now() - dt.timedelta(days=days)).strftime("%Y-%m-%d")


def day(s):
    """A date for people, such as Dec 24, 2026."""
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
    if minutes < 48 * 60:
        return plural(minutes // 60, "hour") + " ago"
    return plural(minutes // (24 * 60), "day") + " ago"


def percent(p):
    return "under 1%" if p < .01 else "over 99%" if p > .99 else f"{p * 100:.0f}%"


def points(n):
    return f"{n or 0:.1f}".removesuffix(".0")


def known(s):
    """The text, or "" if it only says that nobody knows."""
    return "" if (s or "").strip().lower() in ("", "n/a", "unknown", "unspecified") else s.strip()


def name_of(row, short=True):
    """Older records have no title, so use CISA's name or the start of the description."""
    title = known(row["title"]) or known(row["kev_name"])
    text = title or " ".join((row["description"] or "").split())
    limit = 300 if title and not short else 120
    if len(text) > limit:
        text = text[:limit - 3].rsplit(" ", 1)[0] + "…"
    return text or row["id"]


def exploited(row):
    return bool(row["kev_added"]) or row["exploitation"] == "active"


def why(row):
    """The main reasons for a score, in one line."""
    out = [row["id"], "no severity rating yet" if row["cvss"] is None else f"severity {row['cvss']:.1f}"]
    if row["kev_added"]:
        out.append(f"used in attacks, on the CISA list since {day(row['kev_added'])}")
    elif row["exploitation"] == "active":
        out.append("used in attacks")
    elif row["exploit"]:
        out.append("ready-made exploit in Metasploit")
    elif row["exploitation"] == "poc":
        out.append("exploit code is public")
    if (row["epss"] or 0) >= .1 and not exploited(row):
        out.append(f"{percent(row['epss'])} chance of attack within 30 days")
    if row["stories"]:
        out.append(plural(row["stories"], "recent story or advisory", "recent stories and advisories"))
    return ", ".join(out)


def affects(row):
    """The affected versions in one line, for lists and feeds."""
    if row["versions"] is None:
        return ""  # the collector hasn't read them yet
    return f"Affects {row['versions']}" if row["versions"] else "Affected versions not given"


def rating_word(score):
    """The official CVSS word for a rating."""
    return next((word for word, least in (("critical", 9), ("high", 7), ("medium", 4), ("low", 0.1)) if score >= least), "none")


def explained(cfg):
    """Whether the data says how it was scored, in the form that "How we rank" can explain."""
    needed = {"weights": ("severity", "usage", "publicity"), "usage": ("confirmed_attacks", "public_exploit", "epss_factor"),
              "publicity": ("half_life_days", "window_days")}
    return "unscored_severity" in cfg and all(name in cfg.get(group, {}) for group, names in needed.items() for name in names)


def no_data_share(cfg):
    """The share of the points for use in attacks that a CVE gets when nothing is known. The default is the collector's."""
    return cfg.get("no_data_share", 0.5)


def max_points(cfg, no_users=False):
    """The most points each part can earn. Without data on the number of users, the other parts make up the 100."""
    used = {k: v for k, v in cfg["weights"].items() if not (no_users and k == "prevalence")}
    return {k: v * 100 / sum(used.values()) for k, v in used.items()}

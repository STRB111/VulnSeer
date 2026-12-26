"""Everything the data file says about one CVE, and why it has its score. Doesn't need the search index."""
import datetime as dt, json, re, sqlite3, textwrap
from contextlib import closing
from pathlib import Path

from details import affected, title_of
from index import FORMAT, news_days, read_only, state

WIDTH = 100  # of the printed text, in characters
# The parts of a score, in the order they are shown
PARTS = {"severity": "Severity", "usage": "Use in attacks", "prevalence": "Number of users", "publicity": "Publicity"}
# The columns to give, which are described in format/schema.sql
COLUMNS = ("id", "title", "description", "vendor", "product", "published", "updated", "score", "cvss", "cvss_version",
           "cvss_by", "exploitation", "automatable", "severity_pts", "usage_pts", "prevalence_pts", "publicity_pts",
           "prevalence_note", "versions")
MORE = {"kev": ("name", "added", "due", "ransomware", "action"), "metasploit": ("name", "url"),
        "epss": ("probability", "percentile")}  # tables with at most one row for a CVE


# ---------- collecting the facts ----------

def about(data, cve):
    """The facts about a CVE as a dictionary. Raises LookupError if the CVE isn't in the data."""
    cve = cve.strip().upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve):
        raise ValueError(f"{cve} isn't a CVE number, such as CVE-2021-44228")
    if not Path(data).is_file():
        raise FileNotFoundError(f"there is no data file at {data}")
    with closing(sqlite3.connect(read_only(data), uri=True)) as db:
        db.execute("BEGIN")  # so that everything is from the same moment, even if the collector is writing
        about_data = state(db)
        if about_data.get("format") != FORMAT:
            raise ValueError(f"the data file has format {about_data.get('format')}, but this filter reads format {FORMAT}")
        row = one(db, "cves", COLUMNS, cve)
        if not row:
            raise LookupError(f"{cve} isn't in the data. It may be reserved, rejected or not published yet")
        for table, columns in MORE.items():
            row[table] = one(db, table, columns, cve)
        row["title"] = title_of(row["title"], (row["kev"] or {}).get("name"), row["description"])
        row["description"], row["versions"] = row["description"] or "", row["versions"] or ""
        row["affected"] = affected(db, cve)
        row["rank"] = db.execute("SELECT count(*)+1 FROM cves WHERE score>?", (row["score"] or 0,)).fetchone()[0]
        columns = ("source", "source_title", "title", "url", "votes", "published")
        row["news"] = [dict(zip(columns, story)) for story in db.execute("""
            SELECT s.source, coalesce(o.title,s.source), s.title, s.url, s.votes, s.published
            FROM news_cves n JOIN news s USING(source,key) LEFT JOIN sources o ON o.name=s.source
            WHERE n.cve=? ORDER BY s.published DESC""", (cve,))]
        row["why"] = why(row, about_data.get("settings"))
        row["scored_at"] = about_data.get("scored_at")
        return row


def one(db, table, columns, cve):
    """The row about a CVE as a dictionary, or None. The table can be missing, because metasploit is optional."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
        return None
    row = db.execute(f"SELECT {','.join(columns)} FROM {table} WHERE id=?", (cve,)).fetchone()
    return dict(zip(columns, row)) if row else None


# ---------- why it has its score ----------

def why(row, settings):
    """For each part of the score, the most points it can earn (None if unknown or left out) and the reason in words."""
    most = most_points(settings, row["prevalence_pts"] is None)
    reasons = {"severity": severity(row), "usage": usage(row), "prevalence": prevalence(row),
               "publicity": publicity(row, news_days(settings))}
    return {part: {"most": most.get(part), "reason": reasons[part]} for part in PARTS}


def most_points(settings, no_users):
    """The most points each part can earn. Without data on the number of users, the other parts make up the 100.

    Empty if the data file doesn't say, because its settings are optional and can have any shape.
    """
    try:
        weights = {part: float(json.loads(settings)["weights"][part]) for part in PARTS}
        if no_users:
            del weights["prevalence"]
        return {part: round(weight * 100 / sum(weights.values()), 2) for part, weight in weights.items()}
    except (TypeError, ValueError, LookupError, ArithmeticError):
        return {}


def severity(row):
    if row["cvss"] is None:
        return "No severity rating published yet" + (", so it gets a stand-in value for now." if row["severity_pts"] else ".")
    words = (("critical", 9), ("high", 7), ("medium", 4), ("low", 0.1), ("none", 0))
    word = next(word for word, least in words if row["cvss"] >= least)
    version = f" {row['cvss_version']}" if row["cvss_version"] else ""
    by = {"CNA": "the organization that reported it", "CISA-ADP": "CISA"}.get(row["cvss_by"], row["cvss_by"])
    return f"CVSS{version} rating of {row['cvss']:.1f} out of 10 ({word})" + (f", set by {by}." if by else ".")


def usage(row):
    kev, epss = row["kev"], row["epss"]
    if not (kev or epss or row["metasploit"] or row["exploitation"]):
        return "No data on attacks yet" + (", so it gets a stand-in value for now." if row["usage_pts"] else ".")
    if kev:
        said = ["Confirmed as used in attacks" + (f", on CISA's list since {kev['added'][:10]}." if kev["added"] else ".")]
        if (kev["ransomware"] or "").lower() == "known":
            said.append("Used in ransomware attacks.")
    else:
        said = [{"active": "Confirmed as used in attacks.", "poc": "Exploit code is public.",
                 "none": "CISA found no sign of attacks when it checked."}.get(row["exploitation"], "Not assessed by CISA.")]
    if row["metasploit"]:
        said.append("Metasploit has a ready-made exploit.")
    if row["automatable"] == "yes":
        said.append("Attacks can be automated.")
    if not epss or epss["probability"] is None:
        said.append("No EPSS score yet.")
    else:
        percent = min(99.9, epss["probability"] * 100)  # no chance is quite certain, so never round up to 100
        chance = f"EPSS puts the chance of attack in the next 30 days at {percent:.1f}%"
        higher = f", higher than {min(99, int(epss['percentile'] * 100))}% of CVEs" if epss["percentile"] is not None else ""
        said.append(f"{chance}{higher}.")
    return " ".join(said)


def prevalence(row):
    if row["prevalence_pts"] is None:
        return "No data on how many people use it, so this part is left out and the others count for more."
    # The collector's own guesses start with "Estimated"
    return (row["prevalence_note"] or "The data doesn't say where this comes from").rstrip(".") + "."


def publicity(row, days):
    start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    recent = sum((story["published"] or "") >= start for story in row["news"])
    return f"{recent or 'No'} {'story or advisory' if recent == 1 else 'stories or advisories'} in the last {days:g} days."


# ---------- printing them ----------

def printable(text):
    """Text on one line, without terminal control codes."""
    return "".join(c for c in " ".join(str(text or "").split()) if c.isprintable())


def wrap(text, first="  ", rest="  "):
    """Text as lines of up to WIDTH characters. Links and version numbers stay in one piece."""
    return textwrap.fill(printable(text), WIDTH, initial_indent=first, subsequent_indent=rest,
                         break_long_words=False, break_on_hyphens=False)


def as_text(row):
    """The facts for people to read. row comes from about."""
    text = [wrap(f"{row['id']}  {row['title']}", ""),
            f"  Score {row['score'] or 0:.1f} out of 100, ranked {row['rank']:,}", "", "Why it has this score"]
    for part, name in PARTS.items():
        points, most = row[f"{part}_pts"], row["why"][part]["most"]
        earned = "not counted" if points is None else f"{points:.1f}" + (f" of {most:.1f}" if most else "")
        text.append(wrap(row["why"][part]["reason"], f"  {name:<15}  {earned:<12}  ", " " * 33))

    kev = row["kev"]
    if kev and kev["action"]:
        text += ["", "What CISA says to do", wrap(kev["action"])]
        if kev["due"]:
            text.append(f"  Due date for US federal agencies: {printable(kev['due'][:10])}")

    text += ["", "Affected versions"]
    for product in row["affected"]:
        text += product_lines(product)
    if not row["affected"]:
        text.append("  The CVE record doesn't list any. The description may mention them.")

    text += ["", "Description"]
    text += [wrap(line) for line in row["description"].splitlines() if line.strip()] or ["  None"]

    if row["news"]:
        text += ["", "In the news"]
        for story in row["news"]:
            votes = f", votes: {story['votes']}" if story["votes"] else ""
            text += [wrap(f"{(story['published'] or '')[:10]}  {story['title']} ({story['source_title']}{votes})"),
                     wrap(story["url"], "    ")]

    details = {"Vendor": row["vendor"], "Product": row["product"], "Published": (row["published"] or "")[:10],
               "Updated": (row["updated"] or "")[:10], "CVE record": f"https://www.cve.org/CVERecord?id={row['id']}",
               "Metasploit": (row["metasploit"] or {}).get("url")}
    text += ["", "Details"] + [wrap(value, f"  {name:<11} ", " " * 14) for name, value in details.items()
                              if value and value.lower() != "n/a"]
    return "\n".join(text)


def product_lines(product):
    """The lines about one affected product."""
    names = dict.fromkeys(filter(None, (product["product"] or product["vendor"], product["package"])))
    bad, good = list(product["versions"]), list(product["unaffected"])
    if product["others"] == "affected":
        bad.append("any version not listed" if bad or good else "all versions")
    elif product["others"] == "unaffected" and bad:
        good.append("any version not listed")
    lines = [wrap(" ".join(names) or "Product not named")]
    lines.append(wrap("; ".join(bad) or "none listed", "    Affected:     ", " " * 18))
    if good:
        lines.append(wrap("; ".join(good), "    Not affected: ", " " * 18))
    return lines

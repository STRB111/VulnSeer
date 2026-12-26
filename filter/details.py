"""What the data file says about the CVEs in an answer. The index has only what searches need, so this isn't in it."""
import json, sqlite3
from contextlib import closing

from index import read_only

TITLE_LENGTH = 120  # where to cut a description that stands in for a title


def title_of(title, kev_name, description):
    """The title. Older records have none, so then it's CISA's name or the start of the description."""
    if title or kev_name:
        return title or kev_name
    text = " ".join((description or "").split())
    return text if len(text) <= TITLE_LENGTH else text[:TITLE_LENGTH - 1].rsplit(" ", 1)[0] + "…"


def affected(db, cve):
    """Every product that the CVE affects, and in which versions."""
    return [{"vendor": vendor, "product": product, "package": package, "versions": json.loads(versions),
             "unaffected": json.loads(unaffected), "others": others}
            for vendor, product, package, versions, unaffected, others in db.execute("""SELECT vendor, product,
                package, versions, unaffected, others FROM affected WHERE cve=? ORDER BY n""", (cve,))]


def add_versions(found, data):
    """Add the affected versions to each item of an answer, as one short line."""
    with closing(sqlite3.connect(read_only(data), uri=True)) as db:
        for item in found["items"]:
            # The collector may have removed a CVE since the index was made
            row = db.execute("SELECT versions FROM cves WHERE id=?", (item["id"],)).fetchone()
            item["versions"] = row and row[0] or ""
    return found


def add_details(found, data):
    """Add what is needed to judge each item of an answer without a webpage: the score, title, description and
    affected versions, both as one short line and in full."""
    with closing(sqlite3.connect(read_only(data), uri=True)) as db:
        for item in found["items"]:
            # The collector may have removed a CVE since the index was made
            score, title, kev_name, description, versions = db.execute("""SELECT c.score, c.title, k.name, c.description,
                c.versions FROM cves c LEFT JOIN kev k ON k.id=c.id WHERE c.id=?""",
                (item["id"],)).fetchone() or (None,) * 5
            item.update(score=score, title=title_of(title, kev_name, description), description=description or "",
                        versions=versions or "", affected=affected(db, item["id"]))
    return found

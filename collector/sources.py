"""Downloads each free public source into the database. Nothing here works out scores.

Every source has one update function that takes the database and the settings, and returns a short note for the status
command. It raises an exception when something goes wrong; collector.py records that and tries again in the next cycle.
Each function saves in one transaction, or in steps that are safe to stop between, so a failure leaves the old data.
"""
import codecs
import datetime as dt
import email.utils
import functools
import gzip
import html
import json
import logging
import re
import shutil
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from database import UTC, get_state, iso, now, parse_time, set_state
from versions import clean, other_names, read_affected, summary, to_save

CVE_FILES = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
CVE_RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download/"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
METASPLOIT = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
METASPLOIT_PAGE = "https://github.com/rapid7/metasploit-framework/blob/master"  # a module's path comes after this
EPSS = "https://api.first.org/data/v1/epss"
HACKER_NEWS = "https://hn.algolia.com/api/v1/search_by_date"
WORDPRESS = "https://api.wordpress.org/plugins/info/1.2/"
POPCON = "https://popcon.debian.org/by_inst.gz"
PYPI = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
# Official advisories whose terms allow reuse: address, site, whether to always read the linked page for CVE numbers
FEEDS = {
    "cisa": ("https://www.cisa.gov/cybersecurity-advisories/all.xml", "https://www.cisa.gov/", False),
    "certeu": ("https://cert.europa.eu/publications/security-advisories-rss", "https://cert.europa.eu/", True),
    "ncsc": ("https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "https://www.ncsc.gov.uk/", False),
}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
CVE_FILE_RE = re.compile(r"/(CVE-\d{4}-\d+)\.json$")  # a CVE record inside the full download
CHUNK = 1 << 20         # bytes to copy at a time
SAVE_EVERY = 5000       # CVEs to save per transaction while loading the full download
MAX_PER_UPDATE = 6000   # changed CVEs to download in one update; the rest wait for the next one
DOWNLOADS_AT_ONCE = 8   # changed CVEs to download at the same time
QUICK_TRIES = 20        # try a changed CVE in every update until it has failed this often, and then only now and then
SLOW_RETRY_HOURS = 6    # how long to wait between those later tries
HN_DAYS = 14            # how far back to look for Hacker News stories, and to keep their votes current
WORDPRESS_PAGES = 40    # pages of 250 plugins, most popular first
MIN_KEV = 1000          # fewer entries than this means the download is incomplete
MIN_EXPLOITS = 1000     # the same, for CVEs with a Metasploit exploit
MIN_PACKAGES = 5000     # the same, for each list of install counts
PAUSE = 0.5             # seconds between requests to the same site, to be polite

log = logging.getLogger("collector")


# ---------- fetching ----------

def request(url, headers=None, timeout=60):
    """Open a URL. The caller has to unzip the answer if its Content-Encoding is gzip."""
    headers = {"User-Agent": "vulnerability-ranking-collector/1.0", "Accept-Encoding": "gzip", **(headers or {})}
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout)


def read_body(response, limit=100_000_000):
    """The unzipped body of a response. The limit is on the unzipped size, so a small download can't fill the memory."""
    zipped = response.headers.get("Content-Encoding") == "gzip"
    body = (gzip.GzipFile(fileobj=response) if zipped else response).read(limit + 1)
    if len(body) > limit:
        raise ValueError("response too large")
    return body


def fetch(url, limit=100_000_000):
    with request(url) as response:
        return read_body(response, limit)


def fetch_if_changed(db, url):
    """Return (body, etag), or (None, None) if the server says nothing changed. Save the etag once the body is saved."""
    old = get_state(db, "etag:" + url)
    try:
        with request(url, {"If-None-Match": old} if old else None) as response:
            return read_body(response), response.headers.get("ETag")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None, None
        raise


# ---------- CVE List ----------

def pypi_name(name):
    """PyPI treats Django_CRM, django.crm and django-crm as the same project."""
    return re.sub(r"[-_.]+", "-", name.lower())


def find_package(affected):
    """Which install counts apply to an affected product: (ecosystem, package), or (None, None) if none do."""
    collection = (affected.get("collectionURL") or "").lower()
    purl = (affected.get("packageURL") or "").lower()
    name = (affected.get("packageName") or "").strip().lower()
    if purl.startswith("pkg:pypi/"):
        name = re.split(r"[@?#]", purl.removeprefix("pkg:pypi/"))[0]
    if name and "wordpress.org/plugins" in collection:
        return "wordpress", name
    if name and (purl.startswith("pkg:pypi/") or "pypi.org" in collection or "pypi.python.org" in collection):
        return "pypi", pypi_name(name)
    # Debian's counts stand in for open source software in general. Red Hat often uses the same package names as Debian,
    # and a product with the same name as its vendor, such as curl by curl, is usually an open source project.
    vendor, product = ((affected.get(k) or "").strip().lower() for k in ("vendor", "product"))
    if name and vendor == "red hat":
        return "debian", name
    if product and re.sub(r"( project|[-_]project)$", "", vendor) == product:
        return "debian", product
    return None, None


def main_product(boxes):
    """The affected product that stands for the CVE: the first one that its reporter lists.

    Many records only say "n/a" there. Then the vendor and product that someone added later are used, mostly CISA's.
    Those are written like d-link and dir-816_firmware.
    """
    product = (boxes[0].get("affected") or [{}])[0]
    if clean(product.get("vendor")):
        return product
    for box in boxes[1:]:
        for other in box.get("affected") or []:
            names = {key: clean(other.get(key)).replace("_", " ").replace("\\", "") for key in ("vendor", "product")}
            if names["vendor"]:
                own = clean(product.get("product"))
                return {**product, "vendor": names["vendor"], "product": own or names["product"]}
    return product


def best_rating(metrics):
    """The rating with the newest CVSS version in a list of metrics, as (score, version), or None."""
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
        for metric in metrics:
            value = metric[key].get("baseScore") if isinstance(metric.get(key), dict) else None
            if isinstance(value, (int, float)) and 0 <= value <= 10:
                return float(value), key.removeprefix("cvssV").replace("_", ".")
    return None


def plain_title(text):
    """A title with codes such as &amp; and &#8211; as the characters they stand for. Codes without a semicolon stay as they
    are, because "?a=1&copy=2" isn't meant as one."""
    return re.sub(r"&(?:#\d+|#x[0-9a-f]+|[a-z][a-z0-9]*);", lambda code: html.unescape(code[0]), text, flags=re.I)


def parse_cve(rec):
    """Turn a CVE record into a row for save_cves, or None if the CVE isn't published (it was rejected or reserved).

    The last two values aren't for the cves table: the list of affected products, for the affected table, and other names
    to find the CVE by, for the table other_names.
    """
    meta = rec["cveMetadata"]
    if meta.get("state") != "PUBLISHED":
        return None
    # "cna" is what the organization that reported the CVE wrote. "adp" is what others, mostly CISA, added later.
    cna = rec["containers"]["cna"]
    boxes = [cna, *rec["containers"].get("adp", [])]
    cvss = version = by = None
    ssvc = {}  # CISA's answers about the CVE, such as {"Exploitation": "poc", "Automatable": "no"}
    for box in boxes:
        metrics = box.get("metrics", [])
        rating = best_rating(metrics)
        if rating and cvss is None:  # the first rating counts, so the reporter's own goes before anyone else's
            cvss, version = rating
            by = "CNA" if box is cna else box.get("providerMetadata", {}).get("shortName", "ADP")
        for metric in metrics:
            other = metric.get("other") or {}
            if other.get("type") == "ssvc":
                for option in (other.get("content") or {}).get("options", []):
                    ssvc.update(option)
    affected = main_product(boxes)
    description = next((d.get("value", "") for d in cna.get("descriptions", [])
                        if d.get("lang", "").lower().startswith("en")), "")
    ecosystem, package = find_package(affected)
    versions = read_affected(boxes)
    known = [affected.get("vendor") or "", affected.get("product") or "", *(name for row in versions for name in row[:3])]
    return (
        meta["cveId"],
        plain_title(cna.get("title") or "").strip(),
        affected.get("vendor") or "",
        affected.get("product") or "",
        description.strip()[:4000],
        meta.get("datePublished") or meta.get("dateReserved") or "",
        meta.get("dateUpdated") or "",
        cvss,
        version,
        by,
        (ssvc.get("Exploitation") or "").lower() or None,
        (ssvc.get("Automatable") or "").lower() or None,
        ecosystem,
        package,
        summary(versions),
        versions,
        other_names(boxes, known),
    )


CVE_COLUMNS = ("id", "title", "vendor", "product", "description", "published", "updated", "cvss", "cvss_version",
               "cvss_by", "exploitation", "automatable", "ecosystem", "package", "versions")  # in the order of parse_cve
SAVE_CVE = (f"INSERT INTO cves({','.join(CVE_COLUMNS)}) VALUES({','.join('?' * len(CVE_COLUMNS))}) "
            f"ON CONFLICT(id) DO UPDATE SET {','.join(f'{c}=excluded.{c}' for c in CVE_COLUMNS[1:])}")


def save_cves(db, rows):
    """Add or update CVEs. Their scores stay as they are until the next rescore."""
    db.executemany(SAVE_CVE, [row[:-2] for row in rows])
    for table, column in (("affected", "cve"), ("other_names", "id")):
        db.executemany(f"DELETE FROM {table} WHERE {column}=?", [(row[0],) for row in rows])
    db.executemany("INSERT INTO affected VALUES(?,?,?,?,?,?,?,?)",
                   [(row[0], n, *product) for row in rows for n, product in enumerate(to_save(row[-2]))])
    db.executemany("INSERT INTO other_names VALUES(?,?)", [(row[0], "\n".join(row[-1])) for row in rows if row[-1]])


def delete_cves(db, ids):
    for table, column in (("cves", "id"), ("affected", "cve"), ("other_names", "id")):
        db.executemany(f"DELETE FROM {table} WHERE {column}=?", [(i,) for i in ids])


def open_full_download():
    """Open the newest daily download of every CVE. Today's may not be out yet. Returns (response, day)."""
    for days_ago in (0, 1, 2):
        day = (now() - dt.timedelta(days=days_ago)).strftime("%Y-%m-%d")
        url = f"{CVE_RELEASES}cve_{day}_0000Z/{day}_all_CVEs_at_midnight.zip.zip"
        try:
            return request(url, {"Accept-Encoding": "identity"}, timeout=120), day
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    raise RuntimeError("no full CVE download found for the last three days")


def load_baseline(db):
    """Load every CVE from the daily full download. Needed on first start or after a long outage."""
    folder = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent  # next to the database, where there is space
    response, day = open_full_download()
    log.info("loading the full CVE List for %s, this takes a few minutes", day)
    count, rows, unpublished = 0, [], []
    # These files have no name, so the system removes them however this program ends, even if it is killed
    with tempfile.TemporaryFile(dir=folder) as inner:
        with tempfile.TemporaryFile(dir=folder) as outer:
            with response:
                shutil.copyfileobj(response, outer, CHUNK)
            with zipfile.ZipFile(outer) as z:  # the download is a zip file inside a zip file
                name = next(n for n in z.namelist() if n.endswith(".zip"))
                with z.open(name) as src:
                    shutil.copyfileobj(src, inner, CHUNK)
        with zipfile.ZipFile(inner) as z:
            for name in z.namelist():
                match = CVE_FILE_RE.search(name)
                if not match:
                    continue
                try:
                    row = parse_cve(json.loads(z.read(name)))
                except (KeyError, TypeError, AttributeError, ValueError) as e:
                    log.warning("skipped %s: %r", name, e)
                    continue
                if row is None:
                    unpublished.append(match[1])
                    continue
                rows.append(row)
                count += 1
                if len(rows) >= SAVE_EVERY:
                    with db:
                        save_cves(db, rows)
                    rows = []
    with db:
        save_cves(db, rows)
        delete_cves(db, unpublished)  # after an outage, some CVEs we have may since have been rejected
        set_state(db, "cve_cursor", day + "T00:00:00.000Z")
    log.info("loaded %d CVEs", count)
    return count


def read_changes(chunks, cursor):
    """Read the change log, newest first, stopping at the cursor. Returns (entries, reached_cursor).

    The log is one long JSON list, so entries are decoded as the chunks (bytes) arrive. That way only the start of it has
    to be downloaded. reached_cursor is False if the log ended first, which means that changes are missing.
    """
    decoder, text, entries = json.JSONDecoder(), "", []
    utf8 = codecs.getincrementaldecoder("utf-8")()
    started = False
    for chunk in chunks:
        text += utf8.decode(chunk)
        while True:
            text = text.lstrip(" \r\n\t,")
            if not started:
                if not text:
                    break
                if text[0] != "[":
                    raise ValueError("unexpected change log format")
                text, started = text[1:], True
                continue
            if text.startswith("]"):
                return entries, False
            try:
                entry, end = decoder.raw_decode(text)
            except ValueError:  # the entry continues in the next chunk
                break
            text = text[end:]
            if entry["fetchTime"] <= cursor:
                return entries, True
            entries.append(entry)
    raise ValueError("change log ended early")


def change_log_chunks():
    """Download the change log piece by piece, for read_changes."""
    with request(CVE_FILES + "deltaLog.json") as r:
        unzip = zlib.decompressobj(zlib.MAX_WBITS | 32) if r.headers.get("Content-Encoding") == "gzip" else None
        while chunk := r.read(65536):
            yield unzip.decompress(chunk) if unzip else chunk


def cve_url(cve):
    """Where a CVE record is: CVE-2026-12345 is at 2026/12xxx/CVE-2026-12345.json."""
    _, year, number = cve.split("-")
    return f"{CVE_FILES}{year}/{number[:-3]}xxx/{cve}.json"


def queue_changes(db):
    """Add every CVE that changed since the last update to the pending table. Returns a note if it had to load everything."""
    note = ""
    if get_state(db, "cve_cursor") is None:
        note = f"loaded {load_baseline(db)} CVEs, "
    entries, reached = read_changes(change_log_chunks(), get_state(db, "cve_cursor"))
    if not reached:
        log.warning("change log doesn't go back far enough, reloading everything")
        load_baseline(db)
        entries, _ = read_changes(change_log_chunks(), get_state(db, "cve_cursor"))
    if entries:
        with db:
            for entry in reversed(entries):  # oldest first, so that the newest change to a CVE is the one that stays
                for item in entry.get("new", []) + entry.get("updated", []):
                    if CVE_RE.fullmatch(item["cveId"]):
                        db.execute("INSERT OR REPLACE INTO pending(id,updated) VALUES(?,?)",
                                   (item["cveId"], item.get("dateUpdated") or ""))
            set_state(db, "cve_cursor", entries[0]["fetchTime"])
    return note


def download_cve(cve, expected):
    """Download one CVE record. Returns (row, error): row is None if the CVE isn't published, error is None if it worked."""
    try:
        rec = json.loads(fetch(cve_url(cve), 20_000_000))
        if (rec["cveMetadata"].get("dateUpdated") or "") < expected:
            return None, "older copy served"  # GitHub's cache can lag behind the change log
        return parse_cve(rec), None
    except Exception as e:  # whatever is wrong with one record, the others should still be saved
        return None, repr(e)


def update_cve(db, cfg):
    """CVE List: details, severity ratings and signs of attack. Only downloads the records that changed."""
    note = queue_changes(db)
    done = 0
    new_failures = False  # whether a CVE failed that isn't known to keep failing
    # CVEs that failed before go last, so that they can't hold up the others
    jobs = db.execute("SELECT id,updated,tries FROM pending WHERE next_try IS NULL OR next_try<=? ORDER BY tries,id LIMIT ?",
                      (iso(now()), MAX_PER_UPDATE)).fetchall()
    with ThreadPoolExecutor(DOWNLOADS_AT_ONCE) as pool:
        for start in range(0, len(jobs), 400):  # save now and then, so that stopping halfway loses little
            batch = jobs[start:start + 400]
            results = list(pool.map(lambda job: download_cve(*job[:2]), batch))
            with db:
                for (cve, _, tries), (row, error) in zip(batch, results):
                    if error:
                        tries += 1
                        next_try = None
                        if tries >= QUICK_TRIES:
                            next_try = iso(now() + dt.timedelta(hours=SLOW_RETRY_HOURS))
                            log.warning("%s failed %d times, trying again in %d hours: %s", cve, tries, SLOW_RETRY_HOURS, error)
                        else:
                            log.debug("%s: %s", cve, error)
                        new_failures = new_failures or tries <= QUICK_TRIES
                        db.execute("UPDATE pending SET tries=?,next_try=? WHERE id=?", (tries, next_try, cve))
                        continue
                    done += 1
                    if row:
                        save_cves(db, [row])
                    else:
                        delete_cves(db, [cve])
                    db.execute("DELETE FROM pending WHERE id=?", (cve,))
    if new_failures and not done:  # a few CVEs that always fail don't mean that the source is down
        raise RuntimeError(f"none of {len(jobs)} changed records could be downloaded")
    waiting = db.execute("SELECT count(*) FROM pending").fetchone()[0]
    return note + f"{done} records updated, {waiting} still to download"


# ---------- other sources ----------

def update_kev(db, cfg):
    """CISA's list of vulnerabilities that are known to be used in attacks."""
    body, etag = fetch_if_changed(db, KEV)
    if body is None:
        return "no change"
    items = json.loads(body)["vulnerabilities"]
    if len(items) < MIN_KEV:
        raise ValueError(f"CISA list looks incomplete ({len(items)} entries)")
    with db:
        db.execute("DELETE FROM kev")
        db.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?)", [
            (v["cveID"], v.get("vulnerabilityName"), v.get("dateAdded"), v.get("dueDate"),
             v.get("knownRansomwareCampaignUse"), v.get("requiredAction")) for v in items])
        set_state(db, "etag:" + KEV, etag or "")
    return f"{len(items)} exploited vulnerabilities"


def update_metasploit(db, cfg):
    """CVEs that Metasploit has a ready-made exploit for. Only the CVE number, name and address of each module are kept.

    Its other modules are left out, because many of those only scan for a flaw.
    """
    body, etag = fetch_if_changed(db, METASPLOIT)
    if body is None:
        return "no change"
    best = {}  # the most reliable module for each CVE, as (minus its rank, name, path), so that the lowest is the best
    for module in json.loads(body).values():
        if module["type"] != "exploit":
            continue
        entry = (-module["rank"], module["fullname"], module["path"])
        for reference in module["references"]:
            if CVE_RE.fullmatch(reference.strip()):
                cve = reference.strip().upper()
                best[cve] = min(entry, best.get(cve, entry))
    if len(best) < MIN_EXPLOITS:
        raise ValueError(f"Metasploit list looks incomplete ({len(best)} CVEs)")
    with db:
        db.execute("DELETE FROM metasploit")
        db.executemany("INSERT INTO metasploit VALUES(?,?,?)",
                       [(cve, name, METASPLOIT_PAGE + path) for cve, (_, name, path) in best.items()])
        set_state(db, "etag:" + METASPLOIT, etag or "")
    return f"{len(best)} CVEs with a ready-made exploit"


def update_epss(db, cfg):
    """EPSS: the chance that each CVE is attacked in the next 30 days. New scores come out once a day."""
    latest = json.loads(fetch(EPSS + "?limit=1"))
    day = latest["data"][0]["date"]
    if day == get_state(db, "epss_date"):
        return f"no change since {day}"
    total, rows, offset = latest["total"], {}, 0
    while offset < total:
        page = json.loads(fetch(f"{EPSS}?order=cve&limit=10000&offset={offset}"))["data"]
        if not page:
            break
        for e in page:
            if e["date"] != day:
                raise RuntimeError("EPSS scores changed during the download")
            rows[e["cve"]] = (e["cve"], float(e["epss"]), float(e["percentile"]))
        offset += len(page)
        time.sleep(PAUSE)
    if len(rows) < total * 0.99:
        raise RuntimeError(f"EPSS download incomplete: {len(rows)} of {total}")
    with db:
        db.execute("DELETE FROM epss")
        db.executemany("INSERT INTO epss VALUES(?,?,?)", rows.values())
        set_state(db, "epss_date", day)
    return f"{len(rows)} scores for {day}"


def save_story(db, source, key, title, url, votes, published, text):
    """Save a story and the CVEs that its text names. Returns 1, or 0 if it was left out because it names none."""
    ids = {m.upper() for m in CVE_RE.findall(text)}
    if not ids or not url.startswith("https://"):
        return 0
    db.execute("INSERT OR REPLACE INTO news VALUES(?,?,?,?,?,?)", (source, key, title, url, votes, published))
    db.executemany("INSERT OR IGNORE INTO news_cves VALUES(?,?,?)", [(source, key, i) for i in ids])
    return 1


def update_hn(db, cfg):
    """Hacker News stories that name a CVE."""
    since = int(time.time()) - HN_DAYS * 86400
    query = urllib.parse.urlencode({"query": "CVE", "tags": "story", "hitsPerPage": 1000, "typoTolerance": "false",
                                    "numericFilters": f"created_at_i>{since}"})
    hits = json.loads(fetch(f"{HACKER_NEWS}?{query}"))["hits"]
    saved = 0
    with db:
        for hit in hits:
            page = "https://news.ycombinator.com/item?id=" + hit["objectID"]
            text = " ".join(str(hit.get(k) or "") for k in ("title", "url", "story_text"))
            saved += save_story(db, "hn", hit["objectID"], hit.get("title") or "", page, hit.get("points") or 0,
                                iso(parse_time(hit["created_at"])), text)
    return f"{saved} stories naming a CVE"


def feed_date(text):
    """Read a date from a feed. Python doesn't know the time zone names CET and CEST, which CERT-EU uses."""
    text = re.sub(r"\bCET$", "+0100", re.sub(r"\bCEST$", "+0200", text.strip()))
    t = email.utils.parsedate_to_datetime(text)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def update_feed(db, cfg, source):
    """An official advisory feed.

    If the feed leaves out CVE numbers, they are read from the linked page, at most once a day.
    """
    url, site, read_pages = FEEDS[source]
    items = ET.fromstring(fetch(url, 20_000_000)).findall("./channel/item")
    if not items:
        raise ValueError("feed is empty")
    today = now().strftime("%Y-%m-%d")
    stories, seen, undated, unread = [], [], 0, 0
    for item in items:
        guid, title, link, description, date = ((item.findtext(k) or "").strip()
                                                for k in ("guid", "title", "link", "description", "pubDate"))
        try:
            published = feed_date(date)
        except ValueError as e:
            undated += 1
            log.warning("skipped %s, its date can't be read: %s", link, e)
            continue
        if (now() - published).days > cfg["publicity"]["window_days"]:
            continue  # too old to earn points
        text = f"{title} {description}"
        if link.startswith(site) and (read_pages or not CVE_RE.search(text)):
            checked = db.execute("SELECT checked FROM pages WHERE url=?", (link,)).fetchone()
            if not checked or checked[0] != today:
                try:
                    text += " " + fetch(link, 10_000_000).decode("utf-8", "replace")
                    seen.append((link, today))
                except Exception as e:  # one broken page must not stop the rest of the feed
                    unread += 1
                    log.warning("couldn't read %s: %r", link, e)
                time.sleep(PAUSE)
        stories.append((guid or link, html.unescape(title), link, 0, iso(published), text))
    if undated == len(items):
        raise ValueError("none of the dates in the feed can be read")
    with db:
        for story in stories:
            save_story(db, source, *story)
        db.execute("DELETE FROM pages WHERE checked<>?", (today,))  # only today's visits matter
        db.executemany("INSERT OR REPLACE INTO pages VALUES(?,?)", seen)
    n = db.execute("SELECT count(*) FROM news WHERE source=?", (source,)).fetchone()[0]
    return f"{n} advisories naming a CVE" + (f", {unread} pages to retry" if unread else "")


def wordpress_plugins(page):
    """One page of the most popular WordPress plugins, as (name, number of sites) pairs."""
    unneeded = ("description", "sections", "short_description", "icons", "tags", "ratings")
    query = urllib.parse.urlencode({
        "action": "query_plugins", "request[browse]": "popular", "request[per_page]": 250, "request[page]": page,
        "request[fields][active_installs]": 1, **{f"request[fields][{f}]": 0 for f in unneeded}})
    plugins = json.loads(fetch(f"{WORDPRESS}?{query}"))["plugins"]
    return [(p["slug"].lower(), int(p.get("active_installs") or 0)) for p in plugins]


def debian_packages():
    """How many Debian machines have each package. Lines look like "1 dpkg 250000 ..."; the last one is a total."""
    body = fetch(POPCON)
    if body[:2] == b"\x1f\x8b":  # still zipped, because the file itself is a gzip file
        body = gzip.decompress(body)
    lines = re.finditer(r"^\d+ +(\S+) +(\d+) ", body.decode("utf-8", "replace"), re.M)
    return {m[1].lower(): int(m[2]) for m in lines if m[1] != "Total"}


def update_installs(db, cfg):
    """Install and download counts. They change slowly, so they are downloaded once a day."""
    today = now().strftime("%Y-%m-%d")
    if get_state(db, "installs_date") == today:
        return "already up to date today"
    with ThreadPoolExecutor(3) as pool:
        wordpress = dict(plugin for page in pool.map(wordpress_plugins, range(1, WORDPRESS_PAGES + 1)) for plugin in page)
    pypi = {pypi_name(r["project"]): int(r["download_count"]) for r in json.loads(fetch(PYPI))["rows"]}
    found = {"wordpress": wordpress, "pypi": pypi, "debian": debian_packages()}
    for ecosystem, counts in found.items():
        if len(counts) < MIN_PACKAGES:
            raise ValueError(f"{ecosystem} counts look incomplete ({len(counts)})")
    with db:
        db.execute("DELETE FROM installs")
        db.executemany("INSERT INTO installs VALUES(?,?,?)",
                       ((ecosystem, package, n) for ecosystem, counts in found.items() for package, n in counts.items()))
        set_state(db, "installs_date", today)
    return ", ".join(f"{len(counts)} {ecosystem}" for ecosystem, counts in found.items()) + " packages"


# ---------- the list of sources ----------

# To add a source, write an update function, then add it here, to ABOUT, and to minute_offsets in settings.json.
# If it brings news, also give its stories a value under publicity in settings.json.
SOURCES = {
    "cve": update_cve,
    "kev": update_kev,
    "metasploit": update_metasploit,
    "epss": update_epss,
    "hn": update_hn,
    "installs": update_installs,
    **{name: functools.partial(update_feed, source=name) for name in FEEDS},
}
# How a webpage can present each source: name, address, what it is used for
ABOUT = {
    "cve": ("CVE List", "https://www.cve.org/", "CVE details, affected versions, severity ratings and signs of attack"),
    "kev": ("CISA known exploited list", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "Confirmed attacks and what to do"),
    "metasploit": ("Metasploit", "https://github.com/rapid7/metasploit-framework", "Ready-made exploits"),
    "epss": ("EPSS", "https://www.first.org/epss/", "Chance of attack, published once a day"),
    "hn": ("Hacker News", "https://news.ycombinator.com/", "Publicity"),
    "cisa": ("CISA advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories", "Publicity"),
    "certeu": ("CERT-EU advisories", "https://cert.europa.eu/publications/security-advisories", "Publicity"),
    "ncsc": ("UK NCSC", "https://www.ncsc.gov.uk/news", "Publicity"),
    "installs": ("Install counts", "https://popcon.debian.org/",
                 "Number of users, from WordPress.org, PyPI and Debian, once a day"),
}


def register_sources(db):
    """List the sources in the data file, and remove stories and status rows of ones that are no longer collected."""
    marks = ",".join("?" * len(SOURCES))
    with db:
        for table, column in (("news", "source"), ("news_cves", "source"), ("sources", "name")):
            db.execute(f"DELETE FROM {table} WHERE {column} NOT IN ({marks})", list(SOURCES))
        db.executemany("""INSERT INTO sources(name,title,url,used_for) VALUES(?,?,?,?) ON CONFLICT(name)
          DO UPDATE SET title=excluded.title,url=excluded.url,used_for=excluded.used_for""",
                       [(name, *about) for name, about in ABOUT.items()])

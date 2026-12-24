"""Downloads each free public source into the database. Nothing here works out scores."""
import codecs, datetime as dt, email.utils, functools, gzip, html, json, logging, re, tempfile, time
import urllib.error, urllib.parse, urllib.request, zipfile, zlib
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from database import UTC, get_state, iso, now, parse_time, set_state

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download/"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
HN = "https://hn.algolia.com/api/v1/search_by_date"
WORDPRESS = "https://api.wordpress.org/plugins/info/1.2/"
POPCON = "https://popcon.debian.org/by_inst.gz"
PYPI = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
# Official advisories whose terms allow reuse: address, site, whether to always read the linked page for CVE numbers
FEEDS = {"cisa": ("https://www.cisa.gov/cybersecurity-advisories/all.xml", "https://www.cisa.gov/", False),
         "certeu": ("https://cert.europa.eu/publications/security-advisories-rss", "https://cert.europa.eu/", True),
         "ncsc": ("https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "https://www.ncsc.gov.uk/", False)}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
MAX_TRIES = 20
log = logging.getLogger("collector")


# ---------- fetching ----------

def request(url, headers=None, timeout=60):
    h = {"User-Agent": "vulnerability-ranking-collector/1.0", "Accept-Encoding": "gzip"}
    return urllib.request.urlopen(urllib.request.Request(url, headers={**h, **(headers or {})}), timeout=timeout)


def fetch(url, limit=100_000_000):
    with request(url) as r:
        body = r.read(limit + 1)
        if len(body) > limit:
            raise ValueError("response too large")
        if r.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        return body


def fetch_if_changed(db, url):
    """Return (body, etag), or (None, None) if the server says nothing changed."""
    old = get_state(db, "etag:" + url)
    try:
        with request(url, {"If-None-Match": old} if old else None) as r:
            body = r.read()
            if r.headers.get("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            return body, r.headers.get("ETag")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None, None
        raise


# ---------- CVE List ----------

def find_package(affected):
    """Which package registry the product comes from, and its name there: (ecosystem, package) or (None, None)."""
    where, purl = (affected.get("collectionURL") or "").lower(), (affected.get("packageURL") or "").lower()
    name = (affected.get("packageName") or "").strip().lower()
    if purl.startswith("pkg:pypi/"):
        name = re.split(r"[@?#]", purl[9:])[0]
    if name and "wordpress.org/plugins" in where:
        return "wordpress", name
    if name and (purl.startswith("pkg:pypi/") or "pypi.org" in where or "pypi.python.org" in where):
        return "pypi", re.sub(r"[-_.]+", "-", name)
    vendor, product = ((affected.get(k) or "").strip().lower() for k in ("vendor", "product"))
    if name and vendor == "red hat":
        return "debian", name
    if product and re.sub(r"( project|[-_]project)$", "", vendor) == product:
        return "debian", product
    return None, None


def parse_cve(rec):
    """Turn a CVE record into a row for the cves table, or None if it isn't published."""
    meta = rec["cveMetadata"]
    if meta.get("state") != "PUBLISHED":
        return None
    cna = rec["containers"]["cna"]
    boxes = [cna] + rec["containers"].get("adp", [])
    cvss = version = by = None
    ssvc = {}
    for box in boxes:
        best = None
        for m in box.get("metrics", []):
            for rank, key in enumerate(("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")):
                value = m.get(key, {}).get("baseScore") if isinstance(m.get(key), dict) else None
                if isinstance(value, (int, float)) and 0 <= value <= 10 and (best is None or rank < best[0]):
                    best = (rank, float(value), key[5:].replace("_", "."))
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                for option in (other.get("content") or {}).get("options", []):
                    ssvc.update(option)
        if best and cvss is None:
            cvss, version = best[1], best[2]
            by = "CNA" if box is cna else box.get("providerMetadata", {}).get("shortName", "ADP")
    affected = (cna.get("affected") or [{}])[0]
    text = next((d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").lower().startswith("en")), "")
    return (meta["cveId"], (cna.get("title") or "").strip(), affected.get("vendor") or "", affected.get("product") or "",
            text.strip()[:4000], meta.get("datePublished") or meta.get("dateReserved") or "", meta.get("dateUpdated") or "",
            cvss, version, by, (ssvc.get("Exploitation") or "").lower() or None, (ssvc.get("Automatable") or "").lower() or None, *find_package(affected))


def save_cves(db, rows):
    db.executemany("""INSERT INTO cves(id,title,vendor,product,description,published,updated,cvss,cvss_version,cvss_by,exploitation,automatable,ecosystem,package)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,vendor=excluded.vendor,product=excluded.product,
      description=excluded.description,published=excluded.published,updated=excluded.updated,cvss=excluded.cvss,
      cvss_version=excluded.cvss_version,cvss_by=excluded.cvss_by,exploitation=excluded.exploitation,automatable=excluded.automatable,ecosystem=excluded.ecosystem,package=excluded.package""", rows)


def load_baseline(db):
    """Load every CVE from the daily full download. Needed on first start or after a long outage."""
    folder = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent
    for back in (0, 1, 2):
        day = (now() - dt.timedelta(days=back)).strftime("%Y-%m-%d")
        url = f"{RELEASES}cve_{day}_0000Z/{day}_all_CVEs_at_midnight.zip.zip"
        try:
            response = request(url, {"Accept-Encoding": "identity"}, timeout=120)
            break
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    else:
        raise RuntimeError("no full CVE download found for the last three days")
    log.info("loading the full CVE List for %s, this takes a few minutes", day)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        outer, inner = Path(tmp, "outer.zip"), Path(tmp, "inner.zip")
        with response, open(outer, "wb") as f:
            while chunk := response.read(1 << 20):
                f.write(chunk)
        with zipfile.ZipFile(outer) as z:
            name = next(n for n in z.namelist() if n.endswith(".zip"))
            with z.open(name) as src, open(inner, "wb") as f:
                while chunk := src.read(1 << 20):
                    f.write(chunk)
        outer.unlink()
        count, batch = 0, []
        with zipfile.ZipFile(inner) as z:
            for name in z.namelist():
                if not re.search(r"/CVE-\d{4}-\d+\.json$", name):
                    continue
                try:
                    row = parse_cve(json.loads(z.read(name)))
                except (KeyError, TypeError, AttributeError, ValueError) as e:
                    log.warning("skipped %s: %r", name, e)
                    continue
                if row:
                    batch.append(row)
                if len(batch) >= 5000:
                    with db:
                        save_cves(db, batch)
                    count += len(batch)
                    batch = []
        count += len(batch)
        with db:
            save_cves(db, batch)
            set_state(db, "cve_cursor", day + "T00:00:00.000Z")
    log.info("loaded %d CVEs", count)
    return count


def read_changes(chunks, cursor):
    """Read the change log, newest first, stopping at the cursor. Returns (entries, reached_cursor)."""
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
            except ValueError:
                break
            text = text[end:]
            if entry["fetchTime"] <= cursor:
                return entries, True
            entries.append(entry)
    raise ValueError("change log ended early")


def change_log_chunks():
    with request(RAW + "deltaLog.json") as r:
        unzip = zlib.decompressobj(47) if r.headers.get("Content-Encoding") == "gzip" else None
        while chunk := r.read(65536):
            yield unzip.decompress(chunk) if unzip else chunk


def cve_url(cve):
    _, year, number = cve.split("-")
    return f"{RAW}{year}/{number[:-3]}xxx/{cve}.json"


def update_cve(db, cfg):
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
            for entry in reversed(entries):
                for item in entry.get("new", []) + entry.get("updated", []):
                    if CVE_RE.fullmatch(item["cveId"]):
                        db.execute("INSERT OR REPLACE INTO pending VALUES(?,?,0)", (item["cveId"], item.get("dateUpdated") or ""))
            set_state(db, "cve_cursor", entries[0]["fetchTime"])

    def load(job):
        cve, expected, _ = job
        try:
            rec = json.loads(fetch(cve_url(cve), 20_000_000))
            if (rec["cveMetadata"].get("dateUpdated") or "") < expected:
                return cve, None, "older copy served"
            return cve, (parse_cve(rec),), None
        except Exception as e:
            return cve, None, repr(e)

    done = failed = 0
    jobs = db.execute("SELECT id,updated,tries FROM pending ORDER BY tries,id LIMIT 6000").fetchall()
    with ThreadPoolExecutor(8) as pool:
        for start in range(0, len(jobs), 400):
            results = list(pool.map(load, jobs[start:start + 400]))
            with db:
                for cve, row, error in results:
                    if error:
                        failed += 1
                        log.debug("%s: %s", cve, error)
                        db.execute("UPDATE pending SET tries=tries+1 WHERE id=?", (cve,))
                        continue
                    done += 1
                    if row[0]:
                        save_cves(db, [row[0]])
                    else:
                        db.execute("DELETE FROM cves WHERE id=?", (cve,))
                    db.execute("DELETE FROM pending WHERE id=?", (cve,))
    with db:
        for (cve,) in db.execute("SELECT id FROM pending WHERE tries>=?", (MAX_TRIES,)).fetchall():
            log.warning("giving up on %s after %d tries", cve, MAX_TRIES)
            db.execute("DELETE FROM pending WHERE id=?", (cve,))
    if jobs and not done:
        raise RuntimeError(f"none of {len(jobs)} changed records could be downloaded")
    return note + f"{done} records updated, {failed} to retry"


# ---------- other sources ----------

def update_kev(db, cfg):
    body, etag = fetch_if_changed(db, KEV)
    if body is None:
        return "no change"
    items = json.loads(body)["vulnerabilities"]
    if len(items) < 1000:
        raise ValueError(f"CISA list looks incomplete ({len(items)} entries)")
    with db:
        db.execute("DELETE FROM kev")
        db.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?)", [
            (v["cveID"], v.get("vulnerabilityName"), v.get("dateAdded"), v.get("dueDate"),
             v.get("knownRansomwareCampaignUse"), v.get("requiredAction")) for v in items])
        set_state(db, "etag:" + KEV, etag or "")
    return f"{len(items)} exploited vulnerabilities"


def update_epss(db, cfg):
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
        time.sleep(0.5)
    if len(rows) < total * 0.99:
        raise RuntimeError(f"EPSS download incomplete: {len(rows)} of {total}")
    with db:
        db.execute("DELETE FROM epss")
        db.executemany("INSERT INTO epss VALUES(?,?,?)", rows.values())
        set_state(db, "epss_date", day)
    return f"{len(rows)} scores for {day}"


def save_story(db, source, key, title, url, votes, published, text):
    ids = {m.upper() for m in CVE_RE.findall(text)}
    if not ids or not url.startswith("https://"):
        return 0
    db.execute("INSERT OR REPLACE INTO news VALUES(?,?,?,?,?,?)", (source, key, title, url, votes, published))
    db.executemany("INSERT OR IGNORE INTO news_cves VALUES(?,?,?)", [(source, key, i) for i in ids])
    return 1


def update_hn(db, cfg):
    since = int(time.time()) - 14 * 86400
    query = urllib.parse.urlencode({"query": "CVE", "tags": "story", "hitsPerPage": 1000, "typoTolerance": "false",
                                    "numericFilters": f"created_at_i>{since}"})
    hits = json.loads(fetch(f"{HN}?{query}"))["hits"]
    with db:
        n = sum(save_story(db, "hn", h["objectID"], h.get("title") or "", "https://news.ycombinator.com/item?id=" + h["objectID"],
                           h.get("points") or 0, iso(parse_time(h["created_at"])),
                           " ".join(str(h.get(k) or "") for k in ("title", "url", "story_text"))) for h in hits)
    return f"{n} stories naming a CVE"


def feed_date(text):
    text = re.sub(r"\bCET$", "+0100", re.sub(r"\bCEST$", "+0200", text.strip()))
    t = email.utils.parsedate_to_datetime(text)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def update_feed(db, cfg, source):
    """An official advisory feed. If the feed leaves out CVE numbers, they are read from the linked page, at most once a day."""
    url, site, read_pages = FEEDS[source]
    items = ET.fromstring(fetch(url, 20_000_000)).findall("./channel/item")
    if not items:
        raise ValueError("feed is empty")
    today, stories, seen, unread = now().strftime("%Y-%m-%d"), [], [], 0
    for it in items:
        get = lambda k: (it.findtext(k) or "").strip()
        link, published, text = get("link"), feed_date(get("pubDate")), get("title") + " " + get("description")
        if (now() - published).days > cfg["publicity"]["window_days"]:
            continue
        if link.startswith(site) and (read_pages or not CVE_RE.search(text)):
            last = db.execute("SELECT checked FROM pages WHERE url=?", (link,)).fetchone()
            if not last or last[0] != today:
                try:
                    text += " " + fetch(link, 10_000_000).decode("utf-8", "replace")
                    seen.append((link, today))
                except (OSError, ValueError) as e:
                    unread += 1
                    log.warning("couldn't read %s: %r", link, e)
                time.sleep(0.5)
        stories.append((get("guid") or link, html.unescape(get("title")), link, 0, iso(published), text))
    with db:
        for story in stories:
            save_story(db, source, *story)
        db.executemany("INSERT OR REPLACE INTO pages VALUES(?,?)", seen)
    n = db.execute("SELECT count(*) FROM news WHERE source=?", (source,)).fetchone()[0]
    return f"{n} advisories naming a CVE" + (f", {unread} pages to retry" if unread else "")


def update_installs(db, cfg):
    """Install and download counts. They change slowly, so they are downloaded once a day."""
    today = now().strftime("%Y-%m-%d")
    if get_state(db, "installs_date") == today:
        return "already up to date today"
    fields = {"request[fields][%s]" % f: 0 for f in ("description", "sections", "short_description", "icons", "tags", "ratings")}

    def page(n):
        query = urllib.parse.urlencode({"action": "query_plugins", "request[browse]": "popular", "request[per_page]": 250,
                                        "request[page]": n, "request[fields][active_installs]": 1, **fields})
        return json.loads(fetch(f"{WORDPRESS}?{query}"))["plugins"]

    with ThreadPoolExecutor(3) as pool:
        plugins = {p["slug"].lower(): int(p.get("active_installs") or 0) for ps in pool.map(page, range(1, 41)) for p in ps}
    pypi = {re.sub(r"[-_.]+", "-", r["project"].lower()): int(r["download_count"]) for r in json.loads(fetch(PYPI))["rows"]}
    body = fetch(POPCON)
    text = (gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body).decode("utf-8", "replace")
    debian = {m[1].lower(): int(m[2]) for m in re.finditer(r"^\d+ +(\S+) +(\d+) ", text, re.M) if m[1] != "Total"}
    found = {"wordpress": plugins, "pypi": pypi, "debian": debian}
    for name, counts in found.items():
        if len(counts) < 5000:
            raise ValueError(f"{name} counts look incomplete ({len(counts)})")
    with db:
        db.execute("DELETE FROM installs")
        db.executemany("INSERT INTO installs VALUES(?,?,?)", [(e, p, n) for e, counts in found.items() for p, n in counts.items()])
        set_state(db, "installs_date", today)
    return ", ".join(f"{len(c)} {n}" for n, c in found.items()) + " packages"


SOURCES = {"cve": update_cve, "kev": update_kev, "epss": update_epss, "hn": update_hn, "installs": update_installs,
           **{name: functools.partial(update_feed, source=name) for name in FEEDS}}
# How a webpage can present each source: name, address, what it is used for
ABOUT = {"cve": ("CVE List", "https://www.cve.org/", "CVE details, severity ratings and signs of attack"),
         "kev": ("CISA known exploited list", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "Confirmed attacks and what to do"),
         "epss": ("EPSS", "https://www.first.org/epss/", "Chance of attack, published once a day"),
         "hn": ("Hacker News", "https://news.ycombinator.com/", "Publicity"),
         "cisa": ("CISA advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories", "Publicity"),
         "certeu": ("CERT-EU advisories", "https://cert.europa.eu/publications/security-advisories", "Publicity"),
         "ncsc": ("UK NCSC", "https://www.ncsc.gov.uk/news", "Publicity"),
         "installs": ("Install counts", "https://popcon.debian.org/", "Number of users, from WordPress.org, PyPI and Debian, once a day")}


def register_sources(db):
    """List the sources in the data file, and remove stories and status rows of ones that are no longer collected."""
    marks = ",".join("?" * len(SOURCES))
    with db:
        for table, column in (("news", "source"), ("news_cves", "source"), ("sources", "name")):
            db.execute(f"DELETE FROM {table} WHERE {column} NOT IN ({marks})", list(SOURCES))
        db.executemany("""INSERT INTO sources(name,title,url,used_for) VALUES(?,?,?,?) ON CONFLICT(name)
          DO UPDATE SET title=excluded.title,url=excluded.url,used_for=excluded.used_for""", [(k, *v) for k, v in ABOUT.items()])

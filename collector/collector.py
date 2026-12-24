#!/usr/bin/env python3
"""Collects vulnerability data from free public sources into SQLite and scores it.

  collector.py --db PATH run            keep running on the staggered schedule
  collector.py --db PATH once [SOURCE]  update one source, or all of them, then exit
  collector.py --db PATH score          recalculate scores after changing settings.json
  collector.py --db PATH status         show when each source last updated
"""
import argparse, codecs, datetime as dt, email.utils, functools, gzip, html, json, logging, math, re
import sqlite3, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, zipfile, zlib
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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
UTC = dt.timezone.utc
MAX_TRIES = 20
KEEP_RISES_DAYS = 3
FORMULA = 2  # raise this when the code that works out scores changes, so the change isn't recorded as scores rising
log = logging.getLogger("collector")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves(
  id TEXT PRIMARY KEY, title TEXT, vendor TEXT, product TEXT, description TEXT,
  published TEXT, updated TEXT, cvss REAL, cvss_version TEXT, cvss_by TEXT,
  exploitation TEXT, automatable TEXT, ecosystem TEXT, package TEXT,
  score REAL, severity_pts REAL, usage_pts REAL, publicity_pts REAL, last_activity TEXT,
  prevalence_pts REAL, prevalence_note TEXT);
CREATE INDEX IF NOT EXISTS cves_score ON cves(score DESC);
CREATE INDEX IF NOT EXISTS cves_activity ON cves(last_activity);
CREATE TABLE IF NOT EXISTS kev(id TEXT PRIMARY KEY, name TEXT, added TEXT, due TEXT, ransomware TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, probability REAL, percentile REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS news(source TEXT, key TEXT, title TEXT, url TEXT, votes INTEGER, published TEXT, PRIMARY KEY(source, key));
CREATE TABLE IF NOT EXISTS news_cves(source TEXT, key TEXT, cve TEXT, PRIMARY KEY(source, key, cve));
CREATE INDEX IF NOT EXISTS news_cves_cve ON news_cves(cve);
CREATE TABLE IF NOT EXISTS installs(ecosystem TEXT, package TEXT, count INTEGER, PRIMARY KEY(ecosystem, package)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, updated TEXT, tries INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS pages(url TEXT PRIMARY KEY, checked TEXT);
CREATE TABLE IF NOT EXISTS sources(name TEXT PRIMARY KEY, last_try TEXT, last_ok TEXT, last_error TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS rises(id TEXT, at TEXT, score REAL, PRIMARY KEY(id, at)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
"""


def now():
    return dt.datetime.now(UTC)


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s):
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def open_db(path):
    db = sqlite3.connect(path, timeout=30)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.executescript(SCHEMA)
    search = Path(__file__).with_name("search.sql")
    if search.exists():
        db.executescript(search.read_text())
    return db


def get_state(db, key):
    row = db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def set_state(db, key, value):
    db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (key, value))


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


# ---------- scoring ----------

def short(n):
    for size, unit in ((1_000_000_000, " billion"), (1_000_000, " million")):
        if n >= size:
            return f"{n / size:.1f}".removesuffix(".0") + unit
    return f"{n:,}"


class Prevalence:
    """How many people use a product, as a share of the full mark (0 to 1) and a short reason. (None, None) means no data."""

    def __init__(self, db):
        self.counts = {(e, p): n for e, p, n in db.execute("SELECT ecosystem,package,count FROM installs")}
        self.smallest_pypi = min((n for (e, _), n in self.counts.items() if e == "pypi"), default=None)
        self.machines = self.counts.get(("debian", "dpkg"), 0)  # every Debian machine has dpkg
        data = json.loads(Path(__file__).with_name("product_estimates.json").read_text())
        self.levels = data["levels"]
        self.rules = [(re.compile(v, re.I), re.compile(p, re.I), level) for v, p, level in data["rules"]]
        self.cache = {}

    def estimate(self, vendor, product):
        for v, p, level in self.rules:
            if v.search(vendor) and p.search(product):
                return self.levels[level], f"Estimated to be {level}"
        return None, None

    def of(self, vendor, product, ecosystem, package, kev_name):
        if vendor.lower() in ("", "n/a") and kev_name:
            vendor = product = kev_name
        key = (vendor, product, ecosystem, package)
        if key not in self.cache:
            n = self.counts.get((ecosystem, package), 0)
            if ecosystem == "wordpress" and n:
                got = (math.log10(n) - 2) / 5, f"Active on {short(n)}+ WordPress sites"
            elif ecosystem == "pypi" and n:
                got = (math.log10(n) - 4) / 5, f"Downloaded {short(n)} times a month from PyPI"
            elif ecosystem == "wordpress":
                got = None, None  # not in the list: closed, sold elsewhere, or tiny
            elif ecosystem == "pypi" and self.smallest_pypi:
                got = 0, f"Downloaded fewer than {short(self.smallest_pypi)} times a month from PyPI"
            else:
                got = self.estimate(vendor, product)
                if ecosystem == "debian" and n and self.machines:
                    share = n / self.machines
                    if (value := 0.8 * math.sqrt(share)) > (got[0] or 0):
                        got = value, f"Installed on {'under 1' if share < .01 else round(share * 100)}% of Debian systems that report usage"
            self.cache[key] = (None if got[0] is None else min(1, max(0, got[0]))), got[1]
        return self.cache[key]


def score_parts(cfg, cvss, exploitation, in_kev, epss, stories, prevalence=None):
    """stories is a list of (source, age in days, votes, number of CVEs the story names). prevalence is 0 to 1, or None for no data.
    Severity and usage earn a middle value when there is no data. No stories is a real zero, not missing data.
    Without prevalence data that category is left out, and the others are scaled up to make 100 between them.
    Returns (severity, usage, publicity, prevalence) points. Prevalence is None when it was left out."""
    w, u, p = cfg["weights"], cfg["usage"], cfg["publicity"]
    no_data = cfg.get("no_data_share", 0.5)
    severity = (cfg["unscored_severity"] if cvss is None else cvss) / 10
    usage = u["confirmed_attacks"] if in_kev or exploitation == "active" else u["public_exploit"] if exploitation == "poc" else 0
    usage = max(usage, u["epss_factor"] * (epss or 0))
    if not in_kev and not exploitation and epss is None:
        usage = no_data
    buzz = sum((p["story_value"].get(s, 0) + votes / p["votes_per_extra_point"]) * 2 ** (-max(0, age) / p["half_life_days"]) / math.sqrt(named)
               for s, age, votes, named in stories if age <= p["window_days"])
    publicity = min(1, math.log1p(buzz) / math.log1p(p["full_marks_at"]))
    scale = 100 / (sum(w.values()) - (w["prevalence"] if prevalence is None else 0))
    return (round(w["severity"] * scale * severity, 2), round(w["usage"] * scale * min(1, usage), 2),
            round(w["publicity"] * scale * publicity, 2), None if prevalence is None else round(w["prevalence"] * scale * prevalence, 2))


def rules_of(cfg):
    """The formula and settings that decide scores. When they change, scores move without any news about the CVEs themselves."""
    return json.dumps({"formula": FORMULA, **{k: v for k, v in cfg.items() if k not in ("cycle_minutes", "minute_offsets")}}, sort_keys=True)


def rescore(db, cfg):
    """Recalculate every score. The rises table keeps the score from before each recent rise of a point or more, for the website."""
    t, stories, latest = now(), {}, {}
    same_rules = get_state(db, "rules") == rules_of(cfg)
    for cve, source, votes, published, named in db.execute("""SELECT c.cve,n.source,n.votes,n.published,m.named FROM news_cves c JOIN news n USING(source,key)
            JOIN (SELECT source,key,count(*) named FROM news_cves GROUP BY source,key) m USING(source,key)"""):
        stories.setdefault(cve, []).append((source, (t - parse_time(published)).total_seconds() / 86400, votes or 0, named))
        latest[cve] = max(latest.get(cve, ""), published)
    changes, rises, spread = [], [], Prevalence(db)
    for cve, cvss, expl, published, vendor, product, eco, package, kev, kev_name, epss, s0, u0, p0, w0, n0, a0, score0 in db.execute(
            """SELECT c.id,c.cvss,c.exploitation,c.published,c.vendor,c.product,c.ecosystem,c.package,k.added,k.name,e.probability,
               c.severity_pts,c.usage_pts,c.publicity_pts,c.prevalence_pts,c.prevalence_note,c.last_activity,c.score
               FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id"""):
        share, why = spread.of(vendor, product, eco, package, kev_name)
        parts = score_parts(cfg, cvss, expl, kev is not None, epss, stories.get(cve, ()), share)
        activity = max(published[:10], kev or "", latest.get(cve, "")[:10])
        if (*parts, why, activity) != (s0, u0, p0, w0, n0, a0):
            score = round(sum(p or 0 for p in parts), 2)
            changes.append((score, *parts, why, activity, cve))
            if same_rules and score0 is not None and score - score0 >= 1:
                rises.append((cve, iso(t), score0))
    with db:
        db.executemany("UPDATE cves SET score=?,severity_pts=?,usage_pts=?,publicity_pts=?,prevalence_pts=?,prevalence_note=?,last_activity=? WHERE id=?", changes)
        if same_rules:
            db.execute("DELETE FROM rises WHERE at<?", (iso(t - dt.timedelta(days=KEEP_RISES_DAYS)),))
            db.executemany("INSERT OR IGNORE INTO rises VALUES(?,?,?)", rises)
        else:
            db.execute("DELETE FROM rises")
            set_state(db, "rules", rules_of(cfg))
            set_state(db, "rises_since", iso(t))
        set_state(db, "scored_at", iso(t))
    return len(changes)


# ---------- running ----------

SOURCES = {"cve": update_cve, "kev": update_kev, "epss": update_epss, "hn": update_hn, "installs": update_installs,
           **{name: functools.partial(update_feed, source=name) for name in FEEDS}}


def update(db, cfg, name):
    """Update one source and rescore. A failure is recorded and never stops the other sources."""
    began = time.monotonic()
    with db:
        db.execute("INSERT INTO sources(name,last_try) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try", (name, iso(now())))
    try:
        note = SOURCES[name](db, cfg)
        changed = rescore(db, cfg)
        with db:
            db.execute("UPDATE sources SET last_ok=?,last_error=NULL,note=? WHERE name=?", (iso(now()), note, name))
        log.info("%s: %s, %d scores changed, %.1fs", name, note, changed, time.monotonic() - began)
        return True
    except Exception as e:
        db.rollback()
        with db:
            db.execute("UPDATE sources SET last_error=? WHERE name=?", (f"{iso(now())} {e!r}"[:500], name))
        log.exception("%s failed, will retry next cycle", name)
        return False


def next_run(after, offset, cycle):
    """First moment later than `after` (epoch seconds) that falls on this source's slot."""
    period, slot = cycle * 60, offset * 60
    return (math.floor((after - slot) / period) + 1) * period + slot


def forget_old_sources(db):
    """Remove stories and status rows of sources that are no longer collected."""
    marks = ",".join("?" * len(SOURCES))
    with db:
        for table, column in (("news", "source"), ("news_cves", "source"), ("sources", "name")):
            db.execute(f"DELETE FROM {table} WHERE {column} NOT IN ({marks})", list(SOURCES))


def first_updates(db, cfg, waits=(15, 30, 60)):
    """Update everything at startup. The network may not be ready right after a restart, so try failures again soon."""
    failed = [n for n in SOURCES if not update(db, cfg, n)]
    for wait in waits:
        if not failed:
            break
        log.info("trying %s again in %d seconds", ", ".join(failed), wait)
        time.sleep(wait)
        failed = [n for n in failed if not update(db, cfg, n)]


def run(db, load_cfg):
    cfg = load_cfg()
    forget_old_sources(db)
    first_updates(db, cfg)
    due = {n: next_run(time.time(), cfg["minute_offsets"][n], cfg["cycle_minutes"]) for n in SOURCES}
    while True:
        name = min(due, key=due.get)
        time.sleep(max(0, due[name] - time.time()))
        try:
            cfg = load_cfg()
        except (OSError, ValueError) as e:
            log.error("settings.json can't be read, keeping the previous settings: %s", e)
        update(db, cfg, name)
        due[name] = next_run(time.time(), cfg["minute_offsets"][name], cfg["cycle_minutes"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True)
    ap.add_argument("--settings", default=str(Path(__file__).with_name("settings.json")))
    ap.add_argument("command", choices=["run", "once", "score", "status"])
    ap.add_argument("source", nargs="?", choices=list(SOURCES))
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    load_cfg = lambda: json.loads(Path(a.settings).read_text())
    db = open_db(a.db)
    if a.command == "run":
        run(db, load_cfg)
    elif a.command == "once":
        ok = [update(db, load_cfg(), n) for n in ([a.source] if a.source else SOURCES)]
        sys.exit(0 if all(ok) else 1)
    elif a.command == "score":
        print(rescore(db, load_cfg()), "scores changed")
    else:
        for row in db.execute("SELECT name,last_ok,note,last_error FROM sources"):
            print("{}: last updated {}, {}{}".format(*row[:3], f", ERROR {row[3]}" if row[3] else ""))
        print(db.execute("SELECT count(*) FROM cves").fetchone()[0], "CVEs,", db.execute("SELECT count(*) FROM pending").fetchone()[0], "waiting for a retry")


if __name__ == "__main__":
    main()

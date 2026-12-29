"""The data file that the collector fills. format/schema.sql explains the tables that other components read."""
import datetime as dt
import sqlite3
from pathlib import Path
from urllib.parse import quote

UTC = dt.timezone.utc

FORMAT = "1"  # raise this when a change to the tables would break a filter or webpage that reads them
READER = "4"  # raise this when sources.py or versions.py gets something else from CVE records, to read them all again
# pending, pages and installs, and the extra columns of cves and sources, are only for the collector itself:
#   installs  how many people use a package; cves.ecosystem and cves.package say which one a CVE is about
#   pending   changed CVEs that still have to be downloaded, how often that has failed, and when to try again (empty: in the
#             next update)
#   pages     advisories that were already read today
SCHEMA = """
CREATE TABLE IF NOT EXISTS cves(
  id TEXT PRIMARY KEY, title TEXT, vendor TEXT, product TEXT, description TEXT, versions TEXT,
  published TEXT, updated TEXT, cvss REAL, cvss_version TEXT, cvss_by TEXT,
  exploitation TEXT, automatable TEXT, ecosystem TEXT, package TEXT,
  score REAL, severity_pts REAL, usage_pts REAL, publicity_pts REAL,
  prevalence_pts REAL, prevalence_note TEXT);
CREATE INDEX IF NOT EXISTS cves_score ON cves(score DESC);
CREATE TABLE IF NOT EXISTS affected(
  cve TEXT, n INTEGER, vendor TEXT, product TEXT, package TEXT, versions TEXT, unaffected TEXT, others TEXT,
  PRIMARY KEY(cve, n)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS other_names(id TEXT PRIMARY KEY, names TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kev(
  id TEXT PRIMARY KEY, name TEXT, added TEXT, due TEXT, ransomware TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS metasploit(id TEXT PRIMARY KEY, name TEXT, url TEXT);
CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, probability REAL, percentile REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS news(
  source TEXT, key TEXT, title TEXT, url TEXT, votes INTEGER, published TEXT, PRIMARY KEY(source, key));
CREATE TABLE IF NOT EXISTS news_cves(source TEXT, key TEXT, cve TEXT, PRIMARY KEY(source, key, cve));
CREATE INDEX IF NOT EXISTS news_cves_cve ON news_cves(cve);
CREATE TABLE IF NOT EXISTS installs(
  ecosystem TEXT, package TEXT, count INTEGER, PRIMARY KEY(ecosystem, package)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, updated TEXT, tries INTEGER DEFAULT 0, next_try TEXT);
CREATE TABLE IF NOT EXISTS pages(url TEXT PRIMARY KEY, checked TEXT);
CREATE TABLE IF NOT EXISTS sources(
  name TEXT PRIMARY KEY, last_try TEXT, last_ok TEXT, last_error TEXT, note TEXT, title TEXT, url TEXT, used_for TEXT);
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
"""


def now():
    return dt.datetime.now(UTC)


def iso(t):
    """A time as text in the form the data file uses: 2026-12-24T02:06:28Z."""
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s):
    """The opposite of iso. Text without a time zone is taken as UTC."""
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def open_db(path):
    """Open the data file, and create or upgrade it if needed."""
    db = sqlite3.connect(path, timeout=30)
    db.execute("PRAGMA journal_mode=WAL")  # lets others read while the collector writes
    db.execute("PRAGMA synchronous=NORMAL")
    db.executescript(SCHEMA)
    upgrade(db)
    with db:
        set_state(db, "format", FORMAT)
    return db


def open_to_read(path):
    """Open the data file without changing it, which any user who can read it may do."""
    path = Path(path).resolve()
    # In WAL mode, SQLite needs the -wal file even to read. It is gone while the collector is stopped, and this user may not
    # be allowed to create it. Nobody is writing then, so "immutable" can tell SQLite to do without.
    idle = not Path(f"{path}-wal").exists()
    return sqlite3.connect(f"file:{quote(str(path))}?mode=ro{'&immutable=1' if idle else ''}", uri=True, timeout=30)


def upgrade(db):
    """Bring a database from an earlier version of this program up to date."""
    no_versions = "versions" not in {r[1] for r in db.execute("PRAGMA table_info(cves)")}
    if no_versions or get_state(db, "cve_reader") != READER:
        with db:
            if no_versions:
                db.execute("ALTER TABLE cves ADD COLUMN versions TEXT")
            db.execute("DELETE FROM state WHERE key='cve_cursor'")  # without this, the next update loads every CVE again
            set_state(db, "cve_reader", READER)
    if "next_try" not in {r[1] for r in db.execute("PRAGMA table_info(pending)")}:
        with db:
            db.execute("ALTER TABLE pending ADD COLUMN next_try TEXT")
            # Earlier versions gave up on CVEs that kept failing. Loading every CVE again brings those back.
            db.execute("DELETE FROM state WHERE key='cve_cursor'")
    # From before the split into components. The search index and score jumps now belong to the filter.
    if "title" in {r[1] for r in db.execute("PRAGMA table_info(sources)")}:
        return
    with db:
        for trigger in ("insert", "delete", "update"):
            db.execute(f"DROP TRIGGER IF EXISTS cves_fts_{trigger}")
        for index in ("activity", "exploited", "unscored", "published"):
            db.execute(f"DROP INDEX IF EXISTS cves_{index}")
        db.execute("DROP TABLE IF EXISTS cves_fts")
        db.execute("DROP TABLE IF EXISTS rises")
        db.execute("DELETE FROM state WHERE key IN ('search_built','rises_since')")
        for column in ("title", "url", "used_for"):
            db.execute(f"ALTER TABLE sources ADD COLUMN {column} TEXT")


def get_state(db, key):
    row = db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def set_state(db, key, value):
    db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (key, value))

"""The filter's own copy of what it searches, kept in a second file so the collector's data file is never written to.

A search looks only at this file. It is brought up to date whenever the data file has been scored again.
"""
import json, sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

FORMAT = "1"  # the format of the data file that this filter reads, see format/schema.sql
KEEP_RISES_DAYS = 3  # searches look back one day; the rest is a margin
INDEX = 3  # raise this when TABLES or what goes in them changes. An index from another version is then built again
NEWS_DAYS = 30  # how long a story counts as news, if the data file doesn't say

# items    what searches filter and sort on. n is the CVE's row number in the data file. names has the vendor, product and
#          package of everything the CVE affects, and its other names, only to notice when they change
# news     when stories that name a CVE were published. n is the same as in items
# rises    the score a CVE had just before it rose, and the time of the scoring that gave it that score
# state    scored_at, rules: copied from the data file at the last update
#          news_days: how many days a story counts as news
#          rises_since: when keeping track of rises began
# words    full-text index, with n as its rowid. It can only be searched, not read back, which keeps it small:
#          contentless_delete lets rows be removed without their old text, detail='none' leaves out word positions, and
#          prefix='3' speeds up searches for the start of a word. title also has CISA's name for the CVE
TABLES = """
CREATE TABLE IF NOT EXISTS items(
  n INTEGER PRIMARY KEY, id TEXT, updated TEXT, score REAL, published TEXT, active TEXT,
  unscored INTEGER, exploited INTEGER, kev_added TEXT, kev_name TEXT, vendor TEXT, names TEXT);
CREATE INDEX IF NOT EXISTS items_score ON items(score DESC);
CREATE INDEX IF NOT EXISTS items_id ON items(id);
CREATE TABLE IF NOT EXISTS news(n INTEGER, published TEXT);
CREATE TABLE IF NOT EXISTS rises(id TEXT, at TEXT, score REAL, PRIMARY KEY(id, at)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(
  id, title, vendor, product, names, description, content='', contentless_delete=1, detail='none', prefix='3');
"""

# What each CVE looks like now, in the shape of items. n also decides the order of equal scores. active is the last day
# on which the CVE was published, confirmed as used in attacks, or named in a story.
FRESH = """
CREATE TEMP TABLE fresh AS
SELECT c.rowid n, c.id, c.updated, c.score, coalesce(c.published,'') published,
  max(substr(coalesce(c.published,''),1,10), coalesce(k.added,''), substr(coalesce(s.latest,''),1,10)) active,
  c.cvss IS NULL unscored, (c.exploitation IS 'active' OR k.id IS NOT NULL) exploited, k.added kev_added,
  k.name kev_name, c.vendor, coalesce(a.names||' '||o.names, a.names, o.names) names
FROM data.cves c
LEFT JOIN data.kev k ON k.id=c.id
LEFT JOIN (SELECT m.cve, max(s.published) latest FROM data.news_cves m JOIN data.news s USING(source,key)
           GROUP BY m.cve) s ON s.cve=c.id
LEFT JOIN (SELECT cve, group_concat(DISTINCT coalesce(vendor,'')||' '||coalesce(product,'')||' '||coalesce(package,'')) names
           FROM data.affected GROUP BY cve) a ON a.cve=c.id
LEFT JOIN {other_names} o ON o.id=c.id"""
NO_OTHER_NAMES = "(SELECT NULL id, NULL names WHERE 0)"  # stands in for the table, which a data file may leave out
COLUMNS = ("updated", "score", "published", "active", "unscored", "exploited", "kev_added", "kev_name",
           "vendor", "names")  # items, without n and id


def read_only(path):
    """The address that opens a data file for reading only.

    A file in WAL mode needs its -wal file, which is gone while no program has the data file open, and we may not be
    allowed to create it. Nobody is writing then, so "immutable" can tell SQLite to do without. A file in another mode
    is opened normally, because only SQLite's locks show whether somebody is writing to it.
    """
    path = Path(path).resolve()
    with open(path, "rb") as file:
        file.seek(18)  # this byte of the SQLite file header is 2 in WAL mode
        wal_mode = file.read(1) == b"\x02"
    idle = wal_mode and not Path(f"{path}-wal").exists()
    return f"file:{quote(str(path))}?mode=ro{'&immutable=1' if idle else ''}"


def state(db, schema="main"):
    """The state table as a dictionary. The schema "data" means the data file, while it is attached."""
    return dict(db.execute(f"SELECT key,value FROM {schema}.state").fetchall())


def news_days(settings):
    """How many days a story counts as news, from the data file's settings, which can be missing or have any shape."""
    try:
        days = float(json.loads(settings)["publicity"]["window_days"])
    except (TypeError, ValueError, LookupError):
        return NEWS_DAYS
    return days if 0 < days < 36500 else NEWS_DAYS


def open_index(path):
    """Open the index, and create it if it isn't there yet."""
    if sqlite3.sqlite_version_info < (3, 43):
        raise sqlite3.NotSupportedError(f"this needs SQLite 3.43 or newer, but Python has {sqlite3.sqlite_version}")
    db = None
    try:
        # uri=True lets sync attach the data file by its address. isolation_level=None leaves transactions to us.
        db = sqlite3.connect(path, timeout=60, uri=True, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")  # searches keep working during an update
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA temp_store=MEMORY")
        discard_other_versions(db)
        db.executescript(TABLES)
        return db
    except sqlite3.Error as err:
        if db:
            db.close()
        message = f"can't use the search index {path} (--index can put it elsewhere): {err}"
        raise sqlite3.OperationalError(message) from err


def discard_other_versions(db):
    """Empty an index that another version of this program made. The next sync fills it again."""
    made_by = lambda: db.execute("PRAGMA user_version").fetchone()[0]
    if made_by() == INDEX:
        return
    db.execute("BEGIN IMMEDIATE")
    if made_by() != INDEX:  # another program may have done it while this one waited
        for table in ("items", "news", "rises", "state", "words"):
            db.execute(f"DROP TABLE IF EXISTS {table}")
        db.execute(f"PRAGMA user_version={INDEX}")
    db.execute("COMMIT")


def sync(data, index):
    """Bring the index up to date. Returns whether there was anything to do."""
    if not Path(data).is_file():
        raise FileNotFoundError(f"there is no data file at {data}")
    with closing(open_index(index)) as db:
        db.execute("ATTACH ? AS data", (read_only(data),))
        db.execute("BEGIN IMMEDIATE")  # one update at a time, and searches see all of it or nothing
        try:
            changed = bring_up_to_date(db)
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:  # SQLite has already undone it after some errors, such as a full disk
                db.execute("ROLLBACK")
            raise
        return changed


def bring_up_to_date(db):
    """The work of sync, inside its transaction. Most CVEs are the same as last time, so only differences are written."""
    new, old = state(db, "data"), state(db)
    if new.get("format") != FORMAT:
        raise ValueError(f"the data file has format {new.get('format')}, but this filter reads format {FORMAT}")
    if not new.get("scored_at") or new["scored_at"] == old.get("scored_at"):
        return False
    has_names = db.execute("SELECT 1 FROM data.sqlite_master WHERE type='table' AND name='other_names'").fetchone()
    db.execute(FRESH.format(other_names="data.other_names" if has_names else NO_OTHER_NAMES))
    db.execute("CREATE UNIQUE INDEX temp.fresh_n ON fresh(n)")

    # Remove CVEs that are gone, and those whose row number now belongs to another CVE
    db.execute("""CREATE TEMP TABLE gone AS
        SELECT n FROM items i WHERE NOT EXISTS(SELECT 1 FROM fresh f WHERE f.n=i.n AND f.id=i.id)""")
    db.execute("DELETE FROM words WHERE rowid IN (SELECT n FROM gone)")
    db.execute("DELETE FROM items WHERE n IN (SELECT n FROM gone)")

    # Remember the score from before each rise of a point or more, with the time of the scoring that it comes from. The
    # rise came after that, so a search that only looks at times in the last day can't take an old rise for a new one.
    # Start over if the last update was over a day ago, because rises in between can't be dated. Also start over if the
    # way of scoring changed, because the scores then moved because of that and not because of the CVEs.
    # This has to come before items gets the new scores.
    recent = db.execute("SELECT julianday(?)-julianday(?)<=1", (new["scored_at"], old.get("scored_at"))).fetchone()[0]
    if recent and "rules" in old and new.get("rules") == old["rules"]:
        db.execute("""INSERT OR IGNORE INTO rises
            SELECT i.id, ?, i.score FROM items i JOIN fresh f USING(n) WHERE f.score-i.score>=1""", (old["scored_at"],))
        db.execute("DELETE FROM rises WHERE at<strftime('%Y-%m-%dT%H:%M:%SZ', ?, ?)",
                   (new["scored_at"], f"-{KEEP_RISES_DAYS} days"))
    else:
        db.execute("DELETE FROM rises")
        db.execute("INSERT OR REPLACE INTO state VALUES('rises_since',?)", (new["scored_at"],))

    # Index the words of CVEs that are new or have been edited. This is the slow part, so it relies on "updated". Some
    # things can change without it: CISA's name comes from another source, and a collector can learn to read more vendors
    # or affected products
    db.execute("""CREATE TEMP TABLE reworded AS
        SELECT f.n FROM fresh f LEFT JOIN items i USING(n) WHERE i.n IS NULL OR i.updated IS NOT f.updated
          OR i.kev_name IS NOT f.kev_name OR i.vendor IS NOT f.vendor
          OR i.names IS NOT f.names""")
    db.execute("DELETE FROM words WHERE rowid IN (SELECT n FROM reworded)")
    db.execute("""INSERT INTO words(rowid,id,title,vendor,product,names,description)
        SELECT c.rowid,c.id,coalesce(c.title,'')||' '||coalesce(f.kev_name,''),c.vendor,c.product,f.names,
          c.description
        FROM reworded r JOIN data.cves c ON c.rowid=r.n JOIN fresh f ON f.n=r.n ORDER BY r.n""")

    # Write the items that differ
    names = ",".join(COLUMNS)
    same = " AND ".join(f"i.{c} IS f.{c}" for c in COLUMNS)
    replace = ",".join(f"{c}=excluded.{c}" for c in COLUMNS)
    db.execute(f"""INSERT INTO items(n,id,{names}) SELECT n,id,{names} FROM fresh f
        WHERE NOT EXISTS(SELECT 1 FROM items i WHERE i.n=f.n AND {same})
        ON CONFLICT(n) DO UPDATE SET {replace}""")

    # There are few stories, so those are simply copied again
    db.execute("DELETE FROM news")
    db.execute("""INSERT INTO news SELECT c.rowid, s.published
        FROM data.news_cves m JOIN data.news s USING(source,key) JOIN data.cves c ON c.id=m.cve""")
    db.executemany("INSERT OR REPLACE INTO state VALUES(?,?)", [
        ("scored_at", new["scored_at"]), ("rules", new.get("rules")),
        ("news_days", str(news_days(new.get("settings"))))])
    return True

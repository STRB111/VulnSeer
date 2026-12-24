"""The filter's own copy of what it searches, kept in a second file so the collector's data file is never written to.

A search looks only at this file. It is brought up to date whenever the data file has been scored again.
"""
import json, sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

FORMAT = "1"
KEEP_RISES_DAYS = 3
TABLES = """
CREATE TABLE IF NOT EXISTS items(n INTEGER PRIMARY KEY, id TEXT, updated TEXT, score REAL, published TEXT, active TEXT, unscored INTEGER, exploited INTEGER, kev_added TEXT);
CREATE INDEX IF NOT EXISTS items_score ON items(score DESC);
CREATE INDEX IF NOT EXISTS items_id ON items(id);
CREATE TABLE IF NOT EXISTS news(n INTEGER, published TEXT);
CREATE TABLE IF NOT EXISTS rises(id TEXT, at TEXT, score REAL, PRIMARY KEY(id, at)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(id, title, vendor, product, description, content='', contentless_delete=1, detail='none', prefix='3');
"""
# What each CVE looks like now. n is its row in the data file, which also decides the order of equal scores.
FRESH = """CREATE TEMP TABLE fresh AS SELECT c.rowid n, c.id, c.updated, c.score, coalesce(c.published,'') published,
  max(substr(coalesce(c.published,''),1,10), coalesce(k.added,''), substr(coalesce(s.latest,''),1,10)) active,
  c.cvss IS NULL unscored, (c.exploitation IS 'active' OR k.id IS NOT NULL) exploited, k.added kev_added
  FROM data.cves c LEFT JOIN data.kev k ON k.id=c.id
  LEFT JOIN (SELECT m.cve, max(s.published) latest FROM data.news_cves m JOIN data.news s USING(source,key) GROUP BY m.cve) s ON s.cve=c.id"""
COLUMNS = ("updated", "score", "published", "active", "unscored", "exploited", "kev_added")


def read_only(path):
    """Address of a data file that is only read. While nothing has it open its WAL files are gone, and we may not be allowed to create them."""
    path = Path(path).resolve()
    idle = not Path(f"{path}-wal").exists()
    return f"file:{quote(str(path))}?mode=ro{'&immutable=1' if idle else ''}"


def state(db, schema="main"):
    return dict(db.execute(f"SELECT key,value FROM {schema}.state").fetchall())


def open_index(path):
    db = sqlite3.connect(path, timeout=60, uri=True, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA temp_store=MEMORY")
    db.executescript(TABLES)
    return db


def sync(data, index):
    """Bring the index up to date. Returns whether there was anything to do."""
    if not Path(data).is_file():
        raise FileNotFoundError(f"there is no data file at {data}")
    with closing(open_index(index)) as db:
        db.execute("ATTACH ? AS data", (read_only(data),))
        db.execute("BEGIN IMMEDIATE")
        try:
            changed = bring_up_to_date(db)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return changed


def bring_up_to_date(db):
    new, old = state(db, "data"), state(db)
    if new.get("format") != FORMAT:
        raise ValueError(f"the data file has format {new.get('format')}, but this filter reads format {FORMAT}")
    if not new.get("scored_at") or new["scored_at"] == old.get("scored_at"):
        return False
    db.execute(FRESH)
    db.execute("CREATE UNIQUE INDEX temp.fresh_n ON fresh(n)")
    db.execute("""CREATE TEMP TABLE gone AS SELECT n FROM items i WHERE NOT EXISTS(SELECT 1 FROM fresh f WHERE f.n=i.n AND f.id=i.id)""")
    db.execute("DELETE FROM words WHERE rowid IN (SELECT n FROM gone)")
    db.execute("DELETE FROM items WHERE n IN (SELECT n FROM gone)")
    # Remember the score from before each rise of a point or more, unless the scores moved because the scoring changed.
    if "rules" in old and new.get("rules") == old["rules"]:
        db.execute("INSERT OR IGNORE INTO rises SELECT i.id, ?, i.score FROM items i JOIN fresh f USING(n) WHERE f.score-i.score>=1", (new["scored_at"],))
        db.execute("DELETE FROM rises WHERE at<strftime('%Y-%m-%dT%H:%M:%SZ', ?, ?)", (new["scored_at"], f"-{KEEP_RISES_DAYS} days"))
    else:
        db.execute("DELETE FROM rises")
        db.execute("INSERT OR REPLACE INTO state VALUES('rises_since',?)", (new["scored_at"],))
    db.execute("CREATE TEMP TABLE reworded AS SELECT f.n FROM fresh f LEFT JOIN items i USING(n) WHERE i.n IS NULL OR i.updated IS NOT f.updated")
    db.execute("DELETE FROM words WHERE rowid IN (SELECT n FROM reworded)")
    db.execute("""INSERT INTO words(rowid,id,title,vendor,product,description)
        SELECT c.rowid,c.id,c.title,c.vendor,c.product,c.description FROM reworded r JOIN data.cves c ON c.rowid=r.n ORDER BY r.n""")
    names = ",".join(COLUMNS)
    db.execute(f"""INSERT INTO items(n,id,{names}) SELECT n,id,{names} FROM fresh f
        WHERE NOT EXISTS(SELECT 1 FROM items i WHERE i.n=f.n AND {' AND '.join(f'i.{c} IS f.{c}' for c in COLUMNS)})
        ON CONFLICT(n) DO UPDATE SET {','.join(f'{c}=excluded.{c}' for c in COLUMNS)}""")
    db.execute("DELETE FROM news")
    db.execute("INSERT INTO news SELECT c.rowid, s.published FROM data.news_cves m JOIN data.news s USING(source,key) JOIN data.cves c ON c.id=m.cve")
    days = json.loads(new.get("settings") or "{}").get("publicity", {}).get("window_days", 30)
    db.executemany("INSERT OR REPLACE INTO state VALUES(?,?)", [("scored_at", new["scored_at"]), ("rules", new.get("rules")), ("news_days", str(days))])
    return True

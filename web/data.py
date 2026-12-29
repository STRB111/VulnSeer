"""Where the pages get their data: the ranked data file, and the filter if there is one."""
import json, logging, queue, sqlite3, subprocess, threading, time
from pathlib import Path
from urllib.parse import quote

from text import since

FORMAT = "1"  # the version of format/schema.sql that this webpage reads
QUERY_SECONDS = 5  # a page that needs longer than this is given up
MEMORY_MAP = 512 * 1024 * 1024  # how much of the data file SQLite may read through shared memory instead of copying
SEARCHES_AT_ONCE = 16  # how many visitors may wait for the filter. Must be less than THREADS in app.py
PLACE_SECONDS = 1  # how long another visitor waits for one of those places before hearing that the search is busy
RESTART_SECONDS = 5  # the least time between two starts of a filter that keeps stopping
log = logging.getLogger("web")
# Everything the pages show about a CVE. Add a condition to the end. The first parameter is the date from which stories count.
ROW = """SELECT c.*, k.name kev_name, k.added kev_added, k.due kev_due, k.ransomware kev_ransomware, k.action kev_action,
  x.name exploit, x.url exploit_url, e.probability epss, e.percentile epss_percentile,
  (SELECT count(*) FROM news_cves n JOIN news s USING(source,key) WHERE n.cve=c.id AND s.published>=?) stories
  FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id
  LEFT JOIN metasploit x ON x.id=c.id WHERE """


# ---------- the data file ----------

def uses_wal(path):
    """Whether an SQLite file is in WAL mode. Byte 18 of the file says so."""
    with open(path, "rb") as file:
        return file.read(19)[18:] == b"\x02"


class Data:
    """Opens the data file for reading, and remembers what is slow to work out."""

    def __init__(self, path):
        self.path = Path(path).resolve()
        self.ranks, self.ranks_at, self.lock = {}, None, threading.Lock()

    def connect(self):
        """A new read-only connection, which the caller closes."""
        # In WAL mode, SQLite needs two extra files even to read. They are gone while the collector is stopped, and this
        # user may not create them. Nothing is being written then, so SQLite can be told that the file won't change.
        # That must never be said of a file in another mode, because it would then be read in the middle of a change.
        idle = uses_wal(self.path) and not Path(f"{self.path}-wal").exists()
        address = f"file:{quote(str(self.path))}?mode=ro{'&immutable=1' if idle else ''}"
        db = sqlite3.connect(address, uri=True, timeout=QUERY_SECONDS)
        try:
            db.row_factory = sqlite3.Row
            db.execute(f"PRAGMA mmap_size={MEMORY_MAP}")
            stop = time.monotonic() + QUERY_SECONDS
            db.set_progress_handler(lambda: time.monotonic() > stop, 20000)  # checked every 20,000 steps of a query
            if state(db, "format") != FORMAT:
                raise OSError(f"the data file has format {state(db, 'format')}, but this webpage reads format {FORMAT}")
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='metasploit'").fetchone():
                # This table is optional. An empty one in memory lets ROW work without it.
                db.execute("PRAGMA temp_store=MEMORY")
                db.execute("CREATE TEMP TABLE metasploit(id TEXT PRIMARY KEY, name TEXT, url TEXT)")
            return db
        except BaseException:
            db.close()
            raise

    def rank(self, db, score):
        """Position among every CVE. Equal scores share a position. It is counted once for each scoring."""
        scored_at = state(db, "scored_at")
        with self.lock:
            if scored_at != self.ranks_at or score not in self.ranks:
                ranks, higher = {}, 0
                for value, count in db.execute("SELECT score,count(*) FROM cves GROUP BY score ORDER BY score DESC"):
                    ranks[value] = higher + 1
                    higher += count
                self.ranks, self.ranks_at = ranks, scored_at
            return self.ranks.get(score)


def state(db, key):
    """A value from the state table, or None."""
    row = db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def settings(db):
    """How the scores were made. Empty if whoever ranked the data didn't say."""
    return json.loads(state(db, "settings") or "{}")


def news_days(cfg):
    """How many days a story counts."""
    return cfg.get("publicity", {}).get("window_days", 30)


def rows_by_id(db, ids, days):
    """The CVEs with these numbers. Numbers that aren't in the data are left out."""
    return {r["id"]: r for r in db.execute(ROW + f"c.id IN ({','.join('?' * len(ids))})", (since(days), *ids))}


# ---------- the filter ----------

class FilterError(OSError):
    """The filter didn't give a usable answer."""


class Filter:
    """Runs a filter as a program on this computer, and talks to it as format/filter.schema.json describes.

    There is one program for the whole site, so it gets one question at a time."""

    def __init__(self, command, data, timeout=10):
        self.command, self.timeout = [*command, str(Path(data).resolve())], timeout
        self.process, self.answers, self.started, self.lock = None, None, float("-inf"), threading.Lock()
        self.places = threading.BoundedSemaphore(SEARCHES_AT_ONCE)

    def start(self):
        if time.monotonic() - self.started < RESTART_SECONDS:
            raise FilterError("the filter stopped and will be started again in a few seconds")
        self.started, self.answers = time.monotonic(), queue.Queue()
        self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        threading.Thread(target=self.listen, args=(self.process.stdout, self.answers), daemon=True).start()

    def warm_up(self):
        """Start the filter before the first visitor needs it, so it can prepare."""
        with self.lock:
            self.start()

    @staticmethod
    def listen(out, answers):
        """Pass on each answer, and None at the end. It has its own thread, because reading can't be given a time limit."""
        with out:
            for line in out:
                answers.put(line)
        answers.put(None)

    def stop(self):
        process, self.process = self.process, None
        if process:
            process.kill()
            process.wait()
            try:
                process.stdin.close()
            except OSError:
                pass  # it stopped before it read the whole question

    def ask(self, kind, **question):
        """The answer to a question, as a dict."""
        # Without a limit here, visitors would queue for slow searches until no thread is left for other pages.
        if not self.places.acquire(timeout=PLACE_SECONDS):
            raise FilterError("too many searches at once")
        try:
            return self.ask_in_turn(kind, question)
        finally:
            self.places.release()

    def ask_in_turn(self, kind, question):
        """The work of ask, for one question at a time."""
        if not self.lock.acquire(timeout=self.timeout):
            raise FilterError("the filter is still busy with other questions")
        try:
            if not self.process:
                self.start()
            self.process.stdin.write(json.dumps({"ask": kind, **question}).encode() + b"\n")
            self.process.stdin.flush()
            line = self.answers.get(timeout=self.timeout)
            if line is None:
                raise FilterError("the filter stopped")
            answer = json.loads(line)
        except FilterError:
            self.stop()
            raise
        except (OSError, ValueError, queue.Empty) as err:
            self.stop()  # an answer that comes late must not be taken for the next one
            raise FilterError(f"the filter didn't answer: {err!r}") from err
        finally:
            self.lock.release()
        if "error" in answer:
            raise FilterError(answer["error"])
        return answer

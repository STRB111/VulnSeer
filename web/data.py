"""Where the pages get their data: the ranked data file, and the filter if there is one."""
import json, logging, queue, sqlite3, subprocess, threading, time
from pathlib import Path
from urllib.parse import quote

from text import since

FORMAT = "1"
QUERY_SECONDS = 5
log = logging.getLogger("web")
ROW = """SELECT c.*, k.name kev_name, k.added kev_added, k.due kev_due, k.ransomware kev_ransomware, k.action kev_action,
  e.probability epss, e.percentile epss_percentile,
  (SELECT count(*) FROM news_cves n JOIN news s USING(source,key) WHERE n.cve=c.id AND s.published>=?) stories
  FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id WHERE """


class Data:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.ranks, self.ranks_at, self.lock = {}, None, threading.Lock()

    def connect(self):
        # While the collector is stopped its WAL files are gone, and this user may not create them.
        # Nothing is being written then, so the file can be read as it is.
        idle = not Path(f"{self.path}-wal").exists()
        db = sqlite3.connect(f"file:{quote(str(self.path))}?mode=ro{'&immutable=1' if idle else ''}", uri=True, timeout=5)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=1")
            db.execute("PRAGMA mmap_size=536870912")
            stop = time.monotonic() + QUERY_SECONDS
            db.set_progress_handler(lambda: time.monotonic() > stop, 20000)
            if state(db, "format") != FORMAT:
                raise OSError(f"the data file has format {state(db, 'format')}, but this webpage reads format {FORMAT}")
            return db
        except BaseException:
            db.close()
            raise

    def rank(self, db, score):
        """Position among every CVE. Equal scores share a position."""
        at = state(db, "scored_at")
        with self.lock:
            if at != self.ranks_at or score not in self.ranks:
                ranks, seen = {}, 0
                for s, n in db.execute("SELECT score,count(*) FROM cves GROUP BY score ORDER BY score DESC"):
                    ranks[s] = seen + 1
                    seen += n
                self.ranks, self.ranks_at = ranks, at
            return self.ranks.get(score)


def state(db, key):
    row = db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def settings(db):
    """How the scores were made. Empty if whoever ranked the data didn't say."""
    return json.loads(state(db, "settings") or "{}")


def news_days(cfg):
    return cfg.get("publicity", {}).get("window_days", 30)


def rows_by_id(db, ids, days):
    return {r["id"]: r for r in db.execute(ROW + f"c.id IN ({','.join('?' * len(ids))})", (since(days), *ids))}


class FilterError(OSError):
    pass


class Filter:
    """Runs a filter as a program on this computer and talks to it over its standard input and output, one JSON object a line."""

    def __init__(self, command, data, timeout=10):
        self.command, self.timeout = [*command, str(Path(data).resolve())], timeout
        self.process, self.answers, self.started, self.lock = None, None, float("-inf"), threading.Lock()

    def start(self):
        if time.monotonic() - self.started < 5:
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
        with out:
            for line in out:
                answers.put(line)
        answers.put(None)

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
            self.process.stdin.close()
            self.process = None

    def ask(self, kind, **question):
        with self.lock:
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
        if "error" in answer:
            raise FilterError(answer["error"])
        return answer

"""Tests for the website, with a made-up data file and a stand-in for the filter.

Run from this folder with: python3 -m unittest test_app
"""
import datetime as dt, html as html_lib, json, shutil, sqlite3, sys, tempfile, unittest
import xml.etree.ElementTree as ET
from pathlib import Path
import app, data

HERE = Path(__file__).parent
SCHEMA = (HERE.parent / "format/schema.sql").read_text()
SETTINGS = {
    "weights": {"severity": 70, "usage": 10, "prevalence": 10, "publicity": 10},
    "unscored_severity": 5.0,
    "no_data_share": 0.5,
    "usage": {"confirmed_attacks": 1.0, "public_exploit": 0.4, "epss_factor": 0.9},
    "publicity": {"half_life_days": 3, "window_days": 30},
    "cycle_minutes": 20,
    "minute_offsets": {"cve": 0, "certeu": 15},
}
# A filter program that answers every question with ANSWER, which is replaced by a Python expression
FILTER = """
import json, sys
for line in sys.stdin:
    q = json.loads(line)
    print(json.dumps(ANSWER), flush=True)
"""


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StandIn:
    """Stands in for a filter: remembers the questions and gives the answers it was told to give."""
    def __init__(self):
        self.asked, self.found, self.events, self.since, self.total = [], [], [], None, None

    def ask(self, kind, **question):
        self.asked.append((kind, question))
        if kind == "events":
            return {"items": [{"id": i, "kind": k, "at": at} for i, k, at in self.events]}
        items = [{"new": False, "rise": 0, **item} for item in self.found]
        return {"total": len(items) if self.total is None else self.total, "rises_since": self.since, "items": items}


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = path = Path(cls.tmp.name, "t.db")
        cls.db = db = sqlite3.connect(path)
        db.executescript(SCHEMA)
        today = now()
        db.executemany("""INSERT INTO cves(id,title,vendor,product,description,published,updated,cvss,cvss_version,cvss_by,score,severity_pts)
            VALUES(?,?,'Acme','Widget',?,?,?,?,'3.1','CNA',?,?)""", [
            ("CVE-2026-10001", "<script>alert(1)</script>", "", today, today, 9.8, 68.6, 68.6),
            ("CVE-2026-10002", "", "Overflow in gizmo parser", today, today, None, 35, 35),
            ("CVE-2026-10003", "Old flaw", "", "2010-01-01T00:00:00Z", "2010-01-01T00:00:00Z", 10, 70, 70)])
        db.execute("INSERT INTO kev VALUES('CVE-2026-10003','Old','2010-02-01','2010-03-01','Known','Patch it')")
        db.execute("INSERT INTO news VALUES('hn','1','Bad link','javascript:alert(1)',1,?)", (today,))
        db.execute("INSERT INTO news_cves VALUES('hn','1','CVE-2026-10001')")
        db.execute("UPDATE cves SET prevalence_pts=8, prevalence_note='Estimated to be widely used' WHERE id='CVE-2026-10003'")
        db.executemany("INSERT INTO sources VALUES(?,?,?,?,?)", [
            ("cve", "CVE List", "https://www.cve.org/", "CVE details", today),
            ("certeu", "CERT-EU advisories", "javascript:x", "Publicity", None)])
        db.executemany("INSERT INTO state VALUES(?,?)", [
            ("format", "1"), ("scored_at", today), ("rules", "a"), ("settings", json.dumps(SETTINGS))])
        db.commit()

    def setUp(self):
        self.app = app.App(self.path)
        self.app.filter = self.filter = StandIn()

    def set(self, sql, *args):
        """Change the data for one test. Afterwards every row is put back."""
        rows = [line for line in self.db.iterdump() if line.startswith("INSERT")]
        self.db.execute(sql, args)
        self.db.commit()
        clear = [f"DELETE FROM {table};" for table in ("cves", "affected", "kev", "metasploit", "epss", "news", "news_cves", "sources", "state")]
        self.addCleanup(self.db.executescript, "".join(clear + rows))

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.tmp.cleanup()

    def get(self, path, query="", method="GET", **environ):
        """Ask for a page as a web server would. Returns its status, body and headers."""
        out = {}
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, **environ}
        body = b"".join(self.app(environ, lambda status, headers: out.update(status=int(status[:3]), headers=dict(headers))))
        return out["status"], body.decode(), out["headers"]

    def filter_program(self, answer, timeout=10):
        """A real filter that runs as a program. answer is a Python expression, in which q is the question."""
        program = Path(self.tmp.name, "f.py")
        program.write_text(FILTER.replace("ANSWER", answer))
        running = data.Filter([sys.executable, str(program)], self.path, timeout)
        self.addCleanup(running.stop)
        return running

    def test_without_a_filter_there_is_only_the_ranking(self):
        self.app.filter = None
        status, html, headers = self.get("/", "q=nothing&show=exploited&time=30d")
        self.assertEqual(status, 200)
        self.assertLess(html.index("Old flaw"), html.index("&lt;script&gt;"))
        self.assertNotIn("<script", html)
        for text in ("<form", "RSS", "All time", "since yesterday"):
            self.assertNotIn(text, html)
        self.assertIn("1 to 3 of 3 vulnerabilities", html)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.get("/feed")[0], 404)
        self.assertNotIn("since yesterday", self.get("/how-we-rank")[1])
        status, _, headers = self.get("/", "page=2")  # there is only one page
        self.assertEqual((status, headers["Location"]), (302, "/"))

    def test_the_filter_decides_what_is_listed(self):
        self.filter.found, self.filter.total = [{"id": "CVE-2026-10002"}, {"id": "CVE-2026-99999"}, {"id": "CVE-2026-10003"}], 53
        html = self.get("/", "q=some+thing&show=exploited,nonsense&time=1y&page=2")[1]
        question = {"q": "some thing", "time": "1y", "show": ["exploited"], "limit": 50, "offset": 50}
        self.assertEqual(self.filter.asked, [("search", question)])
        self.assertLess(html.index("CVE-2026-10002"), html.index("Old flaw"))
        self.assertNotIn("&lt;script&gt;", html)
        self.get("/")
        self.assertEqual(self.filter.asked[-1][1]["time"], "30d")
        self.filter.found, self.filter.total = [], 0
        self.assertIn("Nothing matches", self.get("/", "q=x")[1])

    def test_past_the_last_page(self):
        self.filter.total = 101
        for query, to in (("q=x&page=99&show=new", "/?q=x&show=new&page=3"), ("page=4&time=1y", "/?time=1y&page=3")):
            status, _, headers = self.get("/", query)
            self.assertEqual((status, headers["Location"]), (302, to))
        self.assertEqual(self.get("/", "q=x&page=3")[0], 200)
        self.filter.total = 0
        self.assertEqual(self.get("/", "q=y&page=3")[2]["Location"], "/?q=y")

    def test_search_for_alternatives(self):
        self.assertIn('href="/?q=cisco+or+fortinet+or+citrix"', self.get("/")[1])
        numbers = " or ".join(f"CVE-2026-{n}" for n in range(10001, 10010))
        html = self.get("/", "q=" + numbers.replace(" ", "+"))[1]
        self.assertEqual(self.filter.asked[-1][1]["q"], numbers)  # not cut short
        self.assertIn('href="/feed?q=' + numbers.replace(" ", "+"), html)

    def test_real_filter_program(self):
        f = self.filter_program('{"path": sys.argv[-1], **q}')
        path = str(self.path.resolve())
        for n in "012":  # it keeps running between questions
            self.assertEqual(f.ask("search", q=n), {"path": path, "ask": "search", "q": n})

    def test_a_filter_that_stops_is_started_again(self):
        f = self.filter_program("q")
        f.ask("search")
        first = f.process
        first.kill()
        first.wait()
        with self.assertRaises(data.FilterError):
            f.ask("search")
        with self.assertRaisesRegex(data.FilterError, "in a few seconds"):
            f.ask("search")
        f.started = float("-inf")  # as if those seconds had passed
        self.assertEqual(f.ask("search"), {"ask": "search"})
        self.assertIsNot(f.process, first)

    def test_a_filter_that_fails_only_stops_the_search(self):
        for answer in ('{"error": "not ready"}', "[][0]", '__import__("time").sleep(60)'):
            self.app.filter = self.filter_program(answer, timeout=1)
            with self.assertLogs("web"):
                status, html, headers = self.get("/", "q=x")
            self.assertEqual((status, headers["Retry-After"]), (503, "60"))
            self.assertIn("Search isn't available right now", html_lib.unescape(html))
            self.assertEqual(self.get("/cve/CVE-2026-10003")[0], 200)

    def test_a_busy_filter_is_not_waited_for_forever(self):
        f = self.filter_program("q", timeout=0.1)
        with f.lock, self.assertRaisesRegex(data.FilterError, "busy"):
            f.ask("search")

    def test_waiting_searches_leave_room_for_other_pages(self):
        self.assertLess(data.SEARCHES_AT_ONCE, app.THREADS)
        self.app.filter = f = self.filter_program('{"total": 0, "items": []}')
        for _ in range(data.SEARCHES_AT_ONCE):
            f.places.acquire()
        with self.assertLogs("web") as logs:
            self.assertEqual(self.get("/", "q=x")[0], 503)
        self.assertIn("too many searches at once", logs.output[0])
        self.assertEqual(self.get("/cve/CVE-2026-10003")[0], 200)
        f.places.release()
        self.assertEqual([self.get("/", f"q=x{n}")[0] for n in range(3)], [200] * 3)  # each search gives its place back

    def test_a_file_that_is_being_changed(self):
        """Without WAL mode a reader must wait, not read half of a change."""
        self.app.data.path = path = Path(self.tmp.name, "changing.db")
        shutil.copy(self.path, path)
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        db.execute("BEGIN EXCLUSIVE")
        data.QUERY_SECONDS, usual = 0.1, data.QUERY_SECONDS
        self.addCleanup(setattr, data, "QUERY_SECONDS", usual)
        with self.assertLogs("web"):
            self.assertEqual(self.get("/how-we-rank")[0], 503)
        db.rollback()
        self.assertEqual(self.get("/how-we-rank")[0], 200)

    def test_wal_file_in_a_folder_that_cannot_be_written(self):
        path = Path(self.tmp.name, "wal.db")
        shutil.copy(self.path, path)
        db = sqlite3.connect(path)
        db.execute("PRAGMA journal_mode=WAL")
        db.close()
        self.app.data.path = path
        self.assertEqual(self.get("/how-we-rank")[0], 200)
        self.assertFalse(Path(f"{path}-shm").exists())  # nothing was created next to it

    def test_unknown_facts(self):
        """Another collector may know less than ours."""
        self.set("INSERT INTO epss VALUES('CVE-2026-10003',0.5,NULL)")
        self.set("UPDATE cves SET cvss_version=NULL, cvss_by=NULL WHERE id='CVE-2026-10003'")
        html = self.get("/cve/CVE-2026-10003")[1]
        self.assertIn("CVSS rating of 10.0 out of 10 (critical).<", html)
        self.assertIn("in the next 30 days at 50%.<", html)
        self.set("UPDATE news SET url=NULL")
        self.assertEqual(self.get("/cve/CVE-2026-10001")[0], 200)
        settings = {**SETTINGS, "weights": {"severity": 100}}
        self.set("UPDATE state SET value=? WHERE key='settings'", json.dumps(settings))
        self.assertIn("say how it was scored", self.get("/how-we-rank")[1])

    def test_data_without_an_explanation_of_the_scores(self):
        self.set("DELETE FROM state WHERE key='settings'")
        self.assertEqual(self.get("/")[0], 200)
        self.assertIn("say how it was scored", self.get("/how-we-rank")[1])
        self.assertNotIn("Updated every", self.get("/")[1])
        html = self.get("/cve/CVE-2026-10002")[1]
        self.assertIn("No rating published yet.", html)
        self.assertNotIn("Counted as", html)

    def test_the_wrong_format_is_refused(self):
        self.set("UPDATE state SET value='2' WHERE key='format'")
        with self.assertLogs("web"):
            self.assertEqual(self.get("/")[0], 503)

    def test_before_the_first_scoring(self):
        self.set("DELETE FROM state WHERE key IN ('scored_at','settings','rules')")
        for path in ("/", "/feed", "/how-we-rank", "/cve/CVE-2026-10003"):
            status, html, headers = self.get(path)
            self.assertEqual((status, headers["Retry-After"]), (503, "60"), path)
            self.assertIn("The first download of the data is still running", html)
        self.assertEqual(self.filter.asked, [])
        self.assertEqual((self.get("/health")[0], self.get("/static/style.css")[0]), (200, 200))

    def test_exact_cve_goes_to_its_page(self):
        self.assertEqual(self.get("/", "q=cve-2026-10001")[2]["Location"], "/cve/CVE-2026-10001")
        self.assertEqual(self.get("/cve/cve-2026-10001")[0], 302)

    def test_detail(self):
        html = self.get("/cve/CVE-2026-10003")[1]
        for text in ("Patch it", "ransomware", "10.0 out of 10 (critical)", "We estimate this product is widely used"):
            self.assertIn(text, html)
        self.assertNotIn("javascript:", self.get("/cve/CVE-2026-10001")[1])
        self.assertEqual(self.get("/cve/CVE-2026-99999")[0], 404)

    def test_versions(self):
        page = lambda: self.get("/cve/CVE-2026-10003")[1]
        self.assertNotIn("versions", page() + self.get("/")[1])  # not read yet, so nothing is claimed
        self.set("UPDATE cves SET versions=CASE id WHEN 'CVE-2026-10003' THEN '<b> < 2' ELSE '' END")
        self.set("""INSERT INTO affected VALUES('CVE-2026-10003',0,'Acme','<b>','lib',?,'["2 (fix)"]','unaffected')""",
                 json.dumps([f"1.{n}" for n in range(1, 13)]))
        for n in range(1, 12):
            self.set("INSERT INTO affected VALUES('CVE-2026-10003',?,'Acme',?,'','[]','[]','affected')", n, f"Gadget {n}")
        self.app = app.App(self.path)  # with an empty cache
        self.app.filter = self.filter
        html = page()
        for text in ('<th scope="row">&lt;b&gt; lib</th>', "<summary>2 more</summary><span>1.11</span>", "<span>2 (fix)</span>",
                     "any version not listed", "<summary>2 more products</summary>", "<span>all versions</span>", "Gadget 11"):
            self.assertIn(text, html)
        self.assertIn("The CVE record doesn't list affected versions", self.get("/cve/CVE-2026-10001")[1])
        self.filter.found = [{"id": "CVE-2026-10003"}, {"id": "CVE-2026-10001"}]
        html = self.get("/", "q=x")[1]
        self.assertIn("Affects &lt;b&gt; &lt; 2", html)
        self.assertIn("Affected versions not given", html)
        self.filter.events = [("CVE-2026-10003", "published", now())]
        self.assertIn("Affects <b> < 2. ", ET.fromstring(self.get("/feed", "q=x")[1]).findtext("./channel/item/description"))

    def test_bad_requests(self):
        for path, query in (("/", "page=-1"), ("/", "page=999999999"), ("/", "time=x&show=y"), ("/", "q=%00%ff")):
            self.assertEqual(self.get(path, query)[0], 200)
        self.assertEqual(self.get("/static/../app.py")[0], 404)
        self.assertEqual(self.get("/", method="POST")[0], 405)
        self.assertEqual(self.get("/", "&".join("a=1" for _ in range(50)))[0], 400)

    def test_rules_follow_settings(self):
        self.assertIn("Severity, up to 70 points", self.get("/how-we-rank")[1])

    def test_ready_made_exploit(self):
        self.assertIn("We look at three signs", self.get("/how-we-rank")[1])
        self.app.cache.clear()
        settings = {**SETTINGS, "usage": {**SETTINGS["usage"], "ready_made_exploit": 0.7}}
        self.set("UPDATE state SET value=? WHERE key='settings'", json.dumps(settings))
        self.set("INSERT INTO metasploit VALUES('CVE-2026-10001','exploit/a','https://example.com/a.rb')")
        self.set("INSERT INTO metasploit VALUES('CVE-2026-10002','exploit/b','javascript:alert(1)')")
        rules = self.get("/how-we-rank")[1]
        for text in ("We look at four signs", "has a ready-made exploit: 7 points", "Other exploit code is public: 4 points",
                     "/static/metasploit-license.txt"):
            self.assertIn(text, rules)
        html = self.get("/cve/CVE-2026-10001")[1]
        self.assertIn("has a ready-made exploit.", html)
        self.assertIn('href="https://example.com/a.rb"', html)
        self.assertNotIn("no data on attacks", html)
        self.assertNotIn("javascript:", self.get("/cve/CVE-2026-10002")[1])
        self.filter.found = [{"id": "CVE-2026-10001"}]
        self.assertIn("ready-made exploit in Metasploit", self.get("/")[1])
        self.assertEqual(self.get("/static/metasploit-license.txt")[0], 200)

    def test_missing_data_wording(self):
        for share, detail in ((0.5, "so it gets a middle score for now"), (0, "so it earns no points here")):
            self.app.cache.clear()
            self.set("UPDATE state SET value=? WHERE key='settings'", json.dumps({**SETTINGS, "no_data_share": share}))
            html = self.get("/cve/CVE-2026-10001")[1]
            self.assertEqual(html.count(detail), 1)  # attacks
            self.assertEqual(self.get("/cve/CVE-2026-10003")[1].count(detail), 0)
            for text in ("this part is left out", "Not counted", " of 77.8"):
                self.assertIn(text, html)
            known = self.get("/cve/CVE-2026-10003")[1]
            self.assertNotIn("Not counted", known)
            self.assertIn(" of 70<", known)
            self.assertIn("72 points out of 90 becomes a score of 80", self.get("/how-we-rank")[1])

    def test_sources_and_credits(self):
        html = self.get("/how-we-rank")[1]
        for text in ("CERT-EU advisories", ":15, :35, :55", "not yet", "CC BY 4.0", "Open Government Licence v3.0"):
            self.assertIn(text, html)
        self.assertNotIn("javascript:", html)
        for source in ("certeu", "somewhere-new"):  # a source without a title is shown by its name
            self.set("INSERT INTO news VALUES(?,'9','A story','https://example.org/',0,?)", source, now())
            self.set("INSERT INTO news_cves VALUES(?,'9','CVE-2026-10002')", source)
        html = self.get("/cve/CVE-2026-10002")[1]
        for text in ("2 stories and advisories", "CERT-EU advisories, ", "somewhere-new, "):
            self.assertIn(text, html)

    def test_stale_warning(self):
        self.assertIn("We haven't been able to update: CERT-EU advisories.", self.get("/")[1])

    def feed(self, query=""):
        status, body, headers = self.get("/feed", query)
        self.assertEqual(status, 200)
        self.assertIn("application/rss+xml", headers["Content-Type"])
        return ET.fromstring(body.encode()), headers

    def test_feed_events(self):
        old, new = "2010-01-01T00:00:00Z", now()
        self.filter.events = [
            ("CVE-2026-10001", "news", new), ("CVE-2026-99999", "published", new), ("CVE-2026-10002", "published", "nonsense"),
            ("CVE-2026-10003", "attacks", "2010-02-01"), ("CVE-2026-10003", "published", old)]
        root = self.feed("q=x&show=news,changed")[0]
        guids = [guid.text for guid in root.iter("guid")]
        self.assertEqual(guids, ["CVE-2026-10001-news", "CVE-2026-10003-attacks", "CVE-2026-10003-published"])
        self.assertEqual(self.filter.asked, [("events", {"q": "x", "show": ["news"], "limit": 200})])

    def test_feed_is_safe_xml(self):
        self.set("UPDATE cves SET description=? WHERE id='CVE-2026-10001'", "bad \x01\x0b & <b>")
        self.filter.events = [("CVE-2026-10001", "published", now())]
        root = self.feed("q=script")[0]
        self.assertIn("<script>", root.find("channel/item/title").text)
        self.assertIn("bad  & <b>", root.find("channel/item/description").text)
        self.feed("q=%01%3C%26%22")

    def test_feed_links_and_etag(self):
        self.filter.events = [("CVE-2026-10003", "published", now())]
        visitor = {"HTTP_HOST": "vulns.example", "wsgi.url_scheme": "https"}
        _, body, headers = self.get("/feed", "q=old", **visitor)
        self.assertIn("<link>https://vulns.example/cve/CVE-2026-10003</link>", body)
        self.assertIn("http://localhost/cve/", self.get("/feed", "q=old", HTTP_HOST="a/<b>")[1])
        status, body, _ = self.get("/feed", "q=old", HTTP_IF_NONE_MATCH=headers["ETag"], **visitor)
        self.assertEqual((status, body), (304, ""))

    def test_pages_point_to_the_feed(self):
        html = self.get("/", "q=old&show=exploited")[1]
        self.assertEqual(html.count('href="/feed?q=old&amp;show=exploited"'), 2)
        self.assertNotIn('href="/feed', self.get("/")[1])

    def test_whats_changed(self):
        self.filter.since = now()
        self.filter.found = [
            {"id": "CVE-2026-10001", "new": True}, {"id": "CVE-2026-10002", "rise": 15}, {"id": "CVE-2026-10003", "rise": 2}]
        off = self.get("/")[1]
        self.assertIn("since yesterday: off", off)
        self.assertNotIn('class="tag"', off)
        html = self.get("/", "show=changed")[1]
        for text in ("since yesterday: on", "We started tracking",
                     '<b class="tag">New</b> CVE-2026-10001', '<b class="tag">Up 15 points</b> CVE-2026-10002'):
            self.assertIn(text, html)
        self.assertEqual(html.count('class="tag"'), 2)
        self.assertIn('href="/feed?q=gizmo"', self.get("/", "q=gizmo&show=changed")[1])
        self.assertNotIn('href="/feed', html)


if __name__ == "__main__":
    unittest.main()

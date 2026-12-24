"""Run with: python3 -m unittest test_app"""
import datetime as dt, json, sqlite3, sys, tempfile, unittest
import xml.etree.ElementTree as ET
from pathlib import Path
import app, data

HERE = Path(__file__).parent
SCHEMA = (HERE.parent / "format/schema.sql").read_text()
SETTINGS = {"weights": {"severity": 70, "usage": 10, "prevalence": 10, "publicity": 10}, "unscored_severity": 5.0, "no_data_share": 0.5,
            "usage": {"confirmed_attacks": 1.0, "public_exploit": 0.4, "epss_factor": 0.9}, "publicity": {"half_life_days": 3, "window_days": 30},
            "cycle_minutes": 20, "minute_offsets": {"cve": 0, "certeu": 15}}
now = lambda: dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
FILTER = """
import json, sys
for line in sys.stdin:
    q = json.loads(line)
    print(json.dumps(ANSWERS), flush=True)
"""


class StandIn:
    """Stands in for a filter: remembers the questions and gives the answers it was told to give."""
    def __init__(self):
        self.asked, self.found, self.events, self.since = [], [], [], None

    def ask(self, kind, **question):
        self.asked.append((kind, question))
        if kind == "events":
            return {"items": [{"id": i, "kind": k, "at": at} for i, k, at in self.events]}
        return {"total": len(self.found), "rises_since": self.since, "items": [{"new": False, "rise": 0, **i} for i in self.found]}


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
        db.executemany("INSERT INTO sources VALUES(?,?,?,?,?)", [("cve", "CVE List", "https://www.cve.org/", "CVE details", today), ("certeu", "CERT-EU advisories", "javascript:x", "Publicity", None)])
        db.executemany("INSERT INTO state VALUES(?,?)", [("format", "1"), ("scored_at", today), ("rules", "a"), ("settings", json.dumps(SETTINGS))])
        db.commit()

    def setUp(self):
        self.app = app.App(self.path)
        self.app.filter = self.filter = StandIn()

    def set(self, sql, *args):
        """Change the data for one test."""
        before = list(self.db.iterdump())
        self.db.execute(sql, args)
        self.db.commit()
        def undo():
            self.db.executescript("PRAGMA writable_schema=0;" + "".join(f"DELETE FROM {t};" for t in ("cves", "kev", "news", "news_cves", "sources", "state")) + "".join(x for x in before if x.startswith("INSERT")))
        self.addCleanup(undo)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.tmp.cleanup()

    def get(self, path, query="", method="GET"):
        out = {}
        body = b"".join(self.app({"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query}, lambda s, h: out.update(status=int(s[:3]), headers=dict(h))))
        return out["status"], body.decode(), out["headers"]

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
        self.assertEqual(self.get("/", "page=2")[0], 200)

    def test_the_filter_decides_what_is_listed(self):
        self.filter.found = [{"id": "CVE-2026-10002"}, {"id": "CVE-2026-99999"}, {"id": "CVE-2026-10003"}]
        html = self.get("/", "q=some+thing&show=exploited,nonsense&time=1y&page=2")[1]
        self.assertEqual(self.filter.asked, [("search", {"q": "some thing", "time": "1y", "show": ["exploited"], "limit": 50, "offset": 50})])
        self.assertLess(html.index("CVE-2026-10002"), html.index("Old flaw"))
        self.assertNotIn("&lt;script&gt;", html)
        self.get("/")
        self.assertEqual(self.filter.asked[-1][1]["time"], "30d")
        self.filter.found = []
        self.assertIn("Nothing matches", self.get("/", "q=x")[1])

    def test_real_filter_program(self):
        program = Path(self.tmp.name, "f.py")
        ask = lambda body, timeout=10: data.Filter([sys.executable, str(program)], self.path, timeout)
        program.write_text(FILTER.replace("ANSWERS", '{"path": sys.argv[-1], **q}'))
        f = ask("")
        self.assertEqual([f.ask("search", q=str(n)) for n in range(3)], [{"path": str(self.path.resolve()), "ask": "search", "q": str(n)} for n in range(3)])
        first = f.process
        first.kill()
        f.started = float("-inf")
        with self.assertRaises(data.FilterError):
            f.ask("search")
        self.assertEqual(f.ask("search")["ask"], "search")  # it was started again
        self.assertIsNot(f.process, first)
        f.stop()
        for body in ('{"error": "not ready"}', '[][0]', '__import__("time").sleep(60)'):
            program.write_text(FILTER.replace("json.dumps(ANSWERS)", "json.dumps(%s)" % body))
            f = ask("", 1)
            self.app.filter = f
            with self.assertLogs("web"):
                status, html, headers = self.get("/", "q=x")
            self.assertEqual((status, headers["Retry-After"]), (503, "60"))
            self.assertIn("Search isn't available right now", html)
            self.assertEqual(self.get("/cve/CVE-2026-10003")[0], 200)
            f.stop()

    def test_data_without_an_explanation_of_the_scores(self):
        self.set("DELETE FROM state WHERE key='settings'")
        self.assertEqual(self.get("/")[0], 200)
        self.assertIn("say how it was scored", self.get("/how-we-rank")[1])
        html = self.get("/cve/CVE-2026-10002")[1]
        self.assertIn("No rating published yet.", html)
        self.assertNotIn("Counted as", html)

    def test_the_wrong_format_is_refused(self):
        self.set("UPDATE state SET value='2' WHERE key='format'")
        with self.assertLogs("web"):
            self.assertEqual(self.get("/")[0], 503)

    def test_exact_cve_goes_to_its_page(self):
        self.assertEqual(self.get("/", "q=cve-2026-10001")[2]["Location"], "/cve/CVE-2026-10001")
        self.assertEqual(self.get("/cve/cve-2026-10001")[0], 302)

    def test_detail(self):
        html = self.get("/cve/CVE-2026-10003")[1]
        for text in ("Patch it", "ransomware", "10.0 out of 10 (critical)", "We estimate this product is widely used"):
            self.assertIn(text, html)
        self.assertNotIn("javascript:", self.get("/cve/CVE-2026-10001")[1])
        self.assertEqual(self.get("/cve/CVE-2026-99999")[0], 404)

    def test_bad_requests(self):
        for path, query in (("/", "page=-1"), ("/", "page=999999999"), ("/", "time=x&show=y"), ("/", "q=%00%ff")):
            self.assertEqual(self.get(path, query)[0], 200)
        self.assertEqual(self.get("/static/../app.py")[0], 404)
        self.assertEqual(self.get("/", method="POST")[0], 405)
        self.assertEqual(self.get("/", "&".join("a=1" for _ in range(50)))[0], 400)

    def test_rules_follow_settings(self):
        self.assertIn("Severity, up to 70 points", self.get("/how-we-rank")[1])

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
        for source in ("certeu", "somewhere-new"):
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
        self.filter.events = [("CVE-2026-10001", "news", new), ("CVE-2026-99999", "published", new), ("CVE-2026-10002", "published", "nonsense"),
                              ("CVE-2026-10003", "attacks", "2010-02-01"), ("CVE-2026-10003", "published", old)]
        root = self.feed("q=x&show=news,changed")[0]
        self.assertEqual([g.text for g in root.iter("guid")], ["CVE-2026-10001-news", "CVE-2026-10003-attacks", "CVE-2026-10003-published"])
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
        def ask(**extra):
            out = {}
            body = b"".join(self.app({"REQUEST_METHOD": "GET", "PATH_INFO": "/feed", "QUERY_STRING": "q=old", **extra}, lambda s, h: out.update(status=s, **dict(h))))
            return out, body.decode()
        out, body = ask(HTTP_HOST="vulns.example", **{"wsgi.url_scheme": "https"})
        self.assertIn("<link>https://vulns.example/cve/CVE-2026-10003</link>", body)
        self.assertIn("http://localhost/cve/", ask(HTTP_HOST="a/<b>")[1])
        again, body = ask(HTTP_HOST="vulns.example", HTTP_IF_NONE_MATCH=out["ETag"], **{"wsgi.url_scheme": "https"})
        self.assertEqual((again["status"], body), ("304 Not Modified", ""))

    def test_pages_point_to_the_feed(self):
        html = self.get("/", "q=old&show=exploited")[1]
        self.assertEqual(html.count('href="/feed?q=old&amp;show=exploited"'), 2)
        self.assertNotIn('href="/feed', self.get("/")[1])

    def test_whats_changed(self):
        self.filter.since = now()
        self.filter.found = [{"id": "CVE-2026-10001", "new": True}, {"id": "CVE-2026-10002", "rise": 15}, {"id": "CVE-2026-10003", "rise": 2}]
        off = self.get("/")[1]
        self.assertIn("since yesterday: off", off)
        self.assertNotIn('class="tag"', off)
        html = self.get("/", "show=changed")[1]
        for text in ("since yesterday: on", '<b class="tag">New</b> CVE-2026-10001', '<b class="tag">Up 15 points</b> CVE-2026-10002', "We started tracking"):
            self.assertIn(text, html)
        self.assertEqual(html.count('class="tag"'), 2)
        self.assertIn('href="/feed?q=gizmo"', self.get("/", "q=gizmo&show=changed")[1])
        self.assertNotIn('href="/feed', html)


if __name__ == "__main__":
    unittest.main()

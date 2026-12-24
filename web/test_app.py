"""Run with: python3 -m unittest test_app   (needs the collector folder next to this one)"""
import sys, tempfile, unittest
import xml.etree.ElementTree as ET
from pathlib import Path
HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "collector"))
import app, collector


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        path = Path(cls.tmp.name, "t.db")
        cls.db = db = collector.open_db(path)
        cls.settings = HERE.parent / "collector/settings.json"
        today = collector.iso(collector.now())
        cve = lambda n, title, cvss, when, text="": (f"CVE-2026-{n}", title, "Acme", "Widget", text, when, when, cvss, "3.1" if cvss else None, "CNA", None, None, None, None)
        collector.save_cves(db, [cve(10001, "<script>alert(1)</script>", 9.8, today), cve(10002, "", None, today, "Overflow in gizmo parser"),
                                 cve(10003, "Old flaw", 10, "2010-01-01T00:00:00Z")])
        db.execute("INSERT INTO kev VALUES('CVE-2026-10003','Old','2010-02-01','2010-03-01','Known','Patch it')")
        db.execute("INSERT INTO news VALUES('hn','1','Bad link','javascript:alert(1)',1,?)", (today,))
        db.execute("INSERT INTO news_cves VALUES('hn','1','CVE-2026-10001')")
        db.execute("UPDATE cves SET score=cvss*7, severity_pts=cvss*7, last_activity=substr(published,1,10)")
        db.execute("UPDATE cves SET score=35, severity_pts=35 WHERE cvss IS NULL")
        db.execute("UPDATE cves SET prevalence_pts=8, prevalence_note='Estimated to be widely used' WHERE id='CVE-2026-10003'")
        db.commit()
        cls.app = app.App(path, cls.settings)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.tmp.cleanup()

    def get(self, path, query="", method="GET"):
        out = {}
        body = b"".join(self.app({"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query}, lambda s, h: out.update(status=int(s[:3]), headers=dict(h))))
        return out["status"], body.decode(), out["headers"]

    def test_default_list_is_recent_and_escaped(self):
        status, html, headers = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("Old flaw", html)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertIn("Old flaw", self.get("/", "time=all")[1])

    def test_search_covers_all_time_and_description(self):
        self.assertIn("Old flaw", self.get("/", "q=old")[1])
        self.assertIn("CVE-2026-10002", self.get("/", "q=GIZ")[1])
        self.assertIn("Nothing matches", self.get("/", "q=%22%27)*")[1])

    def test_exact_cve_goes_to_its_page(self):
        self.assertEqual(self.get("/", "q=cve-2026-10001")[2]["Location"], "/cve/CVE-2026-10001")
        self.assertEqual(self.get("/cve/cve-2026-10001")[0], 302)

    def test_filters(self):
        html = self.get("/", "show=exploited&time=all")[1]
        self.assertIn("Old flaw", html)
        self.assertNotIn("CVE-2026-10001", html)
        self.assertIn("CVE-2026-10002", self.get("/", "show=unscored")[1])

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
        original, cfg = self.app.data.settings, self.app.data.settings()
        try:
            for share, detail in ((0.5, "so it gets a middle score for now"), (0, "so it earns no points here")):
                self.app.cache.clear()
                self.app.data.settings = lambda: {**cfg, "no_data_share": share}
                html = self.get("/cve/CVE-2026-10001")[1]
                self.assertEqual(html.count(detail), 1)  # attacks
                self.assertEqual(self.get("/cve/CVE-2026-10003")[1].count(detail), 0)
                for text in ("this part is left out", "Not counted", " of 77.8"):
                    self.assertIn(text, html)
                known = self.get("/cve/CVE-2026-10003")[1]
                self.assertNotIn("Not counted", known)
                self.assertIn(" of 70<", known)
                self.assertIn("72 points out of 90 becomes a score of 80", self.get("/how-we-rank")[1])
        finally:
            self.app.data.settings = original
            self.app.cache.clear()

    def test_sources_and_credits(self):
        html = self.get("/how-we-rank")[1]
        for text in ("CERT-EU advisories", "UK NCSC", "CISA advisories", "CC BY 4.0", "Open Government Licence v3.0"):
            self.assertIn(text, html)
        self.assertNotIn("The Hacker News", html)
        when = collector.iso(collector.now())
        for source in ("certeu", "somewhere-new"):
            self.db.execute("INSERT INTO news VALUES(?,'9','A story','https://example.org/',0,?)", (source, when))
            self.db.execute("INSERT INTO news_cves VALUES(?,'9','CVE-2026-10002')", (source,))
        self.db.commit()
        self.app.cache.clear()
        html = self.get("/cve/CVE-2026-10002")[1]
        for text in ("2 stories and advisories", "CERT-EU advisories, ", "somewhere-new, "):
            self.assertIn(text, html)

    def feed(self, query=""):
        status, body, headers = self.get("/feed", query)
        self.assertEqual(status, 200)
        self.assertIn("application/rss+xml", headers["Content-Type"])
        return ET.fromstring(body.encode()), headers

    def test_feed_events(self):
        guids = lambda query: [g.text for g in self.feed(query)[0].iter("guid")]
        self.assertEqual(guids("q=old"), ["CVE-2026-10003-attacks", "CVE-2026-10003-published"])
        self.assertEqual(guids("show=exploited"), ["CVE-2026-10003-attacks"])
        self.assertIn("CVE-2026-10001-news", guids("show=news"))
        self.assertEqual(guids("q=nosuchthing"), [])
        self.assertEqual(guids("q=%22%27)*"), [])
        self.assertEqual(guids("q=acme&show=unscored"), ["CVE-2026-10002-published"])
        self.assertEqual(len(guids("")), 4)

    def test_feed_is_safe_xml(self):
        self.db.execute("UPDATE cves SET description='bad \x01\x0b & <b>' WHERE id='CVE-2026-10001'")
        self.db.commit()
        self.app.cache.clear()
        root = self.feed("q=script")[0]
        self.assertIn("<script>", root.find("channel/item/title").text)
        self.assertIn("bad  & <b>", root.find("channel/item/description").text)
        self.feed("q=%01%3C%26%22")

    def test_feed_links_and_etag(self):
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
        db = self.db
        old = db.execute("SELECT id,published,score FROM cves").fetchall()
        when = collector.iso(collector.now())
        try:
            db.execute("UPDATE cves SET published='2020-01-01T00:00:00Z' WHERE id='CVE-2026-10002'")
            db.executemany("INSERT INTO rises VALUES(?,?,?)", [("CVE-2026-10002", when, 20), ("CVE-2026-10002", when + "x", 34), ("CVE-2026-10003", when, 66)])
            db.execute("INSERT OR REPLACE INTO state VALUES('rises_since',?)", (when,))
            db.commit()
            self.app.cache.clear()
            off = self.get("/")[1]
            self.assertIn("since yesterday: off", off)
            self.assertNotIn('class="tag"', off)
            html = self.get("/", "show=changed")[1]
            for text in ("since yesterday: on", '<b class="tag">New</b> CVE-2026-10001', '<b class="tag">Up 15 points</b> CVE-2026-10002', "We started tracking"):
                self.assertIn(text, html)
            self.assertNotIn("Old flaw", html)
            self.assertIn('href="/feed?q=gizmo"', self.get("/", "q=gizmo&show=changed")[1])
            self.assertNotIn('href="/feed', html)
        finally:
            db.executemany("UPDATE cves SET published=?2, score=?3 WHERE id=?1", old)
            db.execute("DELETE FROM rises")
            db.commit()
            self.app.cache.clear()

    def test_search_index_follows_changes(self):
        self.db.execute("UPDATE cves SET title='Zebra' WHERE id='CVE-2026-10002'")
        n = lambda w: self.db.execute("SELECT count(*) FROM cves_fts WHERE cves_fts MATCH ?", (w,)).fetchone()[0]
        self.assertEqual(n("zebra"), 1)
        self.db.rollback()
        self.assertEqual(n("zebra"), 0)


if __name__ == "__main__":
    unittest.main()

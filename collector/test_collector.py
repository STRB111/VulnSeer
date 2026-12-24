import json, sqlite3, unittest
from pathlib import Path
from unittest import mock
import collector as c

CFG = json.loads(Path(__file__).with_name("settings.json").read_text())


class Tests(unittest.TestCase):
    def test_severity_is_heaviest(self):
        self.assertEqual(c.score_parts(CFG, 10, "active", True, 1, [], 0.5), (70, 10, 0, 5))
        self.assertEqual(c.score_parts(CFG, None, None, False, None, [], 0.5), (35, 5, 0, 5))

    def test_only_missing_data_gets_the_middle_value(self):
        points = lambda *a: c.score_parts(CFG, 0, *a)
        self.assertEqual(points("none", False, None, [], 0), (0, 0, 0, 0))
        self.assertEqual(points(None, False, 0.0, [], 0), (0, 0, 0, 0))
        self.assertEqual(points(None, False, None, [], 0), (0, 5, 0, 0))

    def test_without_user_data_the_rest_is_scored_out_of_90(self):
        known = c.score_parts(CFG, 9, "active", False, 0, [("cisa", 0, 0, 1)], 0)
        left_out = c.score_parts(CFG, 9, "active", False, 0, [("cisa", 0, 0, 1)], None)
        self.assertIsNone(left_out[3])
        for a, b in zip(known[:3], left_out[:3]):
            self.assertAlmostEqual(b, a / 90 * 100, 1)
        self.assertAlmostEqual(sum(c.score_parts(CFG, 10, "active", True, 1, [("hn", 0, 9000, 1)], None)[:3]), 100)

    def test_usage_takes_highest_signal(self):
        self.assertEqual(c.score_parts(CFG, 0, "poc", False, 0.1, [], 0)[1], 4)
        self.assertEqual(c.score_parts(CFG, 0, "poc", False, 1.0, [], 0)[1], 9)

    def test_publicity_fades_and_is_capped(self):
        fresh, old = (c.score_parts(CFG, 0, None, False, 0, [("cisa", d, 0, 1)], 0)[2] for d in (0, 6))
        self.assertGreater(fresh, old)
        self.assertEqual(c.score_parts(CFG, 0, None, False, 0, [("hn", 0, 9000, 1)], 0)[2], 10)
        self.assertEqual(c.score_parts(CFG, 0, None, False, 0, [("cisa", 31, 0, 1)])[2], 0)

    def test_a_story_is_shared_between_the_cves_it_names(self):
        points = lambda named: c.score_parts(CFG, 0, "none", False, 0, [("cisa", 0, 0, named)], 0)[2]
        self.assertGreater(points(1), points(4))
        self.assertEqual(points(4), c.score_parts(CFG, 0, "none", False, 0, [("hn", 0, 0, 1)], 0)[2])

    def test_feed(self):
        self.assertEqual(c.iso(c.feed_date("Mon, 21 Dec 2026 16:48:57 CET")), "2026-12-21T15:48:57Z")
        self.assertEqual(c.iso(c.feed_date("Fri, 18 Dec 26 12:00:00 +0000")), "2026-12-18T12:00:00Z")
        db = sqlite3.connect(":memory:")
        db.executescript(c.SCHEMA)
        db.execute("INSERT INTO news VALUES('thn','x','t','https://x',0,'2026-12-01T00:00:00Z')")
        page = "https://cert.europa.eu/a"
        feed = f"<rss><channel><item><title>T</title><link>{page}</link><pubDate>{c.email.utils.format_datetime(c.now())}</pubDate></item></channel></rss>"
        with mock.patch.object(c, "fetch", side_effect=lambda url, *_: b"see CVE-2026-0001" if url == page else feed.encode()) as fetch, mock.patch.object(c.time, "sleep"):
            c.update_feed(db, CFG, "certeu")
            c.update_feed(db, CFG, "certeu")
        self.assertEqual(fetch.call_count, 3)
        c.forget_old_sources(db)
        self.assertEqual(db.execute("SELECT source,cve FROM news JOIN news_cves USING(source,key)").fetchall(), [("certeu", "CVE-2026-0001")])

    def test_change_log_split_across_chunks(self):
        data = json.dumps([{"fetchTime": f"2026-01-0{n}", "new": [{"t": "é]["}]} for n in (4, 3, 2, 1)], ensure_ascii=False).encode()
        chunks = lambda: (data[i:i + 3] for i in range(0, len(data), 3))
        entries, reached = c.read_changes(chunks(), "2026-01-02")
        self.assertEqual(([e["fetchTime"] for e in entries], reached), (["2026-01-04", "2026-01-03"], True))
        self.assertFalse(c.read_changes(chunks(), "2025-01-01")[1])
        with self.assertRaises(ValueError):
            c.read_changes([data[:20]], "2025-01-01")

    def test_schedule_is_staggered(self):
        runs = sorted(c.next_run(1_200_000, o, 20) for o in CFG["minute_offsets"].values())
        self.assertGreaterEqual(min(b - a for a, b in zip(runs, runs[1:])), 120)
        self.assertEqual(set(CFG["minute_offsets"]), set(c.SOURCES))
        self.assertEqual(c.next_run(1200, 0, 20), 2400)

    def test_prevalence(self):
        db = sqlite3.connect(":memory:")
        db.executescript(c.SCHEMA)
        db.executemany("INSERT INTO installs VALUES(?,?,?)", [("wordpress", "x", 100000), ("debian", "dpkg", 100), ("debian", "curl", 25)])
        p = c.Prevalence(db)
        self.assertEqual(p.of("A", "X", "wordpress", "x", None), (0.6, "Active on 100,000+ WordPress sites"))
        self.assertEqual(p.of("curl", "curl", "debian", "curl", None)[0], 0.4)
        self.assertEqual(p.of("Microsoft", "Windows 11", None, None, None)[0], 1)
        self.assertEqual(p.of("n/a", "n/a", None, None, "Cisco IOS Vulnerability")[0], 0.8)
        self.assertEqual(p.of("Nobody", "Thing", None, None, None), (None, None))

    def test_rises_are_recorded_unless_the_rules_changed(self):
        db = sqlite3.connect(":memory:")
        db.executescript(c.SCHEMA)
        db.execute("INSERT INTO cves(id,cvss,published,vendor,product) VALUES('CVE-2026-0001',5,'2026-12-01T00:00:00Z','a','b')")
        rises = lambda: db.execute("SELECT id,score FROM rises").fetchall()
        c.rescore(db, CFG)
        before = db.execute("SELECT score FROM cves").fetchone()[0]
        self.assertEqual(rises(), [])
        db.execute("UPDATE cves SET cvss=9")
        c.rescore(db, CFG)
        self.assertEqual(rises(), [("CVE-2026-0001", before)])
        c.rescore(db, {**CFG, "cycle_minutes": 10})
        self.assertEqual(len(rises()), 1)
        c.rescore(db, {**CFG, "unscored_severity": 6})
        self.assertEqual(rises(), [])
        db.execute("UPDATE cves SET cvss=9.5")
        c.rescore(db, {**CFG, "unscored_severity": 6})
        self.assertEqual(len(rises()), 1)
        with mock.patch.object(c, "FORMULA", c.FORMULA + 1):
            c.rescore(db, {**CFG, "unscored_severity": 6})
            self.assertEqual(rises(), [])
        c.rescore(db, {**CFG, "unscored_severity": 6})
        db.execute("INSERT INTO rises VALUES('x','2020-01-01T00:00:00Z',1)")
        db.execute("UPDATE cves SET cvss=2")
        c.rescore(db, {**CFG, "unscored_severity": 6})
        self.assertEqual(rises(), [])

    def test_find_package(self):
        self.assertEqual(c.find_package({"packageURL": "pkg:pypi/Django_CRM@1"}), ("pypi", "django-crm"))
        self.assertEqual(c.find_package({"collectionURL": "https://wordpress.org/plugins", "packageName": "abc"}), ("wordpress", "abc"))
        self.assertEqual(c.find_package({"vendor": "curl", "product": "curl"}), ("debian", "curl"))
        self.assertEqual(c.find_package({"vendor": "acme", "product": "curl"}), (None, None))

    def test_startup_retries_only_what_failed(self):
        calls = []
        def fake(db, cfg, name):
            calls.append(name)
            return name != "cve" or calls.count("cve") == 3
        with mock.patch.object(c, "update", fake):
            c.first_updates(None, CFG, waits=(0, 0, 0))
        self.assertEqual(calls, [*c.SOURCES, "cve", "cve"])

    def test_rejected_and_ratings(self):
        rec = {"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"}, "containers": {
            "cna": {"metrics": [{"cvssV3_1": {"baseScore": 7}}, {"cvssV4_0": {"baseScore": 9}}]},
            "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 5}}, {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}]}}}]}]}}
        row = c.parse_cve(rec)
        self.assertEqual((row[7], row[8], row[9], row[10]), (9, "4.0", "CNA", "poc"))
        rec["cveMetadata"]["state"] = "REJECTED"
        self.assertIsNone(c.parse_cve(rec))


if __name__ == "__main__":
    unittest.main()

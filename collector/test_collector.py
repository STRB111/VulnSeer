import email.utils
import gzip
import io
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import collector
import database
import ranker
import sources

CFG = json.loads(Path(__file__).with_name("settings.json").read_text())


class Tests(unittest.TestCase):
    def test_severity_is_heaviest(self):
        self.assertEqual(ranker.score_parts(CFG, 10, "active", True, 1, [], 0.5), (70, 10, 0, 5))
        self.assertEqual(ranker.score_parts(CFG, None, None, False, None, [], 0.5), (35, 5, 0, 5))

    def test_only_missing_data_gets_the_middle_value(self):
        points = lambda *a: ranker.score_parts(CFG, 0, *a)
        self.assertEqual(points("none", False, None, [], 0), (0, 0, 0, 0))
        self.assertEqual(points(None, False, 0.0, [], 0), (0, 0, 0, 0))
        self.assertEqual(points(None, False, None, [], 0), (0, 5, 0, 0))

    def test_without_user_data_the_rest_is_scored_out_of_90(self):
        known = ranker.score_parts(CFG, 9, "active", False, 0, [("cisa", 0, 0, 1)], 0)
        left_out = ranker.score_parts(CFG, 9, "active", False, 0, [("cisa", 0, 0, 1)], None)
        self.assertIsNone(left_out[3])
        for a, b in zip(known[:3], left_out[:3]):
            self.assertAlmostEqual(b, a / 90 * 100, 1)
        self.assertAlmostEqual(sum(ranker.score_parts(CFG, 10, "active", True, 1, [("hn", 0, 9000, 1)], None)[:3]), 100)

    def test_usage_takes_highest_signal(self):
        self.assertEqual(ranker.score_parts(CFG, 0, "poc", False, 0.1, [], 0)[1], 4)
        self.assertEqual(ranker.score_parts(CFG, 0, "poc", False, 1.0, [], 0)[1], 9)

    def test_a_ready_made_exploit_is_between_public_code_and_attacks(self):
        points = lambda exploitation, kev, epss: ranker.score_parts(CFG, 0, exploitation, kev, epss, [], 0, True)[1]
        self.assertEqual(points("poc", False, 0.1), 7)
        self.assertEqual(points(None, False, None), 7)  # this is data on attacks, so not the middle value
        self.assertEqual(points("poc", False, 1.0), 9)
        self.assertEqual(points("poc", True, 0.1), 10)

    def test_metasploit(self):
        module = lambda name, rank, *references, type="exploit": {
            "type": type, "rank": rank, "fullname": name, "path": f"/modules/{name}.rb", "references": references}
        modules = [module("b", 300, "CVE-2026-0001", "URL-https://x/CVE-2026-0009"), module("c", 600, "CVE-2026-0001 "),
                   module("d", 600, "cve-2026-0001", "CVE-2026-0002"), module("scan", 600, "CVE-2026-0003", type="auxiliary")]
        db = sqlite3.connect(":memory:")
        db.executescript(database.SCHEMA)
        db.executemany("INSERT INTO cves(id,cvss,vendor,product) VALUES(?,0,'','')", [("CVE-2026-0002",), ("CVE-2026-0003",)])
        answer = json.dumps(dict(enumerate(modules))).encode(), "tag"
        with mock.patch.object(sources, "fetch_if_changed", return_value=answer):
            with self.assertRaises(ValueError):  # too few to be the whole list
                sources.update_metasploit(db, CFG)
            with mock.patch.object(sources, "MIN_EXPLOITS", 2):
                sources.update_metasploit(db, CFG)
        page = "https://github.com/rapid7/metasploit-framework/blob/master/modules/"
        self.assertEqual(db.execute("SELECT * FROM metasploit ORDER BY id").fetchall(),
                         [("CVE-2026-0001", "c", page + "c.rb"), ("CVE-2026-0002", "d", page + "d.rb")])
        ranker.rescore(db, CFG)
        shares = [round(p * .9, 1) for p, in db.execute("SELECT usage_pts FROM cves ORDER BY id")]  # without user data
        self.assertEqual(shares, [7, 5])

    def test_publicity_fades_and_is_capped(self):
        fresh, old = (ranker.score_parts(CFG, 0, None, False, 0, [("cisa", d, 0, 1)], 0)[2] for d in (0, 6))
        self.assertGreater(fresh, old)
        self.assertEqual(ranker.score_parts(CFG, 0, None, False, 0, [("hn", 0, 9000, 1)], 0)[2], 10)
        self.assertEqual(ranker.score_parts(CFG, 0, None, False, 0, [("cisa", 31, 0, 1)])[2], 0)

    def test_a_story_is_shared_between_the_cves_it_names(self):
        points = lambda named: ranker.score_parts(CFG, 0, "none", False, 0, [("cisa", 0, 0, named)], 0)[2]
        self.assertGreater(points(1), points(4))
        self.assertEqual(points(4), ranker.score_parts(CFG, 0, "none", False, 0, [("hn", 0, 0, 1)], 0)[2])

    def test_feed(self):
        self.assertEqual(database.iso(sources.feed_date("Mon, 21 Dec 2026 16:48:57 CET")), "2026-12-21T15:48:57Z")
        self.assertEqual(database.iso(sources.feed_date("Fri, 18 Dec 26 12:00:00 +0000")), "2026-12-18T12:00:00Z")
        db = sqlite3.connect(":memory:")
        db.executescript(database.SCHEMA)
        db.execute("INSERT INTO news VALUES('thn','x','t','https://x',0,'2026-12-01T00:00:00Z')")
        page = "https://cert.europa.eu/a"
        feed = f"<rss><channel><item><title>T</title><link>{page}</link><pubDate>{email.utils.format_datetime(database.now())}</pubDate></item></channel></rss>"
        with mock.patch.object(sources, "fetch", side_effect=lambda url, *_: b"see CVE-2026-0001" if url == page else feed.encode()) as fetch, mock.patch.object(sources.time, "sleep"):
            sources.update_feed(db, CFG, "certeu")
            sources.update_feed(db, CFG, "certeu")
        self.assertEqual(fetch.call_count, 3)
        sources.register_sources(db)
        self.assertEqual(db.execute("SELECT source,cve FROM news JOIN news_cves USING(source,key)").fetchall(), [("certeu", "CVE-2026-0001")])

    def test_one_bad_item_does_not_stop_a_feed(self):
        db = sqlite3.connect(":memory:")
        db.executescript(database.SCHEMA)
        db.execute("INSERT INTO pages VALUES('https://cert.europa.eu/old','2020-01-01')")
        today = email.utils.format_datetime(database.now())
        item = "<item><title>{0}</title><link>https://cert.europa.eu/{0}</link><pubDate>{1}</pubDate></item>".format
        feed = lambda *items: ("<rss><channel>" + "".join(items) + "</channel></rss>").encode()

        def update(body):
            def fetch(url, *_):
                if url.endswith("/broken"):
                    raise EOFError("cut off")
                return body if url == sources.FEEDS["certeu"][0] else b"see CVE-2026-0001"
            with mock.patch.object(sources, "fetch", fetch), mock.patch.object(sources.time, "sleep"), self.assertLogs("collector"):
                return sources.update_feed(db, CFG, "certeu")

        note = update(feed(item("undated", ""), item("odd", "yesterday"), item("broken", today), item("good", today)))
        self.assertEqual(note, "1 advisories naming a CVE, 1 pages to retry")
        self.assertEqual(db.execute("SELECT url FROM pages").fetchall(), [("https://cert.europa.eu/good",)])
        with self.assertRaises(ValueError):
            update(feed(item("undated", "")))

    def test_full_download_removes_rejected_cves(self):
        def zipped(files):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as z:
                for name, body in files.items():
                    z.writestr(name, body)
            return out.getvalue()
        record = lambda cve, state: json.dumps({"cveMetadata": {"cveId": cve, "state": state}, "containers": {"cna": {}}})
        files = {f"cves/2026/0xxx/{cve}.json": record(cve, state)
                 for cve, state in (("CVE-2026-0001", "PUBLISHED"), ("CVE-2026-0002", "REJECTED"))}
        download = zipped({"cves.zip": zipped({**files, "cves/deltaLog.json": "[]"})})
        with tempfile.TemporaryDirectory() as tmp:
            db = database.open_db(Path(tmp, "a.db"))
            db.execute("INSERT INTO cves(id) VALUES('CVE-2026-0002')")
            db.commit()
            with mock.patch.object(sources, "request", return_value=io.BytesIO(download)):
                self.assertEqual(sources.load_baseline(db), 1)
            self.assertEqual(db.execute("SELECT id FROM cves").fetchall(), [("CVE-2026-0001",)])
            db.close()

    def test_size_limit_is_on_the_unzipped_size(self):
        def response(body):
            r = io.BytesIO(gzip.compress(body))
            r.headers = {"Content-Encoding": "gzip"}
            return r
        self.assertEqual(sources.read_body(response(b"a" * 1000), 1000), b"a" * 1000)
        with self.assertRaises(ValueError):
            sources.read_body(response(b"a" * 1001), 1000)

    def test_settings_without_a_usable_schedule_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "settings.json")
            for change in ({"minute_offsets": {"cve": 0}}, {"cycle_minutes": 0}, {"usage": {}}):
                path.write_text(json.dumps({**CFG, **change}))
                with self.assertRaises(ValueError):
                    collector.load_settings(path)
            path.write_text(json.dumps(CFG))
            self.assertEqual(collector.load_settings(path), CFG)

    def test_change_log_split_across_chunks(self):
        data = json.dumps([{"fetchTime": f"2026-01-0{n}", "new": [{"t": "é]["}]} for n in (4, 3, 2, 1)], ensure_ascii=False).encode()
        chunks = lambda: (data[i:i + 3] for i in range(0, len(data), 3))
        entries, reached = sources.read_changes(chunks(), "2026-01-02")
        self.assertEqual(([e["fetchTime"] for e in entries], reached), (["2026-01-04", "2026-01-03"], True))
        self.assertFalse(sources.read_changes(chunks(), "2025-01-01")[1])
        with self.assertRaises(ValueError):
            sources.read_changes([data[:20]], "2025-01-01")

    def test_schedule_is_staggered(self):
        runs = sorted(collector.next_run(1_200_000, o, 20) for o in CFG["minute_offsets"].values())
        self.assertGreaterEqual(min(b - a for a, b in zip(runs, runs[1:])), 120)
        self.assertEqual(set(CFG["minute_offsets"]), set(sources.SOURCES))
        self.assertEqual(collector.next_run(1200, 0, 20), 2400)

    def test_prevalence(self):
        db = sqlite3.connect(":memory:")
        db.executescript(database.SCHEMA)
        db.executemany("INSERT INTO installs VALUES(?,?,?)", [("wordpress", "x", 100000), ("debian", "dpkg", 100), ("debian", "curl", 25)])
        p = ranker.Prevalence(db)
        self.assertEqual(p.of("A", "X", "wordpress", "x", None), (0.6, "Active on 100,000+ WordPress sites"))
        self.assertEqual(p.of("curl", "curl", "debian", "curl", None)[0], 0.4)
        self.assertEqual(p.of("Microsoft", "Windows 11", None, None, None)[0], 1)
        self.assertEqual(p.of("n/a", "n/a", None, None, "Cisco IOS Vulnerability")[0], 0.8)
        self.assertEqual(p.of("Nobody", "Thing", None, None, None), (None, None))

    def test_rescore_says_how_the_scores_were_made(self):
        db = sqlite3.connect(":memory:")
        db.executescript(database.SCHEMA)
        db.execute("INSERT INTO cves(id,cvss,published,vendor,product) VALUES('CVE-2026-0001',5,'2026-12-01T00:00:00Z','a','b')")
        rules = lambda cfg: (ranker.rescore(db, cfg), database.get_state(db, "rules"))[1]
        first = rules(CFG)
        self.assertEqual(rules({**CFG, "cycle_minutes": 10}), first)
        self.assertNotEqual(rules({**CFG, "unscored_severity": 6}), first)
        with mock.patch.object(ranker, "FORMULA", ranker.FORMULA + 1):
            self.assertNotEqual(rules(CFG), first)
        rules(CFG)
        self.assertEqual(json.loads(database.get_state(db, "settings")), CFG)
        self.assertEqual(ranker.rescore(db, CFG), 0)

    def test_a_database_from_before_the_split_is_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "old.db")
            db = sqlite3.connect(path)
            db.executescript("""CREATE TABLE cves(id TEXT PRIMARY KEY, title TEXT, vendor TEXT, product TEXT, description TEXT, published TEXT, last_activity TEXT, score REAL);
                CREATE TABLE sources(name TEXT PRIMARY KEY, last_try TEXT, last_ok TEXT, last_error TEXT, note TEXT);
                CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE rises(id TEXT, at TEXT, score REAL);
                CREATE VIRTUAL TABLE cves_fts USING fts5(id, title, content='cves');
                CREATE TRIGGER cves_fts_update AFTER UPDATE OF title ON cves BEGIN INSERT INTO cves_fts(id) VALUES('x'); END;
                CREATE INDEX cves_activity ON cves(last_activity);
                INSERT INTO cves(id,title,score) VALUES('CVE-2026-0001','kept',50);
                INSERT INTO sources(name,last_ok) VALUES('cve','2026-12-01T00:00:00Z');
                INSERT INTO state VALUES('search_built','1'),('cve_cursor','x');""")
            db.close()
            for _ in range(2):
                db = database.open_db(path)
                sources.register_sources(db)
                self.assertEqual(db.execute("SELECT title,score FROM cves").fetchall(), [("kept", 50)])
                self.assertEqual(db.execute("SELECT title,last_ok FROM sources WHERE name='cve'").fetchone(), ("CVE List", "2026-12-01T00:00:00Z"))
                self.assertEqual(database.get_state(db, "cve_cursor"), "x")
                self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE name LIKE 'cves_fts%' OR name IN ('rises','cves_activity')").fetchall(), [])
                db.close()

    def test_every_source_is_introduced(self):
        self.assertEqual(set(sources.ABOUT), set(sources.SOURCES))

    def test_find_package(self):
        self.assertEqual(sources.find_package({"packageURL": "pkg:pypi/Django_CRM@1"}), ("pypi", "django-crm"))
        self.assertEqual(sources.find_package({"collectionURL": "https://wordpress.org/plugins", "packageName": "abc"}), ("wordpress", "abc"))
        self.assertEqual(sources.find_package({"vendor": "curl", "product": "curl"}), ("debian", "curl"))
        self.assertEqual(sources.find_package({"vendor": "acme", "product": "curl"}), (None, None))

    def test_startup_retries_only_what_failed(self):
        calls = []
        def fake(db, cfg, name):
            calls.append(name)
            return name != "cve" or calls.count("cve") == 3
        with mock.patch.object(collector, "update", fake):
            collector.first_updates(None, CFG, waits=(0, 0, 0))
        self.assertEqual(calls, [*sources.SOURCES, "cve", "cve"])

    def test_rejected_and_ratings(self):
        rec = {"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"}, "containers": {
            "cna": {"metrics": [{"cvssV3_1": {"baseScore": 7}}, {"cvssV4_0": {"baseScore": 9}}]},
            "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 5}}, {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}]}}}]}]}}
        row = sources.parse_cve(rec)
        self.assertEqual((row[7], row[8], row[9], row[10]), (9, "4.0", "CNA", "poc"))
        rec["cveMetadata"]["state"] = "REJECTED"
        self.assertIsNone(sources.parse_cve(rec))


if __name__ == "__main__":
    unittest.main()

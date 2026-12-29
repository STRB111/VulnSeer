import datetime as dt
import email.utils
import gzip
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import collector
import database
import ranker
import sources
import versions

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

    @unittest.skipUnless(sys.platform == "linux", "other systems may show the files")
    def test_a_killed_download_leaves_nothing_behind(self):
        program = """
import os, signal, sqlite3, sys
import sources
class Download:
    sent = 0
    def read(self, size):
        self.sent += 1
        if self.sent > 3:
            os.kill(os.getpid(), signal.SIGKILL)
        return b"x" * size
    __enter__ = lambda self: self
    __exit__ = lambda self, *error: None
sources.open_full_download = lambda: (Download(), "2026-01-01")
sources.load_baseline(sqlite3.connect(sys.argv[1]))
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "test.db")
            path.touch()
            done = subprocess.run([sys.executable, "-c", program, str(path)], cwd=Path(__file__).parent, capture_output=True, text=True)
            self.assertEqual(done.returncode, -9, done.stderr)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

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

    def test_settings_of_the_wrong_kind_are_explained(self):
        group = lambda name, **change: {**CFG, name: {**CFG[name], **change}}
        without = {k: v for k, v in CFG.items() if k != "no_data_share"}
        with tempfile.TemporaryDirectory() as tmp:
            path, data = Path(tmp, "settings.json"), Path(tmp, "test.db")
            for cfg, says in (([], "the file must be an object"), ({**CFG, "minute_offsets": None}, "minute_offsets must be an object"),
                              ({**CFG, "cycle_minutes": "20"}, 'cycle_minutes must be a number that isn\'t negative, not "20"'),
                              (group("weights", severity=True), "weights severity must be a number"),
                              (group("weights", severity=0, usage=0, publicity=0), "weights needs a part"),
                              (group("publicity", half_life_days=0), "publicity half_life_days must be more than 0"),
                              (group("publicity", story_value={"hn": "1"}), "publicity story_value hn must be a number"),
                              (group("publicity", story_value=None), "publicity story_value must be an object"),
                              (group("minute_offsets", kev=-1), "minute_offsets kev must be a number")):
                path.write_text(json.dumps(cfg))
                with self.assertRaises(ValueError) as raised:
                    collector.load_settings(path)
                self.assertIn(says, str(raised.exception))
            done = subprocess.run([sys.executable, collector.__file__, "--db", str(data), "--settings", str(path), "score"],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 1)
            self.assertIn("minute_offsets kev must be a number", done.stderr)
            self.assertNotIn("Traceback", done.stderr)
            path.write_text(json.dumps(without))  # this one may be left out
            self.assertEqual(collector.load_settings(path), without)

    def test_change_log_split_across_chunks(self):
        data = json.dumps([{"fetchTime": f"2026-01-0{n}", "new": [{"t": "é]["}]} for n in (4, 3, 2, 1)], ensure_ascii=False).encode()
        chunks = lambda: (data[i:i + 3] for i in range(0, len(data), 3))
        entries, reached = sources.read_changes(chunks(), "2026-01-02")
        self.assertEqual(([e["fetchTime"] for e in entries], reached), (["2026-01-04", "2026-01-03"], True))
        self.assertFalse(sources.read_changes(chunks(), "2025-01-01")[1])
        with self.assertRaises(ValueError):
            sources.read_changes([data[:20]], "2025-01-01")

    def test_a_cve_that_keeps_failing_is_never_dropped(self):
        db = database.open_db(":memory:")
        sources.register_sources(db)
        good, bad = "CVE-2026-0001", "CVE-2026-0002"
        db.executemany("INSERT INTO pending(id,updated,tries) VALUES(?,'',?)", [(good, 0), (bad, sources.QUICK_TRIES - 1)])
        broken, asked, clock = {bad}, [], [database.now()]

        def download(cve, expected):
            asked.append(cve)
            if cve in broken:
                return None, "timeout"
            return sources.parse_cve({"cveMetadata": {"state": "PUBLISHED", "cveId": cve}, "containers": {"cna": {}}}), None

        def update():
            """Returns whether the update worked, its note, and which CVEs it tried to download."""
            asked.clear()
            ok = collector.update(db, CFG, "cve")
            return ok, db.execute("SELECT note FROM sources WHERE name='cve'").fetchone()[0], asked[:]

        with (mock.patch.object(sources, "queue_changes", return_value=""), mock.patch.object(sources, "download_cve", download),
              mock.patch.object(sources, "now", lambda: clock[0]), self.assertLogs("collector", "WARNING") as logs):
            self.assertEqual(update(), (True, "1 records updated, 1 still to download", [good, bad]))
            self.assertEqual(update(), (True, "0 records updated, 1 still to download", []))  # it isn't time yet
            later = dt.timedelta(hours=sources.SLOW_RETRY_HOURS, minutes=1)
            clock[0] += later
            self.assertEqual(update(), (True, "0 records updated, 1 still to download", [bad]))  # the source itself is fine
            with mock.patch("builtins.print") as printed:
                collector.print_status(db)
            self.assertEqual(printed.call_args[0][0], "1 CVEs, 1 changed ones still to download, 1 of which failed at least 20 times")
            broken.clear()
            clock[0] += later
            self.assertEqual(update(), (True, "1 records updated, 0 still to download", [bad]))
        self.assertEqual([r[0] for r in db.execute("SELECT id FROM cves ORDER BY id")], [good, bad])
        self.assertEqual(len(logs.output), 2)

    def test_an_update_in_which_every_new_download_fails_is_an_error(self):
        db = database.open_db(":memory:")
        db.execute("INSERT INTO pending(id,updated) VALUES('CVE-2026-0001','')")
        with (mock.patch.object(sources, "queue_changes", return_value=""),
              mock.patch.object(sources, "download_cve", return_value=(None, "timeout"))):
            for tries in range(1, sources.QUICK_TRIES + 1):
                with self.assertRaises(RuntimeError):
                    sources.update_cve(db, CFG)
                self.assertEqual(db.execute("SELECT tries FROM pending").fetchone(), (tries,))

    def test_a_new_change_restarts_the_quick_tries(self):
        db = database.open_db(":memory:")
        db.execute("INSERT INTO pending VALUES('CVE-2026-0001','2026-01-01',25,'2099-01-01T00:00:00Z')")
        database.set_state(db, "cve_cursor", "2026-01-01")
        log = [{"fetchTime": "2026-01-02", "updated": [{"cveId": "CVE-2026-0001", "dateUpdated": "2026-01-02"}]}, {"fetchTime": "2026-01-01"}]
        with mock.patch.object(sources, "change_log_chunks", lambda: [json.dumps(log).encode()]):
            sources.queue_changes(db)
        self.assertEqual(db.execute("SELECT * FROM pending").fetchall(), [("CVE-2026-0001", "2026-01-02", 0, None)])

    def test_cves_that_an_earlier_version_dropped_are_loaded_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "old.db")
            db = database.open_db(path)
            db.executescript("""DROP TABLE pending;
                CREATE TABLE pending(id TEXT PRIMARY KEY, updated TEXT, tries INTEGER DEFAULT 0);
                INSERT INTO pending VALUES('CVE-2026-0001','x',3);
                INSERT INTO state VALUES('cve_cursor','x');""")
            db.close()
            db = database.open_db(path)
            self.assertIsNone(database.get_state(db, "cve_cursor"))
            self.assertEqual(db.execute("SELECT * FROM pending").fetchall(), [("CVE-2026-0001", "x", 3, None)])
            with db:
                database.set_state(db, "cve_cursor", "y")
            db.close()
            db = database.open_db(path)
            self.assertEqual(database.get_state(db, "cve_cursor"), "y")  # only once
            db.close()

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
        self.assertEqual(p.of("n/a", "n/a", None, None, "Elasticsearch Groovy Vulnerability")[0], 0.8)
        # Estimates are for whole names, not for names that have another one in them
        for vendor in ("Intel Corporation", "Intel®", "GitHub ", "ASUSTeK COMPUTER INC.", "SAP_SE", "dlink", "Linux-PAM"):
            self.assertIsNotNone(p.of(vendor, "kernel", None, None, None)[0], vendor)
        for vendor in ("Intelbras", "flowintel", "ASUSTOR", "WhatsApp", "rust-openssl", "github.com/someone/thing", "HDF5 Group"):
            self.assertIsNone(p.of(vendor, "kernel", None, None, None)[0], vendor)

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
                self.assertIsNone(database.get_state(db, "cve_cursor"))  # it has no versions yet, so it is loaded again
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

    def test_version_ranges(self):
        for entry, text in (
                ({"version": "1.2"}, "1.2"), ({"version": "n/a"}, ""), ({"version": "*"}, "all versions"), ({}, ""),
                ({"version": "0", "lessThan": "2"}, "< 2"), ({"version": "unspecified", "lessThanOrEqual": "2"}, "<= 2"),
                ({"version": "1", "lessThan": "2"}, ">= 1, < 2"), ({"version": "1", "lessThanOrEqual": "*"}, ">= 1"),
                ({"version": "0", "lessThan": "*"}, "all versions"), ({"version": "2", "lessThanOrEqual": "2"}, "2"),
                ({"version": "2", "lessThan": "2"}, "< 2"), ({"version": "6.1.5", "lessThanOrEqual": "6.1.*"}, ">= 6.1.5, <= 6.1.*"),
                ({"version": "< 3", "lessThan": "3"}, "< 3"), ({"version": 7}, "7")):
            self.assertEqual(versions.version_range(entry), text, entry)

    def test_names_in_versions(self):
        for name, entry, text in (
                ("Drupal core", {"version": "Drupal core 8", "lessThan": "Drupal core 8.3.4"}, ">= 8, < 8.3.4"),
                ("Juju", {"version": "Juju Core", "lessThan": "1.25.5"}, "< 1.25.5"),
                ("Apache Log4j", {"version": "Apache Log4j2", "lessThan": "2.16.0"}, "< 2.16.0"),
                ("Apex One", {"version": "earlier", "lessThan": "v14"}, "< v14"),
                ("Printer", {"version": "A", "lessThanOrEqual": "F"}, ">= A, <= F"),  # these are versions
                ("Cisco IOS", {"version": "Cisco IOS"}, ""), ("Cisco IOS", {"version": "Cisco IOS XE"}, "Cisco IOS XE"),
                ("Android", {"version": "Android-11"}, "Android-11"), ("X (all versions)", {"version": "X (all versions)"}, "X (all versions)"),
                ("Windows RT 8.1", {"version": "Windows RT 8.1"}, "Windows RT 8.1"),
                ("365", {"version": "365.2"}, "365.2"), ("Linux", {"version": "5.3", "lessThan": "6"}, ">= 5.3, < 6")):
            self.assertEqual(versions.version_range(entry, name), text, entry)
        rows = versions.read_affected([{"affected": [{"product": "Windows RT 8.1", "versions": [
            {"version": "Windows RT 8.1", "status": "affected"}]}]}])
        self.assertEqual(versions.summary(rows), "Windows RT 8.1")  # not twice

    def test_vendor_that_was_added_later(self):
        def names(cna, *adp):
            row = sources.parse_cve({"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
                                     "containers": {"cna": {"affected": cna}, "adp": [{"affected": a} for a in adp]}})
            return row[2], row[3]
        added = [{"vendor": "n/a"}, {"vendor": "netgear", "product": "r6850_firmware"}]
        self.assertEqual(names([{"vendor": "n/a", "product": "n/a"}], [], added), ("netgear", "r6850 firmware"))
        self.assertEqual(names([{"vendor": "n/a", "product": "Router"}], added), ("netgear", "Router"))
        self.assertEqual(names([{"vendor": "Acme", "product": "n/a"}], added), ("Acme", "n/a"))
        self.assertEqual(names([{"vendor": "n/a", "product": "n/a"}]), ("n/a", "n/a"))

    def test_other_names(self):
        product = lambda name, *entries, **more: {"product": name, "versions": [
            {"version": v, "status": s} for v, s in entries], **more}
        def names(cna, *adp):
            return sources.parse_cve({"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
                                      "containers": {"cna": {"affected": cna}, "adp": [{"affected": a} for a in adp]}})[-1]
        first = product("Widget_Pro", ("1", "affected"), vendor="Acme")
        self.assertEqual(names([first]), [])
        self.assertEqual(names([first], [product("widget pro", ("2", "affected"), vendor="ACME")]), [])  # nothing new
        self.assertEqual(names([first], [product("Gadget", ("2", "affected"), vendor="Umbrella", packageName="lib")],
                               [product("gadget"), product("n/a")]), ["Umbrella", "Gadget", "lib"])
        self.assertEqual(names([product("Widget")], [product("Gadget", ("1", "affected"))]), [])  # both are already known
        self.assertEqual(names([product("A"), product("B")]), ["B"])  # no versions at all
        self.assertEqual(names([first], [product("Safe", ("2", "unaffected")), product("Fine", defaultStatus="unaffected")]), [])
        self.assertEqual(names([first], [product("Bad", defaultStatus="affected")]), ["Bad"])

    def test_codes_in_titles(self):
        for title, plain in (("Booking &amp; Services", "Booking & Services"), ("A &#8211; B &#x2013; C", "A \u2013 B \u2013 C"),
                             ("Events &lt; 6.17", "Events < 6.17"), ("/x?a=1&copy=2 & more", "/x?a=1&copy=2 & more"), (None, "")):
            row = sources.parse_cve({"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
                                     "containers": {"cna": {"title": title}}})
            self.assertEqual(row[1], plain)

    def test_status_does_not_make_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path, said in ((Path(tmp, "typo.db"), "there is no data file"), (Path(tmp), "there is no data file")):
                done = subprocess.run([sys.executable, collector.__file__, "--db", str(path), "status"], capture_output=True, text=True)
                self.assertIn(said, done.stderr)
                self.assertNotIn("Traceback", done.stderr)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_status_only_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "test.db")
            db = database.open_db(path)
            sources.register_sources(db)
            run = lambda: subprocess.run([sys.executable, collector.__file__, "--db", str(path), "status"], capture_output=True, text=True)
            while_open = run()  # the collector has the file open
            db.close()
            before = path.read_bytes()
            closed = run()
            for done in (while_open, closed):
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                self.assertIn("kev: last updated never", done.stdout)
                self.assertIn("0 CVEs, 0 changed ones still to download", done.stdout)
            self.assertEqual((list(Path(tmp).iterdir()), path.read_bytes()), ([path], before))
            path.write_text("not a database")
            self.assertIn("can't read", run().stderr)

    def test_changes_inside_a_range(self):
        def read(entry, *changes):
            changes = [{"at": at, "status": status} for at, status in changes]
            return versions.read_product({"versions": [{"status": "affected", **entry, "changes": changes}]})[3:5]
        # Back and forth: each change starts a new range
        self.assertEqual(read({"version": "2.0", "lessThan": "log4j-core*"}, ("2.3", "unaffected"), ("2.4", "affected"), ("2.15", "unaffected")),
                         ([">= 2.0, < 2.3", ">= 2.4, < 2.15"], [">= 2.3, < 2.4", ">= 2.15"]))
        self.assertEqual(read({"version": "1", "lessThan": "3"}, ("1.5", "unaffected"), ("2", "affected")),
                         ([">= 1, < 1.5", ">= 2, < 3"], [">= 1.5, < 2"]))
        # Fixes for several branches: what lies between them stays affected
        self.assertEqual(read({"version": "1", "lessThan": "3"}, ("1.5", "unaffected"), ("2.5", "unaffected")),
                         ([">= 1, < 3"], ["1.5 (fix)", "2.5 (fix)"]))
        self.assertEqual(read({"version": "n/a", "lessThanOrEqual": "1.5"}, ("1.6", "unaffected")), (["<= 1.5"], ["1.6 (fix)"]))

    def test_affected_products(self):
        product = lambda name, *entries, **more: {
            "product": name, "versions": [{"version": v, "status": s} for v, s in entries], **more}
        read = lambda *boxes: versions.read_affected([{"affected": box} for box in boxes])
        commit = "6140be90ec70c39fa844741ca3cc807dd0866394"
        linux = read([product("Linux", (commit, "affected"), defaultStatus="unaffected"),
                      {"product": "Linux", "defaultStatus": "affected", "versions": [
                          {"version": "5.3", "status": "affected"}, {"version": "0", "lessThan": "5.3", "status": "unaffected"},
                          {"version": "6.1.5", "lessThanOrEqual": "6.1.*", "status": "unaffected"}]}])
        self.assertEqual(linux[0], ("", "Linux", "", [">= 5.3"], ["< 5.3", ">= 6.1.5, <= 6.1.*"], "affected"))
        self.assertEqual(versions.summary(linux), "Linux >= 5.3, with exceptions")
        # A record without versions has none, unless someone added them later
        nothing = [product("n/a", ("n/a", "affected"))]
        self.assertEqual((read(nothing), read(), versions.summary([])), ([], [], ""))
        self.assertEqual(versions.summary(read(nothing, [product("X", ("1", "affected"))])), "X 1")
        windows = read([product("Windows 10 Version 1903", ("unspecified", "affected")), product("Windows Server", ("n/a", "affected"))])
        self.assertEqual(versions.summary(windows), "Windows 10 Version 1903, versions not given (and 1 more product)")
        self.assertEqual(read([product("Red Hat Enterprise Linux 6", defaultStatus="unaffected")]), [])
        # Repeats are joined, and long lists are cut in the summary only
        many = read([product("X", *((f"{n}.0", "affected") for n in range(100))), product("X", ("0.0", "affected")), product("Y", ("1", "affected"))])
        self.assertEqual([len(row[3]) for row in many], [100, 1])
        self.assertRegex(versions.summary(many), r"^X 0\.0; 1\.0; .* \(and \d+ more versions, 1 more product\)$")
        self.assertLess(len(versions.summary(many)), 210)
        self.assertEqual(versions.summary(read([product("X", defaultStatus="affected")])), "X all versions")
        self.assertEqual(versions.summary(read([product("X", ("1", "unaffected"))])), "X (only unaffected versions are listed)")

    def test_versions_are_saved_replaced_and_deleted(self):
        db = sqlite3.connect(":memory:")
        db.executescript(database.SCHEMA)
        for version in ("1", "2"):
            sources.save_cves(db, [sources.parse_cve({"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"}, "containers": {
                "adp": [{"affected": [{"product": f"Y{version}"}, {"product": "Z"}]}],
                "cna": {"affected": [{"vendor": "A", "product": "X", "versions": [{"version": version, "status": "affected"}]}]}}})])
        self.assertEqual(db.execute("SELECT versions FROM cves").fetchall(), [("X 2",)])
        self.assertEqual(db.execute("SELECT * FROM affected").fetchall(), [("CVE-2026-0001", 0, "A", "X", "", '["2"]', "[]", None)])
        self.assertEqual(db.execute("SELECT * FROM other_names").fetchall(), [("CVE-2026-0001", "Y2\nZ")])
        sources.delete_cves(db, ["CVE-2026-0001"])
        for table in ("affected", "other_names"):
            self.assertEqual(db.execute(f"SELECT * FROM {table}").fetchall(), [])

    def test_a_database_without_versions_loads_every_cve_again_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "old.db")
            db = database.open_db(path)
            db.executescript("ALTER TABLE cves DROP COLUMN versions; DROP TABLE affected; INSERT INTO state VALUES('cve_cursor','x')")
            db.close()
            db = database.open_db(path)
            self.assertIsNone(database.get_state(db, "cve_cursor"))
            database.set_state(db, "cve_cursor", "y")
            db.commit()
            db.close()
            db = database.open_db(path)
            self.assertEqual(database.get_state(db, "cve_cursor"), "y")
            database.set_state(db, "cve_reader", "0")  # as if this program had since learned to read more
            db.commit()
            db.close()
            db = database.open_db(path)
            self.assertIsNone(database.get_state(db, "cve_cursor"))
            db.close()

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

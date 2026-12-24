import datetime as dt, json, sqlite3, subprocess, sys, tempfile, unittest
from contextlib import closing
from pathlib import Path
from index import open_index, sync
from search import answer

SCHEMA = (Path(__file__).parent.parent / "format/schema.sql").read_text()


def ago(**delta):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data, self.index, self.scorings = Path(tmp.name, "d.db"), Path(tmp.name, "i.db"), 0
        with closing(sqlite3.connect(self.data)) as db, db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO state VALUES('format','1')")
            db.executemany("INSERT INTO cves(id,title,vendor,product,description,published,updated,cvss,score) VALUES(?,?,?,?,?,?,?,?,?)", [
                ("CVE-2026-10001", "Script flaw", "Acme", "Widget", "", ago(hours=1), "1", 9.8, 68.6),
                ("CVE-2026-10002", "", "Acme", "Widget", "Overflow in gizmo parser", ago(hours=2), "1", None, 35),
                ("CVE-2010-10003", "Old flaw", "Acme", "Widget", "", "2010-01-01T00:00:00Z", "1", 10, 70)])
            db.execute("INSERT INTO kev VALUES('CVE-2010-10003','Old','2010-02-01','2010-03-01','Known','Patch it')")
            db.execute("INSERT INTO news VALUES('hn','1','A story','https://example.org/',1,?)", (ago(hours=1),))
            db.execute("INSERT INTO news_cves VALUES('hn','1','CVE-2026-10001')")
        self.score()

    def score(self, *changes, rules="a"):
        """What a collector does: change something, then set scored_at. The index then catches up."""
        self.scorings += 1
        with closing(sqlite3.connect(self.data)) as db, db:
            for sql in changes:
                db.execute(sql)
            db.executemany("INSERT OR REPLACE INTO state VALUES(?,?)", [("scored_at", ago(minutes=30 - self.scorings)), ("rules", rules)])
        self.assertTrue(sync(self.data, self.index))
        self.assertFalse(sync(self.data, self.index))

    def ask(self, kind="search", **question):
        with closing(open_index(self.index)) as db:
            return answer(db, {"ask": kind, **question})

    def ids(self, **question):
        return [i["id"][-1] for i in self.ask(**question)["items"]]

    def test_search(self):
        self.assertEqual(self.ids(), ["3", "1", "2"])
        self.assertEqual(self.ids(q="old"), ["3"])
        self.assertEqual(self.ids(q="GIZ acme"), ["2"])
        self.assertEqual(self.ids(q="cve-2026-10002"), ["2"])
        self.assertEqual(self.ids(q="\"')*"), [])
        self.assertEqual(self.ids(limit=1, offset=1), ["1"])
        self.assertEqual(self.ask(limit=1)["total"], 3)

    def test_filters(self):
        self.assertEqual(self.ids(time="30d"), ["1", "2"])
        for show, found in (("exploited", ["3"]), ("new", ["1", "2"]), ("news", ["1"]), ("unscored", ["2"]), ("changed", ["1", "2"])):
            self.assertEqual(self.ids(show=[show]), found, show)
        self.assertEqual(self.ids(show=["new", "unscored"]), ["2"])
        self.assertEqual(self.ids(show=["exploited"], time="30d"), [])

    def test_events(self):
        events = lambda **q: [(i["id"][-1], i["kind"]) for i in self.ask("events", **q)["items"]]
        self.assertEqual(events(), [("1", "published"), ("2", "published"), ("3", "attacks"), ("3", "published")])
        self.assertEqual(events(show=["exploited"]), [("3", "attacks")])
        self.assertEqual(events(show=["news"]), [("1", "news")])
        self.assertEqual(events(q="!"), [])

    def test_index_follows_the_data_file(self):
        self.score("UPDATE cves SET title='Zebra', updated='2' WHERE id='CVE-2010-10003'", "DELETE FROM cves WHERE id='CVE-2026-10001'",
                   "INSERT INTO cves(id,title,published,updated,score) VALUES('CVE-2026-10004','Newcomer','2026-01-01T00:00:00Z','1',1)", "DELETE FROM kev")
        self.assertEqual(self.ids(), ["3", "2", "4"])
        self.assertEqual((self.ids(q="zebra"), self.ids(q="old"), self.ids(q="script"), self.ids(q="newcomer")), (["3"], [], [], ["4"]))
        self.assertEqual((self.ids(show=["exploited"]), self.ids(show=["news"])), ([], []))

    def test_a_row_that_gets_another_cve(self):
        self.score("UPDATE cves SET id='CVE-2026-10009' WHERE id='CVE-2026-10002'")
        self.assertEqual((self.ids(q="gizmo"), self.ids(q="CVE-2026-10002")), (["9"], []))

    def test_rises(self):
        rise = lambda: {i["id"][-1]: i["rise"] for i in self.ask()["items"]}["3"]
        self.score("UPDATE cves SET score=70.5 WHERE id='CVE-2010-10003'")
        self.assertEqual(rise(), 0)  # less than a point isn't recorded
        self.score("UPDATE cves SET score=74 WHERE id='CVE-2010-10003'")
        self.assertEqual((rise(), self.ids(show=["changed"])), (3.5, ["1", "2"]))
        self.score("UPDATE cves SET score=76 WHERE id='CVE-2010-10003'")
        self.assertEqual((rise(), self.ids(show=["changed"])), (5.5, ["3", "1", "2"]))
        self.score("UPDATE cves SET score=90 WHERE id='CVE-2010-10003'", rules="b")
        self.assertEqual(rise(), 0)  # the scoring changed, so this says nothing about the CVE
        self.score("UPDATE cves SET score=92 WHERE id='CVE-2010-10003'", rules="b")
        self.assertEqual(rise(), 2)

    def test_questions_that_make_no_sense(self):
        for question in ([], {}, {"ask": "x"}, {"ask": "search", "time": "2d"}, {"ask": "search", "show": "new"}, {"ask": "search", "show": [["new"]]}, {"ask": "search", "limit": 0},
                         {"ask": "search", "limit": True}, {"ask": "search", "q": 1}, {"ask": "search", "sort": "x"}, {"ask": "events", "offset": 1}):
            with closing(open_index(self.index)) as db, self.assertRaises(ValueError, msg=question):
                answer(db, question)

    def test_the_wrong_format_is_refused(self):
        with closing(sqlite3.connect(self.data)) as db, db:
            db.execute("UPDATE state SET value='2' WHERE key='format'")
        with self.assertRaisesRegex(ValueError, "format 2"):
            sync(self.data, self.index)

    def test_command_line(self):
        run = lambda *args, **more: subprocess.run([sys.executable, str(Path(__file__).with_name("filter.py")), "--index", str(self.index), *args], capture_output=True, text=True, timeout=30, **more)
        found = run("find", str(self.data), "acme", "--show", "exploited")
        self.assertRegex(found.stdout, r"^ 70\.0  CVE-2010-10003 +Old flaw\n$")
        self.assertEqual(json.loads(run("find", str(self.data), "--json").stdout)["total"], 3)
        self.assertIn("no data file", run("find", "/nowhere.db").stderr)
        lines = run("answer", str(self.data), input='{"ask":"search","q":"old"}\nnonsense\n{"ask":"events"}\n').stdout.splitlines()
        self.assertEqual([next(iter(set(json.loads(line)) & {"total", "error", "items"} - {"items"}), "items") for line in lines], ["total", "error", "items"])


if __name__ == "__main__":
    unittest.main()

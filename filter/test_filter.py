"""Tests the index, the answers and the command line. Run with: python3 -m unittest test_filter"""
import datetime as dt, json, sqlite3, subprocess, sys, tempfile, unittest
from contextlib import closing
from pathlib import Path

from index import open_index, read_only, sync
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
            columns = "id,title,vendor,product,description,published,updated,cvss,score"
            db.executemany(f"INSERT INTO cves({columns}) VALUES(?,?,?,?,?,?,?,?,?)", [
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
            db.executemany("INSERT OR REPLACE INTO state VALUES(?,?)",
                           [("scored_at", ago(minutes=30 - self.scorings)), ("rules", rules)])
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

    def test_or(self):
        for q, found in (("old or gizmo", ["3", "2"]), ("OLD OR script OR gizmo", ["3", "1", "2"]),
                         ("acme gizmo or widget script", ["1", "2"]),  # all words of an alternative must match
                         ("cve-2026-10001 or cve-2010-10003", ["3", "1"]), ("nothing or old", ["3"]),
                         ("or old or or !", ["3"]), ("or", []), ("gizmo-or-old", [])):
            self.assertEqual(self.ids(q=q), found, q)
        self.assertEqual(self.ids(q="old or gizmo", show=["unscored"]), ["2"])
        events = self.ask("events", q="script or gizmo")["items"]
        self.assertEqual([i["id"][-1] for i in events], ["1", "2"])

    def test_too_many_words(self):
        self.assertEqual(self.ids(q=" or ".join(["x"] * 99 + ["old"])), ["3"])
        with self.assertRaisesRegex(ValueError, "up to 100 words"):
            self.ids(q="old " + "x or " * 100)

    def test_filters(self):
        self.assertEqual(self.ids(time="30d"), ["1", "2"])
        for show, found in (("exploited", ["3"]), ("new", ["1", "2"]), ("news", ["1"]), ("unscored", ["2"]),
                            ("changed", ["1", "2"])):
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
        self.score("UPDATE cves SET title='Zebra', updated='2' WHERE id='CVE-2010-10003'",
                   "DELETE FROM cves WHERE id='CVE-2026-10001'",
                   """INSERT INTO cves(id,title,published,updated,score)
                      VALUES('CVE-2026-10004','Newcomer','2026-01-01T00:00:00Z','1',1)""",
                   "DELETE FROM kev")
        self.assertEqual(self.ids(), ["3", "2", "4"])
        for q, found in (("zebra", ["3"]), ("old", []), ("script", []), ("newcomer", ["4"])):
            self.assertEqual(self.ids(q=q), found, q)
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

    def test_rises_after_a_gap(self):
        """An index that wasn't used for a while must not report old rises as new ones."""
        def catch_up(hours, score):
            with closing(open_index(self.index)) as index:
                index.execute("UPDATE state SET value=? WHERE key='scored_at'", (ago(hours=hours),))
            self.score(f"UPDATE cves SET score={score} WHERE id='CVE-2010-10003'")
            return self.ids(show=["changed"])
        self.assertEqual(catch_up(20, 80), ["3", "1", "2"])
        self.assertEqual(catch_up(48, 90), ["1", "2"])
        self.assertGreater(self.ask()["rises_since"], ago(hours=1))
        found = self.run_filter("find", str(self.data), "--show", "changed")
        self.assertIn("aren't known", found.stderr)
        self.assertNotIn("aren't known", self.run_filter("find", str(self.data)).stderr)

    def test_words_that_change_without_a_new_date(self):
        self.assertEqual((self.ids(q="cisa zebra"), self.ids(q="newvendor")), ([], []))
        self.score("INSERT INTO kev(id,name) VALUES('CVE-2026-10002','CISA Zebra')",
                   "UPDATE cves SET vendor='NewVendor' WHERE id='CVE-2026-10001'")
        self.assertEqual((self.ids(q="cisa zebra gizmo"), self.ids(q="newvendor script")), (["2"], ["1"]))
        self.score("DELETE FROM kev")
        self.assertEqual(self.ids(q="cisa"), [])

    def test_every_affected_product_can_be_found(self):
        self.score(*(f"INSERT INTO affected VALUES('CVE-2026-10001',{n},{names},'[]','[]',NULL)" for n, names in enumerate((
            "'Acme','Orchid','amberlib'", "'Umbrella','Cobalt','@scope/quartz-lib'", "NULL,'Cobalt',NULL"))))
        for q in ("orchid", "amberlib", "umbrella", "cobalt", "@scope/quartz-lib", "script cobalt"):
            self.assertEqual(self.ids(q=q), ["1"], q)
        self.assertEqual(self.ask(q="cobalt")["total"], 1)
        self.assertEqual([i["id"][-1] for i in self.ask("events", q="cobalt")["items"]], ["1"])
        # Names that change replace the old ones, even if the collector doesn't change "updated"
        self.score("UPDATE affected SET product='Nickel' WHERE product='Cobalt'")
        self.assertEqual((self.ids(q="cobalt"), self.ids(q="nickel")), ([], ["1"]))
        self.score("DELETE FROM affected")
        self.assertEqual((self.ids(q="nickel"), self.ids(q="script")), ([], ["1"]))

    def test_other_names_can_be_found(self):
        self.score("INSERT INTO other_names VALUES('CVE-2026-10001','Cobalt\nquartz_lib')")
        self.assertEqual((self.ids(q="cobalt quartz script"), self.ids(q="old")), (["1"], ["3"]))
        self.score("UPDATE other_names SET names='Nickel'")
        self.assertEqual((self.ids(q="cobalt"), self.ids(q="nickel")), ([], ["1"]))
        self.score("DROP TABLE other_names")  # it is optional
        self.assertEqual((self.ids(q="nickel"), self.ids(q="script")), ([], ["1"]))

    def test_an_index_from_another_version_is_built_again(self):
        with closing(sqlite3.connect(self.index)) as db:
            db.executescript("DROP TABLE items; CREATE TABLE items(n INTEGER PRIMARY KEY, id TEXT); PRAGMA user_version=0")
        self.assertTrue(sync(self.data, self.index))
        self.assertEqual((self.ids(), self.ids(q="old")), (["3", "1", "2"], ["3"]))
        self.assertFalse(sync(self.data, self.index))

    def test_a_reader_that_stops_early(self):
        rows = [(f"CVE-2026-{n}", "A long title " * 9, n / 1000) for n in range(20000, 20200)]
        with closing(sqlite3.connect(self.data)) as db, db:
            db.executemany("INSERT INTO cves(id,title,score) VALUES(?,?,?)", rows)
        self.score()
        command = [sys.executable, "filter.py", "--index", str(self.index), "find", str(self.data), "--limit", "200", "--json"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=Path(__file__).parent) as process:
            process.stdout.readline()
            process.stdout.close()
            self.assertEqual(process.stderr.read(), b"")

    def test_questions_that_make_no_sense(self):
        search = {"ask": "search"}
        for question in ([], {}, {"ask": "x"}, {"ask": []}, {**search, "time": "2d"}, {**search, "time": []},
                         {**search, "show": "new"}, {**search, "show": [["new"]]}, {**search, "limit": 0},
                         {**search, "limit": True}, {**search, "q": 1}, {**search, "sort": "x"},
                         {"ask": "events", "offset": 1}):
            with closing(open_index(self.index)) as db, self.assertRaises(ValueError, msg=question):
                answer(db, question)

    def test_the_wrong_format_is_refused(self):
        with closing(sqlite3.connect(self.data)) as db, db:
            db.execute("UPDATE state SET value='2' WHERE key='format'")
        with self.assertRaisesRegex(ValueError, "format 2"):
            sync(self.data, self.index)

    def test_every_word_must_match(self):
        self.assertEqual(self.ids(q="cve 2026 10002 acme widget overflow in gizmo parser"), ["2"])
        self.assertEqual(self.ids(q="cve 2026 10002 acme widget overflow in gizmo nonsense"), [])

    def test_settings_can_have_any_shape(self):
        for settings, found in (("[]", ["1"]), ('{"publicity": 7}', ["1"]), ("not JSON", ["1"]),
                                ('{"publicity": {"window_days": 7.5}}', ["1"]),
                                ('{"publicity": {"window_days": 1e999}}', ["1"])):
            self.score(f"INSERT OR REPLACE INTO state VALUES('settings','{settings}')")
            self.assertEqual(self.ids(show=["news"]), found, settings)
        self.score(f"UPDATE news SET published='{ago(days=10)}'")
        self.assertEqual(self.ids(show=["news"]), ["1"])
        self.score("""INSERT OR REPLACE INTO state VALUES('settings','{"publicity": {"window_days": 7.5}}')""")
        self.assertEqual(self.ids(show=["news"]), [])

    def test_locks_are_skipped_only_when_nobody_can_be_writing(self):
        self.assertNotIn("immutable", read_only(self.data))  # not in WAL mode, so a missing -wal file says nothing
        with closing(sqlite3.connect(self.data)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE extra(x)")
            self.assertNotIn("immutable", read_only(self.data))
        self.assertIn("immutable", read_only(self.data))

    def run_filter(self, *args, **more):
        command = [sys.executable, str(Path(__file__).with_name("filter.py")), "--index", str(self.index), *args]
        return subprocess.run(command, capture_output=True, text=True, timeout=30, **more)

    def test_find(self):
        found = self.run_filter("find", str(self.data), "acme", "--show", "exploited")
        self.assertRegex(found.stdout, r"^ 70\.0  CVE-2010-10003 +Old flaw\n +Affects: versions not given\n$")
        self.assertEqual(json.loads(self.run_filter("find", str(self.data), "--json").stdout)["total"], 3)
        self.score("UPDATE cves SET title=NULL")
        lines = self.run_filter("find", str(self.data)).stdout.splitlines()
        self.assertRegex(lines[0], "Old$")  # the name in the kev table
        self.assertRegex(lines[4], "Overflow in gizmo parser$")

    def test_versions(self):
        with closing(sqlite3.connect(self.data)) as db, db:
            db.execute("UPDATE cves SET versions=? WHERE id='CVE-2010-10003'", ("Widget < 2\x1b[31m (and 1 more product)",))
            db.executemany("INSERT INTO affected VALUES('CVE-2010-10003',?,'Acme',?,'',?,?,?)", [
                (1, "Gadget", '["1.0"]', "[]", None), (0, "Widget", '["< 2"]', '["2"]', "unaffected")])
        self.assertIn("Affects: Widget < 2[31m (and 1 more product)\n", self.run_filter("find", str(self.data), "old").stdout)
        item = json.loads(self.run_filter("find", str(self.data), "old", "--json").stdout)["items"][0]
        self.assertEqual([p["product"] for p in item["affected"]], ["Widget", "Gadget"])
        self.assertEqual(item["affected"][0], {"vendor": "Acme", "product": "Widget", "package": "", "versions": ["< 2"],
                                               "unaffected": ["2"], "others": "unaffected"})
        questions = '{"ask":"search"}\n{"ask":"events","q":"old"}\n'
        found, events = map(json.loads, self.run_filter("answer", str(self.data), input=questions).stdout.splitlines())
        self.assertEqual([i["versions"][:10] for i in found["items"]], ["Widget < 2", "", ""])
        self.assertEqual({i["versions"][:10] for i in events["items"]}, {"Widget < 2"})

    def show(self, cve, *more):
        return self.run_filter("show", str(self.data), cve, *more)

    def test_show(self):
        self.score("""UPDATE cves SET description='First\x1b[31m line\nSecond line', cvss_version='3.1', cvss_by='CNA',
                      severity_pts=70, usage_pts=0, publicity_pts=0 WHERE id='CVE-2010-10003'""",
                   "INSERT INTO affected VALUES('CVE-2010-10003',0,'Acme','Widget','','[\"< 2\"]','[\"2\"]','unaffected')",
                   "INSERT INTO epss VALUES('CVE-2010-10003',1,1)",
                   """INSERT INTO state VALUES('settings',
                      '{"weights": {"severity": 70, "usage": 10, "prevalence": 10, "publicity": 10}}')""")
        self.index.unlink()
        said = self.show("cve-2010-10003").stdout  # in small letters too
        for text in ("CVE-2010-10003 Old flaw\n", "Score 70.0 out of 100, ranked 1\n", "70.0 of 77.8  CVSS 3.1 rating of 10.0",
                     "on CISA's list since 2010-02-01", "at 99.9%", "not counted", "  Patch it\n  Due date for US federal agencies: 2010-03-01\n",
                     "Affected:     < 2\n", "Not affected: 2; any version not listed\n", "  First[31m line\n  Second line\n"):
            self.assertIn(text, said)
        self.assertFalse(self.index.exists())  # it needs no index

        cve = json.loads(self.show("CVE-2010-10003", "--json").stdout)
        self.assertEqual((cve["score"], cve["rank"], cve["news"], cve["metasploit"]), (70, 1, [], None))
        self.assertEqual(cve["kev"], {"name": "Old", "added": "2010-02-01", "due": "2010-03-01", "ransomware": "Known",
                                      "action": "Patch it"})
        self.assertEqual(cve["affected"][0]["versions"], ["< 2"])
        self.assertEqual({part: why["most"] for part, why in cve["why"].items()},
                         {"severity": 77.78, "usage": 11.11, "prevalence": None, "publicity": 11.11})

    def test_show_with_little_data(self):
        # The points, the settings, the table metasploit and even the score can be missing
        for settings in (None, "[]", "not JSON", '{"weights": {"severity": 0, "usage": 0, "prevalence": 0, "publicity": 0}}'):
            self.score("DROP TABLE IF EXISTS metasploit", "UPDATE cves SET score=NULL WHERE id='CVE-2026-10002'",
                       *([f"INSERT OR REPLACE INTO state VALUES('settings','{settings}')"] if settings else []))
            cve = json.loads(self.show("CVE-2026-10002", "--json").stdout)
            self.assertEqual([cve["title"], cve["score"], cve["rank"], cve["affected"], cve["epss"]],
                             ["Overflow in gizmo parser", None, 3, [], None])
            self.assertEqual({why["most"] for why in cve["why"].values()}, {None}, settings)
            self.assertIn("No severity rating published yet.", self.show("CVE-2026-10002").stdout)
        news = self.show("CVE-2026-10001").stdout
        self.assertIn("1 story or advisory in the last 30 days", news)
        self.assertIn("A story (hn, votes: 1)\n    https://example.org/\n", news)

    def test_show_explains_problems(self):
        for cve, says in (("CVE-2026-99999", "isn't in the data"), ("widget", "isn't a CVE number")):
            found = self.show(cve, "--json")
            self.assertEqual((found.returncode, found.stdout), (1, ""))
            self.assertIn(says, found.stderr)
        self.assertIn("no data file", self.run_filter("show", "/nowhere.db", "CVE-2026-10001").stderr)
        with closing(sqlite3.connect(self.data)) as db, db:
            db.execute("UPDATE state SET value='2' WHERE key='format'")
        self.assertIn("format 2", self.show("CVE-2026-10001").stderr)

    def test_json_has_the_details(self):
        def details():
            item = json.loads(self.run_filter("find", str(self.data), "old", "--json").stdout)["items"][0]
            return item["score"], item["title"], item["description"]

        with closing(sqlite3.connect(self.data)) as db:
            with db:
                db.execute("UPDATE cves SET description='Two\nlines' WHERE id='CVE-2010-10003'")
            self.assertEqual(details(), (70, "Old flaw", "Two\nlines"))
            with db:
                db.execute("UPDATE cves SET title='', description=NULL, score=NULL WHERE id='CVE-2010-10003'")
                db.execute("INSERT OR REPLACE INTO kev(id, name) VALUES('CVE-2010-10003', 'Name from CISA')")
            self.assertEqual(details(), (None, "Name from CISA", ""))
            with db:
                db.execute("DELETE FROM kev")
                db.execute("UPDATE cves SET description=? WHERE id='CVE-2010-10003'", ("Long\n" + "word " * 50,))
            score, title, description = details()
            self.assertRegex(title, r"^Long (word )+word…$")
            self.assertLessEqual(len(title), 120)
            self.assertEqual(description, "Long\n" + "word " * 50)

    def test_terms_from_a_file(self):
        file = Path(self.index.parent, "terms.txt")

        def find(text, *more):
            file.write_text(text, encoding="utf-8-sig")
            found = self.run_filter("find", str(self.data), *more, "--terms", str(file), "--json")
            return [i["id"][-1] for i in json.loads(found.stdout)["items"]] if found.stdout else found.stderr

        self.assertEqual(find("# what we run\r\nold\r\n\r\nacme gizmo\r\n"), ["3", "2"])
        self.assertEqual(find("old\ngizmo", "overflow"), ["2"])  # words narrow it down further
        self.assertEqual(find("old\ngizmo", "--show", "exploited"), ["3"])
        self.assertEqual(find("absent\n" * 5000 + "script"), ["1"])  # no term is left out, however many there are
        self.assertEqual(find("absent"), [])
        self.assertIn("line 2 of", find("old\n!!!"))
        self.assertIn("no search terms", find("# nothing\n"))
        file.unlink()
        self.assertIn("No such file", self.run_filter("find", str(self.data), "--terms", str(file)).stderr)

    def test_problems_are_explained(self):
        self.assertIn("no data file", self.run_filter("find", "/nowhere.db").stderr)
        self.index = "/nowhere/index.db"
        for command in ("find", "answer"):
            said = self.run_filter(command, str(self.data), input="").stderr
            self.assertIn("filter: can't use the search index /nowhere/index.db", said)
            self.assertNotIn("Traceback", said)

    def test_every_line_gets_an_answer(self):
        questions = '{"ask":"search","q":"old"}\nnonsense\n{"ask":"events"}\n'
        lines = self.run_filter("answer", str(self.data), input=questions).stdout.splitlines()
        answers = [json.loads(line) for line in lines]
        self.assertEqual([answers[0]["total"], list(answers[1]), "total" in answers[2]], [1, ["error"], False])
        self.assertEqual(len(answers[2]["items"]), 4)


if __name__ == "__main__":
    unittest.main()

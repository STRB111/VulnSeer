"""Checks that the components fit together, that each one works without the others, and that the checker notices mistakes."""
import json, re, shutil, socket, sqlite3, subprocess, sys, tempfile, time, unittest, urllib.error, urllib.request
from contextlib import closing
from pathlib import Path

import jsonschema
import check, make_sample

ROOT = Path(__file__).parent.parent
SPEC = json.loads(Path(__file__).with_name("filter.schema.json").read_text())


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.data = self.tmp / "sample.db"
        make_sample.make(self.data)

    def alone(self, name):
        """A copy of one component, with none of the others anywhere near it."""
        return shutil.copytree(ROOT / name, self.tmp / "alone" / name)

    def change(self, sql):
        with closing(sqlite3.connect(self.data)) as db, db:
            db.execute(sql)

    def test_sample_fits(self):
        self.assertEqual(check.check_data(self.data), [])

    def test_collector_alone_makes_a_file_that_fits(self):
        run = lambda *args: subprocess.run([sys.executable, str(collector / "collector.py"), "--db", str(path), *args],
                                           capture_output=True, text=True, timeout=60)
        collector, path = self.alone("collector"), self.tmp / "made.db"
        self.assertIn("0 scores changed", run("score").stdout)
        self.assertEqual(check.check_data(path), [])
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("ATTACH ? AS sample", (str(self.data),))
            for table in ("cves", "affected", "kev", "metasploit", "epss", "news", "news_cves"):
                names = ",".join(r[1] for r in db.execute(f"PRAGMA sample.table_info({table})"))
                db.execute(f"INSERT INTO main.{table}({names}) SELECT {names} FROM sample.{table}")
            db.execute("UPDATE cves SET score=NULL, severity_pts=NULL")
        self.assertIn("11 scores changed", run("score").stdout)
        self.assertEqual(check.check_data(path), [])

    def test_filter_alone(self):
        command = [sys.executable, str(self.alone("filter") / "filter.py"), "answer"]
        self.assertEqual(check.check_filter(command, self.data), [])

    def test_answers_match_the_schema(self):
        spec = lambda name: jsonschema.Draft202012Validator({"$ref": f"#/$defs/{name}", "$defs": SPEC["$defs"]})
        for definition in [SPEC["$defs"][n] for n in ("search_answer", "events_answer", "error")] + SPEC["$defs"]["question"]["oneOf"]:
            for example in definition["examples"]:
                jsonschema.Draft202012Validator({**definition, "$defs": SPEC["$defs"]}).validate(example)
        filter_, index = str(ROOT / "filter/filter.py"), str(self.tmp / "i.db")
        subprocess.run([sys.executable, filter_, "--index", index, "find", str(self.data)], capture_output=True, check=True, timeout=30)
        questions = [{"ask": "search"},
                     {"ask": "search", "q": "cisco", "time": "1y", "show": ["exploited", "changed"], "limit": 1, "offset": 0},
                     {"ask": "events", "show": ["news"]}, {"ask": "events"}]
        for question in questions:
            spec("question").validate(question)
        lines = subprocess.run([sys.executable, filter_, "--index", index, "answer", str(self.data)],
                               input="\n".join(map(json.dumps, questions)) + "\n{}\n",  # the last one makes no sense
                               capture_output=True, text=True, timeout=30).stdout.splitlines()
        for name, line in zip(("search_answer", "search_answer", "events_answer", "events_answer", "error"), lines, strict=True):
            spec(name).validate(json.loads(line))

    def fetch(self, port, path):
        """A page from the website, without going through a proxy if one is set."""
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}{path}", timeout=15) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as err:
            with err:
                return err.code, err.read().decode()

    def start(self, *options):
        """Start the real website on a free port, and return the port once it answers."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        web = subprocess.Popen([sys.executable, str(self.alone("web") / "app.py"), "--data", str(self.data), "--port", str(port), *options],
                               stderr=subprocess.DEVNULL)
        self.addCleanup(web.wait)
        self.addCleanup(web.kill)
        for _ in range(100):
            try:
                self.fetch(port, "/health")
                return port
            except urllib.error.URLError:
                time.sleep(0.1)
        self.fail("the website didn't start")

    def test_webpage_alone(self):
        port = self.start()
        status, html = self.fetch(port, "/")
        self.assertEqual((status, html.count('<a class="ti"'), "<form" in html), (200, 11, False))
        self.assertEqual(self.fetch(port, "/cve/CVE-2021-44228")[0], 200)

    def test_webpage_with_the_filter(self):
        port = self.start("--filter", f"{sys.executable} {self.alone('filter') / 'filter.py'} answer")
        for _ in range(100):
            status, html = self.fetch(port, "/?q=log4j")
            if status == 200:
                break
            time.sleep(0.1)
        self.assertEqual(re.findall(r'class="ti" href="/cve/([^"]+)', html), ["CVE-2021-44228"])
        self.assertIn("CVE-2021-44228-attacks", self.fetch(port, "/feed?q=log4j")[1])

    def test_mcp_alone_and_with_the_filter(self):
        server, filter_ = self.alone("mcp") / "server.py", self.alone("filter") / "filter.py"
        call = lambda tool, **arguments: {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}

        def answers(*options, calls):
            done = subprocess.run([sys.executable, str(server), "--data", str(self.data), *options], capture_output=True, text=True,
                                  timeout=60, input="".join(json.dumps(c) + "\n" for c in calls))
            return [json.loads(json.loads(line)["result"]["content"][0]["text"]) for line in done.stdout.splitlines()]

        listed, one = answers(calls=[call("list_cves"), call("get_cve", id="CVE-2021-44228")])
        self.assertEqual((listed["total"], len(listed["items"]), one["score"]), (11, 11, 90))
        listed, = answers("--filter", f"{sys.executable} {filter_} answer", calls=[call("list_cves", q="log4j", show=["exploited"])])
        self.assertEqual([i["id"] for i in listed["items"]], ["CVE-2021-44228"])

    def test_metasploit_is_optional(self):
        self.change("DROP TABLE metasploit")
        self.assertEqual(check.check_data(self.data), [])
        port = self.start()
        for path in ("/", "/cve/CVE-2021-44228"):
            self.assertEqual(self.fetch(port, path)[0], 200)

    def test_checker_notices_mistakes_in_data(self):
        for sql, says in (
                ("UPDATE cves SET score=101 WHERE id='CVE-2021-44228'", "score isn't a number from 0 to 100 in 1 rows, such as CVE-2021-44228"),
                ("UPDATE cves SET published='yesterday'", "published isn't a time"),
                ("UPDATE state SET value='2' WHERE key='format'", "format must be 1"),
                ("DELETE FROM state WHERE key='rules'", "rules is missing"),
                ("UPDATE metasploit SET url='javascript:x'", "metasploit: url doesn't start with https:// in 3 rows"),
                ("UPDATE affected SET versions='[1]' WHERE cve='CVE-2021-44228'", "versions or unaffected isn't a JSON list of text in 1 rows"),
                ("UPDATE affected SET unaffected='x'", "versions or unaffected isn't a JSON list"),
                ("UPDATE affected SET others='maybe'", "others isn't affected"),
                ("INSERT INTO affected VALUES('CVE-1999-0001',0,'','','','[]','[]',NULL)", "the CVE isn't in cves in 1 rows"),
                ("ALTER TABLE cves DROP COLUMN title", "no column title"),
                ("DROP TABLE epss", "no table epss")):
            self.change(sql)
            self.assertIn(says, "\n".join(check.check_data(self.data)))
        self.assertIn("no file", check.check_data(self.tmp / "nothing")[0])

    def test_checker_notices_mistakes_in_a_filter(self):
        program = self.tmp / "f.py"
        for body, says in (
                ("print('{\"total\": 0, \"items\": []}', flush=True)", "a search for everything finds 0"),
                ("break", "no answer"),
                ("print('[]', flush=True)", "isn't an object")):
            program.write_text(f"import sys\nfor line in sys.stdin:\n    {body}\n")
            self.assertIn(says, "\n".join(check.check_filter([sys.executable, str(program)], self.data)))
        # A filter that doesn't know "or": the real one, but it never gets to see the word
        program.write_text(f"""import subprocess, sys
real = subprocess.Popen([sys.executable, {str(ROOT / 'filter/filter.py')!r}, "answer", sys.argv[1]], stdin=subprocess.PIPE, text=True)
for line in sys.stdin:
    real.stdin.write(line.replace(" or ", " "))
    real.stdin.flush()
real.stdin.close()
real.wait()
""")
        wrong = check.check_filter([sys.executable, str(program)], self.data)
        self.assertEqual(len(wrong), 1, wrong)
        self.assertIn("doesn't find both", wrong[0])


if __name__ == "__main__":
    unittest.main()

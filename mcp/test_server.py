"""Tests for the MCP component, with a made-up data file and a stand-in for the filter.

Run from this folder with: python3 -m unittest test_server
"""
import json, sqlite3, subprocess, sys, tempfile, unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

import server

HERE = Path(__file__).parent
SCHEMA = (HERE.parent / "format/schema.sql").read_text()
# A filter that isn't ready for the first question, and then finds one CVE that is in the data and one that is gone.
# It remembers the questions in a file next to the data file.
FILTER = """
import json, sys
for n, line in enumerate(sys.stdin):
    open(sys.argv[1] + ".asked", "a").write(line)
    found = {"total": 7, "items": [{"id": i, "new": True, "rise": 6.5} for i in ("CVE-2026-10002", "CVE-2026-99999")]}
    print(json.dumps(found if n else {"error": "not ready yet"}), flush=True)
"""


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name, "t.db")
        self.change(SCHEMA)
        self.change("""
            INSERT INTO cves(id,title,description,score,severity_pts,cvss) VALUES
              ('CVE-2026-10001','Top flaw','Text',90,70,10), ('CVE-2026-10002','','Overflow in gizmo parser',35,35,NULL),
              ('CVE-2026-10003','Unranked','',NULL,NULL,NULL);
            INSERT INTO affected VALUES('CVE-2026-10001',0,'Acme','Widget','','["< 2"]','["2 (fix)"]','unaffected');
            INSERT INTO kev VALUES('CVE-2026-10001','Top','2026-12-01',NULL,'Known','Patch it');
            INSERT INTO epss VALUES('CVE-2026-10001',0.9,0.99);
            INSERT INTO metasploit VALUES('CVE-2026-10001','exploit/x','https://example.org/x');
            INSERT INTO news VALUES('hn','1','A story','https://example.org/1',5,'2026-12-20T00:00:00Z');
            INSERT INTO news_cves VALUES('hn','1','CVE-2026-10001');
            INSERT INTO sources VALUES('hn','Hacker News','https://example.org','Publicity',NULL);
            INSERT INTO state VALUES('format','1'),('scored_at','2026-12-26T10:00:00Z'),('rules','r'),
              ('settings','{"weights":{"severity":70}}');""")

    def change(self, sql):
        with closing(sqlite3.connect(self.data)) as db, db:
            db.executescript(sql)

    def request(self, method, app=None, **params):
        """The reply to a request, made by calling the server directly."""
        app = app or server.Server(self.data)
        return app.reply(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))

    def use(self, tool, app=None, **arguments):
        """The answer of a tool, and whether it failed."""
        result = self.request("tools/call", app, name=tool, arguments=arguments)["result"]
        text = result["content"][0]["text"]
        return (text if result["isError"] else json.loads(text)), result["isError"]

    def with_filter(self, program=FILTER):
        path = self.data.with_name("filter.py")
        path.write_text(program)
        app = server.Server(self.data, server.Filter([sys.executable, str(path)], self.data))
        self.addCleanup(app.filter.stop)
        return app

    def test_current_apps(self):
        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
        found = self.request("server/discover", _meta=meta)["result"]
        self.assertEqual((found["supportedVersions"], found["resultType"]), (["2026-07-28"], "complete"))
        listed = self.request("tools/list", _meta=meta)["result"]
        self.assertEqual([t["name"] for t in listed["tools"]], ["list_cves", "get_cve"])
        meta = {"io.modelcontextprotocol/protocolVersion": "2099-01-01"}
        error = self.request("tools/list", _meta=meta)["error"]
        self.assertEqual((error["code"], error["data"]["supported"]), (-32022, ["2026-07-28"]))

    def test_older_apps(self):
        for asked, got in (("2025-06-18", "2025-06-18"), ("2099-01-01", "2025-11-25")):
            self.assertEqual(self.request("initialize", protocolVersion=asked)["result"]["protocolVersion"], got)
        self.assertIn("result", self.request("ping"))

    def test_bad_requests(self):
        app = server.Server(self.data)
        self.assertIsNone(app.reply('{"jsonrpc":"2.0","method":"notifications/initialized"}'))
        for line, code in (("nonsense", -32700), ("[]", -32600), ('{"id":1,"method":"x"}', -32601),
                           ('{"id":1,"method":"tools/list","params":[1]}', -32602),
                           ('{"id":1,"method":"tools/call","params":{"name":"x"}}', -32602)):
            self.assertEqual(app.reply(line)["error"]["code"], code, line)

    def test_list_without_a_filter(self):
        found, failed = self.use("list_cves", limit=2)
        self.assertEqual((failed, found["total"], found["scored_at"]), (False, 3, "2026-12-26T10:00:00Z"))
        self.assertEqual([(i["id"], i["title"], i["exploited"]) for i in found["items"]],
                         [("CVE-2026-10001", "Top flaw", True), ("CVE-2026-10002", "Overflow in gizmo parser", False)])
        self.assertEqual([i["id"] for i in self.use("list_cves", offset=2)[0]["items"]], ["CVE-2026-10003"])
        self.assertIn("unknown: q", self.use("list_cves", q="widget")[0])

    def test_list_with_a_filter(self):
        found, failed = self.use("list_cves", self.with_filter(), q="gizmo", show=["new"], time="30d")
        self.assertEqual((failed, found["total"]), (False, 7))
        self.assertEqual([(i["id"], i["score"], i["new"], i["rise"]) for i in found["items"]], [("CVE-2026-10002", 35, True, 6.5)])
        asked = Path(f"{self.data}.asked").read_text().splitlines()
        question = {"ask": "search", "limit": 20, "offset": 0, "q": "gizmo", "show": ["new"], "time": "30d"}
        self.assertEqual([json.loads(line) for line in asked], [question, {"ask": "search", "limit": 1}, question])

    def test_a_wrong_first_question_fails_at_once(self):
        app = self.with_filter("""
import json, sys
for line in sys.stdin:
    print(json.dumps({"error": "too many words"} if "q" in json.loads(line) else {"total": 0, "items": []}), flush=True)
""")
        with mock.patch.object(server.time, "sleep", side_effect=AssertionError("it waited")):
            self.assertEqual(self.use("list_cves", app, q="x"), ("Error: too many words", True))

    def test_rises_have_a_beginning(self):
        app = self.with_filter("""
import sys
for line in sys.stdin:
    print('{"total": 0, "rises_since": "2026-12-26T09:00:00Z", "items": []}', flush=True)
""")
        self.assertEqual(self.use("list_cves", app, show=["changed"])[0]["rises_since"], "2026-12-26T09:00:00Z")
        self.assertNotIn("rises_since", self.use("list_cves", app)[0])

    def test_filter_that_stops(self):
        app = self.with_filter("")
        text, failed = self.use("list_cves", app)
        self.assertTrue(failed)
        self.assertIn("the filter didn't answer", text)
        self.assertFalse(self.use("get_cve", app, id="CVE-2026-10001")[1])  # the rest still works

    def test_wrong_arguments(self):
        app = self.with_filter()
        for arguments, says in (({"limit": 101}, "limit must be"), ({"limit": True}, "limit must be"), ({"q": 1}, "q must be text"),
                                ({"time": "2d"}, "time must be one of"), ({"show": "new"}, "show must be a list"),
                                ({"show": [[]]}, "show must be a list")):
            text, failed = self.use("list_cves", app, **arguments)
            self.assertTrue(failed)
            self.assertIn(says, text)
        self.assertIn("missing: id", self.use("get_cve")[0])

    def test_get(self):
        found, failed = self.use("get_cve", id=" cve-2026-10001 ")
        self.assertEqual((failed, found["rank"], found["score"], found["weights"]), (False, 1, 90, {"severity": 70}))
        self.assertEqual(found["affected"], [{"vendor": "Acme", "product": "Widget", "package": "", "versions": ["< 2"],
                                              "unaffected": ["2 (fix)"], "others": "unaffected"}])
        self.assertEqual((found["kev"]["action"], found["epss"]["probability"], found["metasploit"]["name"]),
                         ("Patch it", 0.9, "exploit/x"))
        self.assertEqual([(s["source"], s["title"]) for s in found["news"]], [("Hacker News", "A story")])
        self.assertNotIn("affected_left_out", found)
        found = self.use("get_cve", id="CVE-2026-10003")[0]
        self.assertEqual((found["rank"], found["kev"], found["affected"], found["news"]), (3, None, [], []))
        self.assertIn("isn't a CVE number", self.use("get_cve", id="log4j")[0])
        self.assertIn("isn't in the data", self.use("get_cve", id="CVE-1999-0001")[0])

    def test_metasploit_is_optional(self):
        self.change("DROP TABLE metasploit")
        self.assertIsNone(self.use("get_cve", id="CVE-2026-10001")[0]["metasploit"])

    def test_long_lists_are_cut(self):
        many = json.dumps([str(n) for n in range(server.MOST_VERSIONS + 5)])
        self.change(f"""INSERT INTO affected VALUES('CVE-2026-10002',0,'','A','','{many}','[]',NULL),
            ('CVE-2026-10002',1,'','B','','["1"]','["2"]',NULL)""")
        found = self.use("get_cve", id="CVE-2026-10002")[0]
        self.assertEqual([len(p["versions"]) for p in found["affected"]], [server.MOST_VERSIONS])
        self.assertEqual(found["affected_left_out"], {"products": 1, "versions": 7})

    def test_program(self):
        """The real program: one line for each request, and it ends when its input does."""
        ask = lambda id_, method: json.dumps({"jsonrpc": "2.0", "id": id_, "method": method}) + "\n"
        run = lambda data: subprocess.run([sys.executable, str(HERE / "server.py"), "--data", str(data)], capture_output=True,
                                          text=True, timeout=20, input=ask("a", "tools/list") + "\n" + ask(2, "ping"))
        self.assertEqual([json.loads(line)["id"] for line in run(self.data).stdout.splitlines()], ["a", 2])
        failed = run(self.data.with_name("nothing.db"))
        self.assertEqual((failed.returncode, failed.stdout), (1, ""))
        self.assertIn("mcp: can't use", failed.stderr)


if __name__ == "__main__":
    unittest.main()

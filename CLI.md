# VulnSeer on the command line

Requires Python with SQLite 3.43+. Run from the repository folder. `--help` works on every command except those in `format/`.

## Get data

    python3 format/make_sample.py sample.db              # a few real CVEs, offline
    python3 collector/collector.py --db vulnseer.db once # everything: about 6 minutes, 2 GB

## Search

    python3 filter/filter.py find vulnseer.db                    # highest scores
    python3 filter/filter.py find vulnseer.db cisco ios          # all words must match
    python3 filter/filter.py find vulnseer.db cisco or fortinet  # either
    python3 filter/filter.py find vulnseer.db --show exploited --time 30d
    python3 filter/filter.py find vulnseer.db --terms products.txt

Output is score, CVE and title, then the affected versions, shortened if there are many:

     90.0  CVE-2021-44228    Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI
                             Affects: Apache Log4j2 >= 2.0-beta9, < 2.3.1; >= 2.4, < 2.12.2; >= 2.13.0, < 2.15.0

| Option | Effect |
| --- | --- |
| `--show` | `exploited`, `new` (published in the last 7 days), `news`, `unscored` (no severity rating) or `changed` (new, or up 5+ points, in the last day; see [Search index](#search-index)). Repeat it to require several |
| `--time` | `30d`, `1y` or `all` (default): published, added to CISA's exploited list or in the news within that time |
| `--terms FILE` | One search per line, any of which may match. `#` starts a comment line |
| `--limit`, `--offset` | Page through results: 20 by default, 200 at most |
| `--json` | The total, and for each CVE the score, title, description, score rise and every affected and unaffected version |

Only the IDs, for scripts:

    python3 filter/filter.py find vulnseer.db --show exploited --json | jq -r '.items[].id'

Every affected version of one CVE:

    python3 filter/filter.py find vulnseer.db CVE-2021-44228 --json | jq '.items[0].affected'

## Show one CVE

    python3 filter/filter.py show vulnseer.db CVE-2021-44228

Prints the score and rank, the points and reason for each part of the score, what CISA says to do, every affected version, the description, news and links. `--json` gives the same as one object, with the names in `format/schema.sql`. `why` has the reason for each part and the most points it can earn. Exits with 1 if the CVE isn't in the data.

    python3 filter/filter.py show vulnseer.db CVE-2021-44228 --json | jq '.why'

## Search index

`find` writes its index to `vulnseer.db.filter.db`; `show` needs none. To put it elsewhere, give `--index` before `find`:

    python3 filter/filter.py --index /tmp/index.db find vulnseer.db cisco

The index is updated by each `find`, which is also when it learns of rising scores. For `--show changed` to include them, run `find` at least once a day.

## Read the results

- **Score:** 0 to 100, higher means look at it sooner. By default severity (CVSS) counts for 70, and use in attacks, number of users and publicity for 10 each. It doesn't know what you run or expose.
- **Missing data:** without a CVSS rating, severity counts as 5.0 of 10 until one arrives. `find --show unscored` lists those CVEs. Without data on users, that part is left out and the rest scaled up to 100.
- **"versions not given":** the CVE record doesn't list any, or hasn't been read yet. It doesn't mean that a product is safe.
- **A match that doesn't show your word:** another organization, such as Red Hat or Siemens, named that product in the CVE record. The affected versions shown are for the product the reporter named, not for that one.
- **Freshness:** `scored_at`, in `--json` and the MCP tools, is the last scoring, in UTC. A source can still be behind, so check `collector.py --db vulnseer.db status` for each one's last update.

## Collect

    python3 collector/collector.py --db vulnseer.db COMMAND

| Command | Effect |
| --- | --- |
| `run` | Keep updating, each source every 20 minutes |
| `once [SOURCE]` | Update one source or all, then exit. Exits with 1 if any failed |
| `score` | Recalculate scores after a change to `settings.json` |
| `status` | Last update and last error of each source, and how many changed CVEs still have to be downloaded |

Sources: `cve`, `kev`, `metasploit`, `epss`, `hn`, `installs`, `cisa`, `certeu`, `ncsc`. `--settings FILE` uses another settings file.

## Serve the website

    pip install waitress
    python3 web/app.py --data vulnseer.db --port 8080 --filter "python3 filter/filter.py answer"

It listens on 127.0.0.1 unless `--host` says otherwise. Without `--filter` there is no search or RSS.

## Connect an LLM app

The MCP component gives LLM apps two tools: `list_cves` (search) and `get_cve` (everything about one CVE). The app starts it and talks to it over standard input and output. Use full paths. For Claude Code:

    claude mcp add vulnseer -- python3 /path/to/mcp/server.py --data /path/to/vulnseer.db --filter "python3 /path/to/filter/filter.py answer"

Most other apps take JSON:

    {"mcpServers": {"vulnseer": {
      "command": "python3",
      "args": ["/path/to/mcp/server.py", "--data", "/path/to/vulnseer.db",
               "--filter", "python3 /path/to/filter/filter.py answer"]}}}

Without `--filter`, `list_cves` only pages through the ranking. The app must run on the computer that has the data file, and what the tools return goes to whatever LLM the app uses.

## Installed copy

After `install.sh`, the programs are in `/opt` and the data is in `/var/lib/vulnrank`:

    python3 /opt/vulnfilter/filter.py --index ~/vulnseer-index.db find /var/lib/vulnrank/vulnrank.db cisco

The MCP component is in `/opt/vulnmcp`. Give its filter an index that your user can write to:

    claude mcp add vulnseer -- python3 /opt/vulnmcp/server.py --data /var/lib/vulnrank/vulnrank.db --filter "python3 /opt/vulnfilter/filter.py --index $HOME/vulnseer-index.db answer"

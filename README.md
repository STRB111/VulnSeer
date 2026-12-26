# VulnSeer

Vulnerabilities ranked by risk. Collects CVEs, exploitation data and security news from free sources, scores each CVE out of 100, and serves the ranking as a website.

There are three components, and an optional fourth for LLM apps. Each one works alone, with the others, or with a replacement you write.

| Component | Purpose | Requires |
| --- | --- | --- |
| `collector/` | Downloads the sources, scores every CVE and writes one SQLite file | Python |
| `filter/` | Searches and filters that file | Python with SQLite 3.43+ |
| `web/` | Serves that file as a website. With a filter it adds search, filters and RSS | Python, waitress |
| `mcp/` | Optional. Lets LLM apps read that file through the Model Context Protocol. With a filter it adds search | Python |

They share no code, only the data file described in `format/schema.sql`. Only the collector makes outbound connections, the website listens on 127.0.0.1 by default, and the MCP component uses only standard input and output. Tested with Python 3.13.

## Quick start

    pip install waitress
    python3 format/make_sample.py sample.db
    python3 web/app.py --data sample.db --filter "python3 filter/filter.py answer"

The site is at http://127.0.0.1:8080. The filter also works from the command line:

    python3 filter/filter.py find sample.db cisco or fortinet --show exploited

And it shows everything about one CVE, including why it has its score:

    python3 filter/filter.py show sample.db CVE-2021-44228

In a search, all words must match, and `or` separates alternatives. The website's search box and RSS feeds work the same way. All commands and options are in [CLI.md](CLI.md).

To search for a list, such as the products you run, put one search on each line of a text file. CVEs that match any line are found. There is no limit on the number of lines, and lines that start with `#` are skipped:

    python3 filter/filter.py find sample.db --terms products.txt --time 30d

For real data, use `python3 collector/collector.py --db vulnseer.db once`, or `run` instead of `once` to check every source every 20 minutes, staggered. The first run takes about 6 minutes and 2 GB of disk space.

## Install

On Debian 13 or similar, as root:

    sh install.sh

This installs and connects the collector, filter and website. To install only some, or to add the MCP component, run `install.sh` in their folders. Rerun to update; data and settings are kept. If an update adds a source, copy its settings from `collector/settings.json` to `/opt/vulnrank/settings.json`; the collector's log names what is missing.

Recommended specs for a container or VM that runs all three components:

| | Recommended | Measured use |
| --- | --- | --- |
| CPU | 2 cores | The collector uses one core, in short bursts after the first run |
| Memory | 2 GiB | About 750 MiB if every component peaks at once |
| Disk | 8 GB | 0.7 GB of data and search index, about 1.7 GB during the first run |

Measured in December 2026 with 434,000 CVEs. Disk use excludes the operating system.

| Component | Program and settings | Data | Service and user |
| --- | --- | --- | --- |
| Collector | `/opt/vulnrank` | `/var/lib/vulnrank` | `vulnrank` |
| Filter | `/opt/vulnfilter` | | Started by the website |
| Website | `/opt/vulnweb` | `/var/lib/vulnweb` (search index) | `vulnweb` |
| MCP | `/opt/vulnmcp` | | Started by the LLM app |

The collector is installed as `vulnrank`, an earlier name of the project, so that updates keep finding existing data and settings.

The listening address, port and filter command are in `/opt/vulnweb/settings.json`. A website installed on its own has no filter; to add one, install the filter and set:

    "filter": ["/usr/bin/python3", "/opt/vulnfilter/filter.py", "--index", "/var/lib/vulnweb/filter.db", "answer"]

The path to the data file is in `vulnweb.service`, which updates overwrite.

## Scoring

| Factor | Points |
| --- | --- |
| Severity | 70 |
| Use in attacks | 10 |
| Number of users | 10 |
| Publicity | 10 |

Without data on the number of users, that factor is left out and the rest is scaled to 100. The weights are in `collector/settings.json`. If you change the scoring code, raise `FORMULA` in `collector/ranker.py`, or "What's changed" reports the difference as rising scores.

## Write your own component

Any language works. `format/` contains:

- `schema.sql`: the data file, written by a collector and read by a filter or website.
- `filter.schema.json`: the JSON lines protocol between a website, or the MCP component, and the filter process it starts.
- `make_sample.py`: makes a data file with a few real CVEs.
- `check.py`: checks a data file or a filter against the format.

      python3 format/check.py data my-data.db
      python3 format/check.py filter "my-filter --option" sample.db

Both formats are at version 1. For a breaking change, raise the number in `schema.sql`, `check.py`, `collector/database.py`, `filter/index.py`, `web/data.py` and `mcp/server.py`.

## Tests

    pip install waitress jsonschema
    (cd collector && python3 -m unittest test_collector)
    (cd filter && python3 -m unittest test_filter)
    (cd web && python3 -m unittest test_app)
    (cd mcp && python3 -m unittest test_server)
    (cd format && python3 -m unittest test_format)

`test_format` covers the components together and each one alone.

## Sources

CVE List, CISA Known Exploited Vulnerabilities, Metasploit (BSD 3-clause), EPSS, CISA advisories, CERT-EU advisories (CC BY 4.0), UK NCSC (Open Government Licence v3.0) and Hacker News. User numbers come from WordPress.org, PyPI, Debian popcon and our own estimates in `collector/product_estimates.json`. CERT-EU, the NCSC and Metasploit require the credits in the page footer. No source needs an API key.

## Licence

MIT, see `LICENSE`. The fonts in `web/static/` have their own licences next to them. The CVEs in `format/sample.sql` come from the CVE List, CISA, Metasploit, EPSS and Hacker News.

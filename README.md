# Vulnerabilities ranked by risk

Gathers security vulnerabilities from free sources, ranks them by risk, and shows them on a web page, for anyone working in cybersecurity.

It is made of three parts. Use any one of them, combine them, or replace one with your own.

| Part | What it does | What it needs |
| --- | --- | --- |
| `collector/` | Downloads the sources, scores every CVE and writes them to one data file | Python |
| `filter/` | Searches and filters a data file | Python, a data file |
| `web/` | Shows a data file as a website. With a filter it also has search, filters and RSS | Python with waitress, a data file |

The parts share no code. They only share the data file, an SQLite database that is described in `format/schema.sql`.

Everything stays on your computer. Only the collector goes online, to download from its sources. The website answers only the computer it runs on, unless you change that. Python 3.13 is what it is tested with.

## Try it

Make a small sample file, or collect the real data. The first collection downloads every CVE, takes about 6 minutes and needs about 2 GB of disk space.

    python3 format/make_sample.py sample.db
    python3 collector/collector.py --db vulnrank.db once

Then use the parts you want:

    # Search from the command line
    python3 filter/filter.py find sample.db cisco --show exploited

    # The website, at http://127.0.0.1:8080
    pip install waitress
    python3 web/app.py --data sample.db

    # The website with search, filters and RSS
    python3 web/app.py --data sample.db --filter "python3 filter/filter.py answer"

`collector.py ... run` keeps the data current: each source is checked every 20 minutes, at a different minute. Each program explains its other options with `--help`.

## Scores

Each vulnerability gets a score out of 100. Severity counts most (70), then use in real attacks (10), number of users (10) and publicity (10). When there is no data on the number of users, that part is left out and the rest is scaled to 100. The weights are in `collector/settings.json`.

When the scoring code changes, raise `FORMULA` in `collector/ranker.py`. Otherwise "What's changed" reports the change as scores rising.

## Write your own part

`format/` has what you need, in any programming language:

- `schema.sql` is the data file. A collector writes it, and a filter or webpage reads it.
- `filter.schema.json` is how a webpage talks to a filter: the webpage starts the filter as a program and they exchange lines of JSON.
- `make_sample.py` makes a data file with a few real CVEs, so you don't need a collector to build the other parts.
- `check.py` tells you what doesn't fit:

      python3 format/check.py data my-data.db
      python3 format/check.py filter "my-filter --option" sample.db

Both descriptions are format 1. If a change would break existing parts, raise the number in `schema.sql`, `check.py` and all three parts (`FORMAT` in `collector/database.py`, `filter/index.py` and `web/data.py`).

## Install on a server

This needs Debian 13 or a similar system with systemd and Python. The filter also needs SQLite 3.43 or newer. As root, install all three parts and connect them:

    sh install.sh

Or install only the parts you want:

    sh collector/install.sh
    sh filter/install.sh
    sh web/install.sh

Run the same scripts to update. They are short, so you can read what they do first. This is what they add:

| Part | Program and settings | Data | Service and user |
| --- | --- | --- | --- |
| Collector | `/opt/vulnrank` | `/var/lib/vulnrank` | `vulnrank` |
| Filter | `/opt/vulnfilter` | None of its own | None, the website starts it |
| Website | `/opt/vulnweb` | `/var/lib/vulnweb`, for the search index | `vulnweb` |

The website script also installs `python3-waitress` if it's missing. An update keeps your data and both `settings.json` files.

The website is at http://127.0.0.1:8080, and only that computer can open it. To let other computers in, set `host` to `0.0.0.0` in `/opt/vulnweb/settings.json` and run `systemctl restart vulnweb`.

A website installed with its own script has no search. To add it, install the filter and set this in the same file:

    "filter": ["/usr/bin/python3", "/opt/vulnfilter/filter.py", "--index", "/var/lib/vulnweb/filter.db", "answer"]

To show a data file from somewhere else than the collector here, run `systemctl edit --full vulnweb` and change the path after `--data`. An update puts the original path back.

## Sources

CVE List, CISA Known Exploited Vulnerabilities, EPSS, CISA advisories, CERT-EU advisories (CC BY 4.0), UK NCSC (Open Government Licence v3.0) and Hacker News. The number of users is based on WordPress.org, PyPI, Debian popcon and our own estimates in `collector/product_estimates.json`. The page footer carries the credits that CERT-EU and the NCSC require.

## Run the tests

    pip install waitress jsonschema
    (cd collector && python3 -m unittest test_collector)
    (cd filter && python3 -m unittest test_filter)
    (cd web && python3 -m unittest test_app)
    (cd format && python3 -m unittest test_format)

The last one tests the parts together, and each one without the others.

## Licence

The code is under the MIT licence, see `LICENSE`. The Inter and Space Grotesk fonts in `web/static/` have their own licences next to them. The CVEs in `format/sample.sql` come from the CVE List, CISA, EPSS and Hacker News, not from this project.

## Passwords and keys

This project needs none: every source is free and open. If that changes, keep the secret on the server, outside this folder, and have the code read it from there. `.gitignore` skips the usual files for secrets, such as `.env` and `*.key`.

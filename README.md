# Vulnerabilities ranked by risk

A public web page that gathers security vulnerabilities from free sources and ranks them by risk, for anyone working in cybersecurity.

Each vulnerability gets a score out of 100. Severity counts most (70), then use in real attacks (10), number of users (10) and publicity (10). When there is no data on the number of users, that part is left out and the rest is scaled to 100. The weights are in `collector/settings.json`.

## Parts

- `collector/` reads the sources, scores every CVE and stores the result in a SQLite database. It uses only the Python standard library. Each source is checked every 20 minutes, at a different minute.
- `web/` serves the page from that database, read-only. It is a Python WSGI app run by waitress, with no JavaScript, and it offers an RSS feed for any search.

## Sources

CVE List, CISA Known Exploited Vulnerabilities, EPSS, CISA advisories, CERT-EU advisories (CC BY 4.0), UK NCSC (Open Government Licence v3.0) and Hacker News. The number of users is based on WordPress.org, PyPI, Debian popcon and our own estimates in `collector/product_estimates.json`. The page footer carries the credits that CERT-EU and the NCSC require.

## Run the tests

    (cd collector && python3 -m unittest test_collector)
    pip install waitress
    (cd web && python3 -m unittest test_app)

## Run it locally

    python3 collector/collector.py --db vulnrank.db once
    python3 web/app.py --db vulnrank.db --settings collector/settings.json --port 8080

The first command downloads the full CVE list, so it takes a while.

## Install on a server

On Debian, as root, install the collector first and then the website:

    sh collector/install.sh
    sh web/install.sh

This sets up two systemd services, `vulnrank` and `vulnweb`, with the site on port 8080. Run the same scripts to update. An existing `/opt/vulnrank/settings.json` is kept, so copy new settings over by hand.

When the scoring code changes, raise `FORMULA` in `collector/collector.py`. Otherwise "What's changed" reports the change as scores rising.

## Fonts

Inter and Space Grotesk are served from `web/static/` under the licences next to them.

## Passwords and keys

This project needs none: every source is free and open. If that changes, keep the secret on the server, outside this folder, and have the code read it from there. `.gitignore` skips the usual files for secrets, such as `.env` and `*.key`.

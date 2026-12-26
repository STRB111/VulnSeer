#!/bin/sh
# Installs or updates the filter. Run as root: sh filter/install.sh
# There is no service, because a webpage or a person starts the filter when it is needed.
set -eu
cd "$(dirname "$0")"

# 1. Check what it needs: root, and Python with SQLite 3.43 or newer. Debian 13 has both.
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
[ -x /usr/bin/python3 ] || { echo "Install Python first: apt install python3" >&2; exit 1; }
/usr/bin/python3 -c 'import sqlite3, sys; sys.exit(sqlite3.sqlite_version_info < (3, 43))' ||
  { echo "The filter needs SQLite 3.43 or newer, which this system's Python doesn't have." >&2; exit 1; }

# 2. Copy the program.
install -d /opt/vulnfilter
install -m 644 filter.py details.py index.py search.py show.py /opt/vulnfilter/

echo "Filter installed. To see how to use it: python3 /opt/vulnfilter/filter.py --help"

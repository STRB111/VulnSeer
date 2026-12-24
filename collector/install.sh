#!/bin/sh
# Installs or updates the collector as a service. Run as root: sh collector/install.sh
# Settings and data that are already there are kept.
set -eu
cd "$(dirname "$0")"

# 1. Check what it needs: root, systemd and Python.
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This needs systemd, to run the collector as a service." >&2; exit 1; }
[ -x /usr/bin/python3 ] || { echo "Install Python first: apt install python3" >&2; exit 1; }

# 2. Make a user without a login, which the collector runs as.
id vulnrank >/dev/null 2>&1 ||
  useradd --system --home-dir /var/lib/vulnrank --shell /usr/sbin/nologin vulnrank

# 3. Copy the program.
install -d /opt/vulnrank
install -m 644 collector.py database.py ranker.py sources.py versions.py product_estimates.json /opt/vulnrank/
[ -e /opt/vulnrank/settings.json ] || install -m 644 settings.json /opt/vulnrank/

# 4. Start it now, and whenever the computer starts. The service makes /var/lib/vulnrank for the data.
install -m 644 vulnrank.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable vulnrank
systemctl restart vulnrank

echo "Collector installed. The first download takes about 6 minutes. To follow it: journalctl -fu vulnrank"

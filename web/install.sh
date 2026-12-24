#!/bin/sh
# Installs or updates the website as a service. Run as root: sh web/install.sh
# Settings that are already there are kept.
set -eu
cd "$(dirname "$0")"

# 1. Check what it needs: root, systemd, Python and waitress, the Python web server. Waitress is installed if it's missing.
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This needs systemd, to run the website as a service." >&2; exit 1; }
[ -x /usr/bin/python3 ] || { echo "Install Python first: apt install python3" >&2; exit 1; }
/usr/bin/python3 -c 'import waitress' 2>/dev/null || {
  apt-get update
  apt-get install -y --no-install-recommends python3-waitress
}

# 2. Make a user without a login, which the website runs as.
id vulnweb >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin vulnweb

# 3. Copy the program.
install -d /opt/vulnweb/static
install -m 644 app.py cve_page.py data.py feed.py layout.py list_page.py rules_page.py text.py /opt/vulnweb/
install -m 644 static/* /opt/vulnweb/static/
[ -e /opt/vulnweb/settings.json ] || install -m 644 settings.json /opt/vulnweb/

# 4. Start it now, and whenever the computer starts. vulnweb.service says which data file it shows.
install -m 644 vulnweb.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable vulnweb
systemctl restart vulnweb

echo "Website installed. Its address, port and filter are in /opt/vulnweb/settings.json. To see its messages: journalctl -u vulnweb"

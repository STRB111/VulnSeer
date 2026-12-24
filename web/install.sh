#!/bin/sh
# Installs or updates the website. Run as root from this folder. Existing settings are kept.
set -eu
cd "$(dirname "$0")"
python3 -c "import waitress" 2>/dev/null || { apt-get update && apt-get install -y --no-install-recommends python3-waitress; }
id vulnweb >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin vulnweb
install -d /opt/vulnweb /opt/vulnweb/static
install -m 755 app.py /opt/vulnweb/app.py
install -m 644 cve_page.py data.py feed.py layout.py list_page.py rules_page.py text.py /opt/vulnweb/
install -m 644 static/* /opt/vulnweb/static/
[ -f /opt/vulnweb/settings.json ] || {
  install -m 644 settings.json /opt/vulnweb/settings.json
  echo "The site answers only this computer and has no search. To change that, edit /opt/vulnweb/settings.json and run: systemctl restart vulnweb"
}
install -m 644 vulnweb.service /etc/systemd/system/vulnweb.service
systemctl daemon-reload
systemctl enable vulnweb
systemctl restart vulnweb

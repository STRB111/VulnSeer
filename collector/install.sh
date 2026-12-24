#!/bin/sh
# Installs or updates the collector. Run as root from this folder. Existing settings and data are kept.
set -eu
cd "$(dirname "$0")"
id vulnrank >/dev/null 2>&1 || useradd --system --home-dir /var/lib/vulnrank --shell /usr/sbin/nologin vulnrank
install -d /opt/vulnrank
install -m 755 collector.py /opt/vulnrank/collector.py
install -m 644 product_estimates.json /opt/vulnrank/product_estimates.json
[ ! -f search.sql ] || install -m 644 search.sql /opt/vulnrank/search.sql
[ -f /opt/vulnrank/settings.json ] || install -m 644 settings.json /opt/vulnrank/settings.json
install -m 644 vulnrank.service /etc/systemd/system/vulnrank.service
systemctl daemon-reload
systemctl enable vulnrank
systemctl restart vulnrank

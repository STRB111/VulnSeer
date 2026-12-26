#!/bin/sh
# Installs or updates the collector, filter and website, and connects them. Run as root: sh install.sh
# To install only some components, or the optional MCP component, run their own scripts instead. Settings and data that are already there are kept.
set -eu
cd "$(dirname "$0")"

# The filter goes first because it needs the most from the system. If something is missing, nothing has been installed yet.
sh filter/install.sh
sh collector/install.sh

# On its own the website has no search, so a new one gets settings that use the filter.
# The index is what the filter searches in. The website's user may only write to /var/lib/vulnweb.
if [ ! -e /opt/vulnweb/settings.json ]; then
  install -d /opt/vulnweb
  cat > /opt/vulnweb/settings.json <<'END'
{
  "host": "127.0.0.1",
  "port": 8080,
  "filter": ["/usr/bin/python3", "/opt/vulnfilter/filter.py", "--index", "/var/lib/vulnweb/filter.db", "answer"]
}
END
  chmod 644 /opt/vulnweb/settings.json
fi
sh web/install.sh

echo
echo "The collector, filter and website are installed."
if grep -q '"filter": null' /opt/vulnweb/settings.json; then
  echo "The website keeps its earlier settings, which have no search. The README says how to add it."
fi

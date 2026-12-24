#!/bin/sh
# Installs or updates the filter. Run as root from this folder. A webpage starts it when needed, so it isn't a service.
set -eu
cd "$(dirname "$0")"
install -d /opt/vulnfilter
install -m 755 filter.py /opt/vulnfilter/filter.py
install -m 644 index.py search.py /opt/vulnfilter/

#!/bin/sh
# Installs or updates the MCP component. Run as root: sh mcp/install.sh
# There is no service, because an LLM app starts the program when it needs it.
set -eu
cd "$(dirname "$0")"

# 1. Check what it needs: root and Python.
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
[ -x /usr/bin/python3 ] || { echo "Install Python first: apt install python3" >&2; exit 1; }

# 2. Copy the program.
install -d /opt/vulnmcp
install -m 644 server.py /opt/vulnmcp/

echo "MCP component installed. CLI.md says how to add it to an LLM app."

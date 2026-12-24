#!/bin/sh
# Installs or updates the website. Run as root from this folder, after the collector is installed.
set -eu
cd "$(dirname "$0")"
python3 -c "import waitress" 2>/dev/null || { apt-get update && apt-get install -y --no-install-recommends python3-waitress; }
id vulnweb >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin vulnweb
# The fonts are served from this site, so visitors' browsers never contact a font service.
font() { # package, version, file in package, name here, checksum
  if [ ! -f "static/$4" ]; then
    tmp=$(mktemp -d)
    python3 -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' \
      "https://registry.npmjs.org/@fontsource-variable/$1/-/$1-$2.tgz" "$tmp/f.tgz"
    tar xzf "$tmp/f.tgz" -C "$tmp" package/LICENSE "package/files/$3"
    echo "$5  $tmp/package/files/$3" | sha256sum -c -
    mv "$tmp/package/files/$3" "static/$4"
    mv "$tmp/package/LICENSE" "static/$1-license.txt"
    rm -r "$tmp"
  fi
}
font inter 5.3.2 inter-latin-wght-normal.woff2 inter.woff2 7607354f1c7c3affaa83d5efbc70b35528d5f4a9d2976f5537c21a5ffc9caa90
font space-grotesk 5.3.1 space-grotesk-latin-wght-normal.woff2 space-grotesk.woff2 0640890476fc1198ab4de571fb658de443c4d85b66466ec09534a8737ab1ce9d
install -d /opt/vulnweb /opt/vulnweb/static
install -m 644 app.py /opt/vulnweb/app.py
install -m 644 static/* /opt/vulnweb/static/
install -m 644 vulnweb.service /etc/systemd/system/vulnweb.service
systemctl daemon-reload
systemctl enable vulnweb
systemctl restart vulnweb

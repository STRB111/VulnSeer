#!/usr/bin/env python3
"""Shows a ranked data file as a website. It only reads the file, and answers only this computer unless told otherwise.

  app.py --data PATH [--host 127.0.0.1] [--port 8080] [--filter COMMAND]

Without a filter it shows the ranking and a page for each CVE. With one it also has search, filters and RSS, for example:

  app.py --data vulnrank.db --filter "python3 filter/filter.py answer"

Anything not given here comes from settings.json next to this file.
"""
import argparse, collections, gzip, hashlib, json, logging, re, shlex, sqlite3, threading, time
from pathlib import Path
from urllib.parse import parse_qs

from data import Data, Filter, FilterError, state
from feed import feed_page
from pages import CACHE_SECONDS, CVE_RE, STATIC, TYPES, cve_page, list_page, message, missing, redirect, rules_page

log = logging.getLogger("web")
SECURITY = [("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin")]


def site_address(environ):
    """Feeds need full links. This follows the address the visitor used, so it works on any domain."""
    host = environ.get("HTTP_HOST", "")
    host = host if re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?", host) else "localhost"
    return f"{'https' if environ.get('wsgi.url_scheme') == 'https' else 'http'}://{host}"


class App:
    def __init__(self, data, filter_command=None):
        self.data = Data(data)
        self.filter = Filter(filter_command, data) if filter_command else None
        self.cache, self.lock = collections.OrderedDict(), threading.Lock()

    def page(self, path, query, base=""):
        if path.startswith("/static/"):
            name = path[8:]
            if name not in STATIC:
                return missing()
            return "200 OK", [("Content-Type", TYPES[Path(name).suffix]), ("Cache-Control", "public, max-age=604800")], STATIC[name]
        if path == "/robots.txt":
            return "200 OK", [("Content-Type", "text/plain"), ("Cache-Control", "public, max-age=3600")], b"User-agent: *\nDisallow: /*?\n"
        cve = path[5:].upper() if path.startswith("/cve/") else ""
        if path in ("/", "/feed"):
            params = {k: v[0] for k, v in parse_qs(query[:2000], max_num_fields=20).items()}
        if path == "/feed" and self.filter:
            key, view, arg = (path, base, params.get("q", ""), params.get("show", "")), feed_page, (base, params)
        elif path == "/":
            key, view, arg = ("/", *(params.get(k, "") for k in ("q", "time", "show", "page"))), list_page, params
        elif path == "/how-we-rank":
            key, view, arg = (path,), rules_page, None
        elif CVE_RE.fullmatch(cve):
            if path != "/cve/" + cve:
                return redirect("/cve/" + cve)
            key, view, arg = (path,), cve_page, cve
        elif path == "/health":
            key, view, arg = None, lambda site, db, _: ("200 OK", [("Content-Type", "text/plain"), ("Cache-Control", "no-store")], f"scored {state(db, 'scored_at')}\n".encode()), None
        else:
            return missing()
        with self.lock:
            hit = self.cache.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        db = self.data.connect()
        try:
            result = view(self, db, arg)
        finally:
            db.close()
        if key and result[0].startswith("200"):
            with self.lock:
                self.cache[key] = (time.monotonic() + CACHE_SECONDS, result)
                self.cache.move_to_end(key)
                while len(self.cache) > 1000:
                    self.cache.popitem(last=False)
        return result

    def __call__(self, environ, start_response):
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO") or "/"
        try:
            if method not in ("GET", "HEAD"):
                status, headers, body = message("405 Method Not Allowed", "Not allowed", "This site is read-only.")
                headers = headers + [("Allow", "GET, HEAD")]
            else:
                status, headers, body = self.page(path, environ.get("QUERY_STRING", ""), site_address(environ))
        except FilterError as err:
            log.error("%s: %s", path, err)
            status, headers, body = message("503 Service Unavailable", "Search isn't available right now", "Please try again in a minute.")
            headers = headers + [("Retry-After", "60")]
        except (sqlite3.Error, OSError) as err:
            log.error("%s: %r", path, err)
            status, headers, body = message("503 Service Unavailable", "Back soon", "The data can't be read right now. Please try again in a minute.")
            headers = headers + [("Retry-After", "60")]
        except ValueError as err:
            log.warning("%s: %r", path, err)
            status, headers, body = message("400 Bad Request", "That didn't work", "The address has something in it that we can't read.")
        except Exception:
            log.exception("%s failed", path)
            status, headers, body = message("500 Internal Server Error", "Something went wrong", "The page couldn't be made. Please try again.")
        headers = list(headers)
        if path == "/feed" and status.startswith("200"):
            # Feed readers ask often, so tell them when nothing has changed instead of sending it all again.
            tag = f'W/"{hashlib.sha256(body).hexdigest()[:20]}"'
            headers.append(("ETag", tag))
            if tag in environ.get("HTTP_IF_NONE_MATCH", ""):
                start_response("304 Not Modified", headers + [("Vary", "Accept-Encoding"), *SECURITY])
                return [b""]
        if len(body) > 1000 and "gzip" in environ.get("HTTP_ACCEPT_ENCODING", "") and not path.endswith(".woff2"):
            body = gzip.compress(body, 5)
            headers.append(("Content-Encoding", "gzip"))
        headers += [("Vary", "Accept-Encoding"), ("Content-Length", str(len(body))), *SECURITY]
        start_response(status, headers)
        return [b"" if method == "HEAD" else body]


def main():
    from waitress import serve
    chosen = json.loads(Path(__file__).with_name("settings.json").read_text())
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--host", default=chosen["host"])
    ap.add_argument("--port", type=int, default=chosen["port"])
    ap.add_argument("--filter", type=shlex.split, default=chosen["filter"], help="command that runs a filter")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("waitress.queue").setLevel(logging.ERROR)
    app = App(a.data, a.filter)
    if app.filter:
        app.filter.warm_up()
    log.info("showing %s on http://%s:%d", a.data, a.host, a.port)
    serve(app, host=a.host, port=a.port, threads=8, ident=None,
          trusted_proxy="*", trusted_proxy_headers={"x-forwarded-proto"}, clear_untrusted_proxy_headers=True)  # only decides http or https in feed links


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Shows a ranked data file as a website. It only reads the file, and answers only this computer unless told otherwise.

  app.py --data PATH [--host 127.0.0.1] [--port 8080] [--filter COMMAND]

Without a filter it shows the ranking and a page for each CVE. With one it also has search, filters and RSS, for example:

  app.py --data vulnseer.db --filter "python3 filter/filter.py answer"

Anything not given here comes from settings.json next to this file.
"""
import argparse, collections, gzip, hashlib, json, logging, re, shlex, sqlite3, threading, time
from pathlib import Path
from urllib.parse import parse_qs

from cve_page import cve_page
from data import Data, Filter, FilterError, state
from feed import feed_page
from layout import CACHE_SECONDS, STATIC, TYPES, message, missing, redirect
from list_page import CVE_RE, list_page
from rules_page import rules_page

log = logging.getLogger("web")
CACHED_PAGES = 1000
THREADS = 40  # how many pages are made at once. Most of these only wait for the filter, so they cost little
# Sent with every answer. The pages have no scripts, so the browser is told to run none.
SECURITY = [("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; "
                                        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin")]


def site_address(environ):
    """Feeds need full links. This follows the address the visitor used, so it works on any domain."""
    host = environ.get("HTTP_HOST", "")
    host = host if re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?", host) else "localhost"
    return f"{'https' if environ.get('wsgi.url_scheme') == 'https' else 'http'}://{host}"


def plain(text, cache="no-store"):
    """A page of plain text, for programs."""
    return "200 OK", [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", cache)], text.encode()


def health(site, db, _):
    """For monitoring: shows that the data file can be read, and how fresh it is."""
    return plain(f"scored {state(db, 'scored_at')}\n")


class App:
    """The website as a WSGI application, so any Python web server can run it."""

    def __init__(self, data, filter_command=None):
        self.data = Data(data)
        self.filter = Filter(filter_command, data) if filter_command else None
        self.cache, self.lock = collections.OrderedDict(), threading.Lock()

    def page(self, path, query, base=""):
        """The page at an address, as (status, headers, body). base is the start of full links in a feed."""
        if path.startswith("/static/"):
            # Only the names that were read at startup exist, so an address can't reach other files.
            name = path.removeprefix("/static/")
            if name not in STATIC:
                return missing()
            return "200 OK", [("Content-Type", TYPES[Path(name).suffix]), ("Cache-Control", "public, max-age=604800")], STATIC[name]
        if path == "/robots.txt":
            # Searches are endless, so keep robots out. They may fetch the style, whose address also has a question mark.
            return plain("User-agent: *\nDisallow: /*?\nAllow: /static/\n", "public, max-age=3600")
        params = {}
        if path in ("/", "/feed"):
            params = {k: v[0] for k, v in parse_qs(query[:2000], max_num_fields=20).items()}
        cve = path.removeprefix("/cve/").upper()

        # Each page gets a key, under which it is cached, the function that makes it, and what that function needs.
        if path == "/":
            key, view, arg = (path, *(params.get(k, "") for k in ("q", "time", "show", "page"))), list_page, params
        elif path == "/feed" and self.filter:
            key, view, arg = (path, base, params.get("q", ""), params.get("show", "")), feed_page, (base, params)
        elif path == "/how-we-rank":
            key, view, arg = (path,), rules_page, None
        elif path == "/health":
            key, view, arg = None, health, None
        elif path.startswith("/cve/") and CVE_RE.fullmatch(cve):
            if path != "/cve/" + cve:
                return redirect("/cve/" + cve)
            key, view, arg = (path,), cve_page, cve
        else:
            return missing()

        with self.lock:
            hit = self.cache.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        db = self.data.connect()
        try:
            if view is not health and not state(db, "scored_at"):  # the collector is still busy for the first time
                return message("503 Service Unavailable", "Almost ready", "The first download of the data is still running. It takes "
                               "a few minutes, and then the ranking appears here.", retry=60)
            result = view(self, db, arg)
        finally:
            db.close()
        if key and result[0].startswith("200"):
            with self.lock:
                self.cache[key] = (time.monotonic() + CACHE_SECONDS, result)
                self.cache.move_to_end(key)
                while len(self.cache) > CACHED_PAGES:
                    self.cache.popitem(last=False)
        return result

    def answer(self, method, path, environ):
        """Like page(), but turns anything that goes wrong into a page that says so."""
        if method not in ("GET", "HEAD"):
            status, headers, body = message("405 Method Not Allowed", "Not allowed", "This site is read-only.")
            return status, [*headers, ("Allow", "GET, HEAD")], body
        try:
            return self.page(path, environ.get("QUERY_STRING", ""), site_address(environ))
        except FilterError as err:
            log.error("%s: %s", path, err)
            problem = "Search isn't available right now", "Please try again in a minute."
        except (sqlite3.Error, OSError) as err:
            log.error("%s: %r", path, err)
            problem = "Back soon", "The data can't be read right now. Please try again in a minute."
        except ValueError as err:
            log.warning("%s: %r", path, err)
            return message("400 Bad Request", "That didn't work", "The address has something in it that we can't read.")
        except Exception:
            log.exception("%s failed", path)
            return message("500 Internal Server Error", "Something went wrong", "The page couldn't be made. Please try again.")
        return message("503 Service Unavailable", *problem, retry=60)

    def __call__(self, environ, start_response):
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO") or "/"
        status, headers, body = self.answer(method, path, environ)
        headers = [*headers, ("Vary", "Accept-Encoding"), *SECURITY]
        if path == "/feed" and status.startswith("200"):
            # Feed readers ask often, so tell them when nothing has changed instead of sending it all again.
            tag = f'W/"{hashlib.sha256(body).hexdigest()[:20]}"'
            headers.append(("ETag", tag))
            if tag in environ.get("HTTP_IF_NONE_MATCH", ""):
                start_response("304 Not Modified", headers)
                return [b""]
        if len(body) > 1000 and "gzip" in environ.get("HTTP_ACCEPT_ENCODING", "") and not path.endswith(".woff2"):
            body = gzip.compress(body, 5)
            headers.append(("Content-Encoding", "gzip"))
        headers.append(("Content-Length", str(len(body))))
        start_response(status, headers)
        return [b"" if method == "HEAD" else body]


def main():
    from waitress import serve  # only needed here, so another web server can run App without it
    chosen = json.loads(Path(__file__).with_name("settings.json").read_text())
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="the ranked data file")
    ap.add_argument("--host", default=chosen["host"], help="address to answer on. 0.0.0.0 lets other computers in")
    ap.add_argument("--port", type=int, default=chosen["port"])
    ap.add_argument("--filter", type=shlex.split, default=chosen.get("filter"), help="command that runs a filter")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("waitress.queue").setLevel(logging.ERROR)  # it warns whenever two visitors come at once
    app = App(a.data, a.filter)
    if app.filter:
        try:
            app.filter.warm_up()
        except OSError as err:
            ap.error(f"the filter can't be started: {err}")
    log.info("showing %s on http://%s:%d", a.data, a.host, a.port)
    # X-Forwarded-Proto may come from anyone, because it only decides between http and https in feed links.
    serve(app, host=a.host, port=a.port, threads=THREADS, ident=None,
          trusted_proxy="*", trusted_proxy_headers={"x-forwarded-proto"}, clear_untrusted_proxy_headers=True)


if __name__ == "__main__":
    main()

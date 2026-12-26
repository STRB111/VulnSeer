"""Works out every score from what is in the database. Nothing here downloads anything.

A score is out of 100 and has four parts: severity, usage (use in real attacks), publicity, and prevalence (how many
people use the product). score_parts explains how the settings decide them.
"""
import json
import math
import re
from pathlib import Path

from database import iso, now, parse_time, set_state

FORMULA = 4  # raise this when the code that works out scores changes, so a filter doesn't report it as scores rising


def short(n):
    """A number as people write it: 2500000 becomes 2.5 million."""
    for size, unit in ((1_000_000_000, " billion"), (1_000_000, " million")):
        if n >= size:
            return f"{n / size:.1f}".removesuffix(".0") + unit
    return f"{n:,}"


class Prevalence:
    """How many people use a product, from install counts or else from our own estimates in product_estimates.json."""

    def __init__(self, db):
        self.counts = {(e, p): n for e, p, n in db.execute("SELECT ecosystem,package,count FROM installs")}
        self.smallest_pypi = min((n for (e, _), n in self.counts.items() if e == "pypi"), default=None)
        self.machines = self.counts.get(("debian", "dpkg"), 0)  # every Debian machine has dpkg
        data = json.loads(Path(__file__).with_name("product_estimates.json").read_text())
        self.levels = data["levels"]
        # The vendor has to match as whole words, so that "intel" isn't found in "Intelbras". A hyphen in front also joins
        # words, because rust-openssl isn't made by OpenSSL. An underscore doesn't, as in linux_kernel
        self.rules = [(re.compile(rf"(?<![^\W_])(?<!-)(?:{vendor})(?![^\W_])", re.I), re.compile(product, re.I), level)
                      for vendor, product, level in data["rules"]]
        self.cache = {}  # many CVEs are about the same product

    def of(self, vendor, product, ecosystem, package, kev_name):
        """Return (share of the full mark from 0 to 1, a short reason), or (None, None) if there is no data."""
        if vendor.lower() in ("", "n/a") and kev_name:
            vendor = product = kev_name  # CISA's name for the vulnerability usually starts with the vendor and product
        key = (vendor, product, ecosystem, package)
        if key not in self.cache:
            share, why = self.look_up(*key)
            self.cache[key] = None if share is None else min(1, max(0, share)), why
        return self.cache[key]

    def look_up(self, vendor, product, ecosystem, package):
        """The same as of(), but the share may still be below 0 or above 1.

        Counts are compared by their number of digits (log10), because they run from a few to billions.
        """
        n = self.counts.get((ecosystem, package), 0)
        if ecosystem == "wordpress":
            if not n:
                return None, None  # not in the list: closed, sold elsewhere, or tiny
            return (math.log10(n) - 2) / 5, f"Active on {short(n)}+ WordPress sites"  # 100 sites is 0, 10 million is 1
        if ecosystem == "pypi" and n:  # 10,000 downloads is 0, 1 billion is 1
            return (math.log10(n) - 4) / 5, f"Downloaded {short(n)} times a month from PyPI"
        if ecosystem == "pypi" and self.smallest_pypi:
            return 0, f"Downloaded fewer than {short(self.smallest_pypi)} times a month from PyPI"
        share, why = self.estimate(vendor, product)
        if ecosystem == "debian" and n and self.machines:  # use the higher of our estimate and Debian's count
            installed = n / self.machines
            from_debian = 0.8 * math.sqrt(installed)  # on every machine is 0.8, on a quarter of them 0.4
            if from_debian > (share or 0):
                percent = "under 1" if installed < .01 else round(installed * 100)
                return from_debian, f"Installed on {percent}% of Debian systems that report usage"
        return share, why

    def estimate(self, vendor, product):
        """Our own estimate. The first rule that matches counts."""
        for vendor_re, product_re, level in self.rules:
            if vendor_re.search(vendor) and product_re.search(product):
                return self.levels[level], f"Estimated to be {level}"
        return None, None


def score_parts(cfg, cvss, exploitation, in_kev, epss, stories, prevalence=None, ready_made=False):
    """The parts of one CVE's score: (severity, usage, publicity, prevalence) points.

    stories is a list of (source, age in days, votes, number of CVEs the story names).
    prevalence is 0 to 1, or None for no data. That part is then left out (None), and the others are scaled up to make
    100 between them. Severity and usage earn a middle value when there is no data. No stories is a real zero.

    What the settings mean:
      weights                        the most points that each part can earn
      unscored_severity              the severity rating (0 to 10) to use for a CVE without one
      no_data_share                  the share of the usage points for a CVE without any data on attacks
      usage.confirmed_attacks        share of the points when the CVE is known to be used in attacks
      usage.ready_made_exploit       share when Metasploit has a ready-made exploit for it
      usage.public_exploit           share when code to exploit it is public
      usage.epss_factor              share when EPSS says that an attack is certain; less in proportion. Highest one counts
      publicity.story_value          what a new story is worth, for each source
      publicity.votes_per_extra_point  how many votes make a story worth 1 more
      publicity.half_life_days       after this many days a story is worth half as much
      publicity.window_days          stories older than this are worth nothing
      publicity.full_marks_at        the total worth of stories that earns all of the points
    """
    weights, usage_cfg, publicity_cfg = cfg["weights"], cfg["usage"], cfg["publicity"]

    severity = (cfg["unscored_severity"] if cvss is None else cvss) / 10

    if not in_kev and not ready_made and not exploitation and epss is None:
        usage = cfg.get("no_data_share", 0.5)
    else:
        usage = usage_cfg["epss_factor"] * (epss or 0)
        if in_kev or exploitation == "active":
            usage = max(usage, usage_cfg["confirmed_attacks"])
        elif ready_made:
            usage = max(usage, usage_cfg["ready_made_exploit"])
        elif exploitation == "poc":
            usage = max(usage, usage_cfg["public_exploit"])

    buzz = 0
    for source, age, votes, named in stories:
        if age <= publicity_cfg["window_days"]:
            worth = publicity_cfg["story_value"].get(source, 0) + votes / publicity_cfg["votes_per_extra_point"]
            fade = 2 ** (-max(0, age) / publicity_cfg["half_life_days"])
            buzz += worth * fade / math.sqrt(named)  # a story about many CVEs says less about each of them
    # The logarithm makes the first stories count most
    publicity = min(1, math.log1p(buzz) / math.log1p(publicity_cfg["full_marks_at"]))

    scale = 100 / (sum(weights.values()) - (weights["prevalence"] if prevalence is None else 0))
    return (round(weights["severity"] * scale * severity, 2),
            round(weights["usage"] * scale * min(1, usage), 2),
            round(weights["publicity"] * scale * publicity, 2),
            None if prevalence is None else round(weights["prevalence"] * scale * prevalence, 2))


def rules_of(cfg):
    """The formula and settings that decide scores. When they change, scores move without any news about the CVEs."""
    scoring = {k: v for k, v in cfg.items() if k not in ("cycle_minutes", "minute_offsets")}
    return json.dumps({"formula": FORMULA, **scoring}, sort_keys=True)


def stories_by_cve(db, at):
    """The stories about each CVE, in the form that score_parts takes, with their age at the given time."""
    stories = {}
    for cve, source, votes, published, named in db.execute("""
            SELECT c.cve, n.source, n.votes, n.published, m.named
            FROM news_cves c JOIN news n USING(source,key)
            JOIN (SELECT source, key, count(*) named FROM news_cves GROUP BY source, key) m USING(source,key)"""):
        age = (at - parse_time(published)).total_seconds() / 86400
        stories.setdefault(cve, []).append((source, age, votes or 0, named))
    return stories


def rescore(db, cfg):
    """Recalculate every score, save the ones that changed, and note the settings and rules behind them.

    Everything is recalculated because stories lose value as time passes. Returns how many scores changed.
    """
    started = now()
    stories, prevalence, changes = stories_by_cve(db, started), Prevalence(db), []
    for cve, cvss, exploitation, vendor, product, ecosystem, package, kev, kev_name, epss, exploit, *old in db.execute("""
            SELECT c.id, c.cvss, c.exploitation, c.vendor, c.product, c.ecosystem, c.package, k.id, k.name, e.probability, x.id,
              c.severity_pts, c.usage_pts, c.publicity_pts, c.prevalence_pts, c.prevalence_note
            FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id
              LEFT JOIN metasploit x ON x.id=c.id"""):
        share, why = prevalence.of(vendor, product, ecosystem, package, kev_name)
        parts = score_parts(cfg, cvss, exploitation, kev is not None, epss, stories.get(cve, ()), share,
                            exploit is not None)
        if [*parts, why] != old:
            changes.append((round(sum(p or 0 for p in parts), 2), *parts, why, cve))
    with db:
        db.executemany("""UPDATE cves SET score=?, severity_pts=?, usage_pts=?, publicity_pts=?, prevalence_pts=?,
            prevalence_note=? WHERE id=?""", changes)
        set_state(db, "rules", rules_of(cfg))
        set_state(db, "settings", json.dumps(cfg, sort_keys=True))
        set_state(db, "scored_at", iso(started))
    return len(changes)

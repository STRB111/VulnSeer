"""Works out every score from what is in the database. Nothing here downloads anything."""
import json, math, re
from pathlib import Path

from database import iso, now, parse_time, set_state

FORMULA = 2  # raise this when the code that works out scores changes, so a filter doesn't report it as scores rising


def short(n):
    for size, unit in ((1_000_000_000, " billion"), (1_000_000, " million")):
        if n >= size:
            return f"{n / size:.1f}".removesuffix(".0") + unit
    return f"{n:,}"


class Prevalence:
    """How many people use a product, as a share of the full mark (0 to 1) and a short reason. (None, None) means no data."""

    def __init__(self, db):
        self.counts = {(e, p): n for e, p, n in db.execute("SELECT ecosystem,package,count FROM installs")}
        self.smallest_pypi = min((n for (e, _), n in self.counts.items() if e == "pypi"), default=None)
        self.machines = self.counts.get(("debian", "dpkg"), 0)  # every Debian machine has dpkg
        data = json.loads(Path(__file__).with_name("product_estimates.json").read_text())
        self.levels = data["levels"]
        self.rules = [(re.compile(v, re.I), re.compile(p, re.I), level) for v, p, level in data["rules"]]
        self.cache = {}

    def estimate(self, vendor, product):
        for v, p, level in self.rules:
            if v.search(vendor) and p.search(product):
                return self.levels[level], f"Estimated to be {level}"
        return None, None

    def of(self, vendor, product, ecosystem, package, kev_name):
        if vendor.lower() in ("", "n/a") and kev_name:
            vendor = product = kev_name
        key = (vendor, product, ecosystem, package)
        if key not in self.cache:
            n = self.counts.get((ecosystem, package), 0)
            if ecosystem == "wordpress" and n:
                got = (math.log10(n) - 2) / 5, f"Active on {short(n)}+ WordPress sites"
            elif ecosystem == "pypi" and n:
                got = (math.log10(n) - 4) / 5, f"Downloaded {short(n)} times a month from PyPI"
            elif ecosystem == "wordpress":
                got = None, None  # not in the list: closed, sold elsewhere, or tiny
            elif ecosystem == "pypi" and self.smallest_pypi:
                got = 0, f"Downloaded fewer than {short(self.smallest_pypi)} times a month from PyPI"
            else:
                got = self.estimate(vendor, product)
                if ecosystem == "debian" and n and self.machines:
                    share = n / self.machines
                    if (value := 0.8 * math.sqrt(share)) > (got[0] or 0):
                        got = value, f"Installed on {'under 1' if share < .01 else round(share * 100)}% of Debian systems that report usage"
            self.cache[key] = (None if got[0] is None else min(1, max(0, got[0]))), got[1]
        return self.cache[key]


def score_parts(cfg, cvss, exploitation, in_kev, epss, stories, prevalence=None):
    """stories is a list of (source, age in days, votes, number of CVEs the story names). prevalence is 0 to 1, or None for no data.
    Severity and usage earn a middle value when there is no data. No stories is a real zero, not missing data.
    Without prevalence data that category is left out, and the others are scaled up to make 100 between them.
    Returns (severity, usage, publicity, prevalence) points. Prevalence is None when it was left out."""
    w, u, p = cfg["weights"], cfg["usage"], cfg["publicity"]
    no_data = cfg.get("no_data_share", 0.5)
    severity = (cfg["unscored_severity"] if cvss is None else cvss) / 10
    usage = u["confirmed_attacks"] if in_kev or exploitation == "active" else u["public_exploit"] if exploitation == "poc" else 0
    usage = max(usage, u["epss_factor"] * (epss or 0))
    if not in_kev and not exploitation and epss is None:
        usage = no_data
    buzz = sum((p["story_value"].get(s, 0) + votes / p["votes_per_extra_point"]) * 2 ** (-max(0, age) / p["half_life_days"]) / math.sqrt(named)
               for s, age, votes, named in stories if age <= p["window_days"])
    publicity = min(1, math.log1p(buzz) / math.log1p(p["full_marks_at"]))
    scale = 100 / (sum(w.values()) - (w["prevalence"] if prevalence is None else 0))
    return (round(w["severity"] * scale * severity, 2), round(w["usage"] * scale * min(1, usage), 2),
            round(w["publicity"] * scale * publicity, 2), None if prevalence is None else round(w["prevalence"] * scale * prevalence, 2))


def rules_of(cfg):
    """The formula and settings that decide scores. When they change, scores move without any news about the CVEs themselves."""
    return json.dumps({"formula": FORMULA, **{k: v for k, v in cfg.items() if k not in ("cycle_minutes", "minute_offsets")}}, sort_keys=True)


def rescore(db, cfg):
    """Recalculate every score, and note the settings and rules behind them."""
    t, stories = now(), {}
    for cve, source, votes, published, named in db.execute("""SELECT c.cve,n.source,n.votes,n.published,m.named FROM news_cves c JOIN news n USING(source,key)
            JOIN (SELECT source,key,count(*) named FROM news_cves GROUP BY source,key) m USING(source,key)"""):
        stories.setdefault(cve, []).append((source, (t - parse_time(published)).total_seconds() / 86400, votes or 0, named))
    changes, spread = [], Prevalence(db)
    for cve, cvss, expl, vendor, product, eco, package, kev, kev_name, epss, *old in db.execute(
            """SELECT c.id,c.cvss,c.exploitation,c.vendor,c.product,c.ecosystem,c.package,k.added,k.name,e.probability,
               c.severity_pts,c.usage_pts,c.publicity_pts,c.prevalence_pts,c.prevalence_note
               FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id"""):
        share, why = spread.of(vendor, product, eco, package, kev_name)
        parts = score_parts(cfg, cvss, expl, kev is not None, epss, stories.get(cve, ()), share)
        if [*parts, why] != old:
            changes.append((round(sum(p or 0 for p in parts), 2), *parts, why, cve))
    with db:
        db.executemany("UPDATE cves SET score=?,severity_pts=?,usage_pts=?,publicity_pts=?,prevalence_pts=?,prevalence_note=? WHERE id=?", changes)
        set_state(db, "rules", rules_of(cfg))
        set_state(db, "settings", json.dumps(cfg, sort_keys=True))
        set_state(db, "scored_at", iso(t))
    return len(changes)

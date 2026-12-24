"""The "How we rank" page. It explains the scores with the numbers from the collector's own settings."""
from data import settings
from layout import PARTS, SITE, layout, message, ok, score_bar
from list_page import BIG_RISE
from text import ago, e, explained, max_points, no_data_share, plural, points


def source_lines(db, cfg):
    """The table of sources, with the minutes of each hour at which the collector checks them."""
    offsets, cycle = cfg.get("minute_offsets", {}), cfg.get("cycle_minutes", 20)
    lines = ""
    for r in db.execute("SELECT * FROM sources ORDER BY rowid"):
        name = e(r["title"] or r["name"])
        if (r["url"] or "").startswith("https://"):
            name = f'<a href="{e(r["url"])}" rel="noopener">{name}</a>'
        minutes = range(offsets[r["name"]] % cycle, 60, cycle) if r["name"] in offsets else ()
        lines += (f"<tr><td>{name}</td><td>{e(r['used_for'] or '')}</td><td>{', '.join(f':{m:02d}' for m in minutes)}</td>"
                  f"<td>{ago(r['last_ok']) if r['last_ok'] else 'not yet'}</td></tr>")
    return lines


def rules_page(site, db, _):
    """The points and examples follow the settings in the data file. The wording follows collector/ranker.py, so change both together."""
    cfg = settings(db)
    if not explained(cfg):
        return message("404 Not Found", "How we rank", "This data doesn't say how it was scored.")
    w, u, p = max_points(cfg), cfg["usage"], cfg["publicity"]
    shares = [(css, w[part], name) for css, part, name in PARTS if part in w]
    # Another collector may not look for these
    ready_made = (f"\n<li>Metasploit, a widely used testing tool, has a ready-made exploit: {points(w['usage'] * u['ready_made_exploit'])} points. "
                  "That takes less skill to use than other public code.</li>") if "ready_made_exploit" in u else ""
    # These sections are only there if the ranking, or this website, has what they explain.
    users = f"""<h2>Number of users, up to {points(w['prevalence'])} points</h2>
<p>The more people use a product, the more points it earns. Nobody publishes user counts for everything, so we use the best free sign for each kind of product:</p>
<ul><li>WordPress plugins: active installs from WordPress.org. 100,000 sites earn {points(w['prevalence'] * .6)} points, and 10 million earn {points(w['prevalence'])}.</li>
<li>Python packages: monthly downloads from PyPI. 1 million earn {points(w['prevalence'] * .4)} points, and 1 billion earn {points(w['prevalence'])}.</li>
<li>Other open-source software: the share of Debian computers that have it, among those that report what they have installed. This earns up to {points(w['prevalence'] * .8)} points.</li>
<li>Well-known commercial products: <strong>our own estimates</strong>, because no free counts exist. Very widely used earns {points(w['prevalence'])} points, widely used {points(w['prevalence'] * .8)}, and commonly used {points(w['prevalence'] * .5)}.</li></ul>
<p>If a product has both a Debian count and an estimate, the higher one counts.</p>""" if "prevalence" in w else ""
    share, others = no_data_share(cfg), max_points(cfg, no_users=True)
    left_out = f"""<p>Number of users works differently. With no count or estimate, we leave it out and score the CVE on the other parts, scaled up to make 100. Severity then earns up to {points(others['severity'])} points, and use in attacks and publicity up to {points(others['usage'])} and {points(others['publicity'])}. For example, {points((100 - w['prevalence']) * .8)} points out of {points(100 - w['prevalence'])} becomes a score of 80.</p>""" if "prevalence" in w else ""
    no_data = f"""<h2>When we have no data</h2>
<p>A gap in the data doesn't mean a flaw is safe, so severity and use in attacks get a set value until we know more:</p>
<ul><li>Severity: no rating yet counts as {cfg['unscored_severity']:.1f} out of 10, which earns {points(cfg['unscored_severity'] * w['severity'] / 10)} of {points(w['severity'])} points.</li>
<li>Use in attacks: with nothing from {"CISA, EPSS or Metasploit" if ready_made else "CISA or EPSS"}, it earns {points(w['usage'] * share)} of {points(w['usage'])} points.</li></ul>
{left_out}
<p>No stories means no publicity, so that earns 0. The page for each CVE says when data was missing.</p>"""
    about_filter = f"""<h2>What the list shows first</h2>
<p>The front page shows CVEs that were active in the last 30 days: newly published, newly added to CISA's list, or in the news. Without that limit, old CVEs with top ratings would fill the first pages. Choose "All time" to see them. Searches cover all time unless you narrow them.</p>
<h2>What's changed since yesterday</h2>
<p>Switch this on above the ranking to see only CVEs published in the last 24 hours, and older ones whose score rose by {BIG_RISE} points or more in that time. A score can rise when a rating arrives, attacks are confirmed or an advisory comes out. If we change how we score, tracking starts again, so our own changes don't look like news.</p>""" if site.filter else ""
    legend = "".join(f'<span><i class="{css}"></i>{name}: {points(most)} points</span>' for css, most, name in shares)
    body = f"""<h1>How we rank</h1><p class="lead">Each CVE gets a score out of 100, made of {len(shares)} parts. A higher score means look at it sooner.</p>
<svg class="weights" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">{score_bar([(css, most) for css, most, _ in shares])}</svg>
<p class="legend">{legend}</p>
<div class="prose">
<h2>Severity, up to {points(w['severity'])} points</h2>
<p>The CVSS rating, which runs from 0 to 10, times {points(w['severity'] / 10)}. A 9.8 earns {points(9.8 * w['severity'] / 10)} points. We use the rating from the organization that reported the CVE. If it gave none, we use CISA's. When there are several CVSS versions, the newest counts.</p>
<p>Many new CVEs have no rating yet. We count those as {cfg['unscored_severity']:.1f} and say so on their page.</p>
<h2>Use in attacks, up to {points(w['usage'])} points</h2>
<p>We look at {"four" if ready_made else "three"} signs, and only the strongest counts:</p>
<ul><li>CISA has confirmed attacks: {points(w['usage'] * u['confirmed_attacks'])} points.</li>{ready_made}
<li>{"Other exploit" if ready_made else "Exploit"} code is public: {points(w['usage'] * u['public_exploit'])} points.</li>
<li>EPSS, an estimate of the chance of attack in the next 30 days: up to {points(w['usage'] * u['epss_factor'])} points. A 50% chance earns {points(w['usage'] * u['epss_factor'] / 2)}.</li></ul>
{users}
<h2>Publicity, up to {points(w['publicity'])} points</h2>
<p>We count posts on Hacker News, and advisories and news from CISA, CERT-EU and the UK's National Cyber Security Centre, that name the CVE.</p>
<ul><li>An official advisory counts twice as much as a Hacker News post. A post counts more as it gains votes.</li>
<li>A story that names several CVEs is shared between them. If it names four, each gets half its value.</li>
<li>Each story loses half its value every {plural(p['half_life_days'], 'day')} and stops counting after {plural(p['window_days'], 'day')}.</li></ul>
{no_data}
{about_filter}
<h2>What the score can't tell you</h2>
<p>It doesn't know what you run. A lower-ranked flaw in a system you expose to the internet can matter more than the top of this list. The data also has gaps: ratings can arrive late, and attacks can go unreported.</p></div>
<h2>Where the data comes from</h2><p class="prose">Sources take turns, so they never all update at once. Scores are recalculated after each one.</p>
<div class="scroll"><table class="src"><thead><tr><th>Source</th><th>Used for</th><th>Checked each hour at</th><th>Last updated</th></tr></thead><tbody>{source_lines(db, cfg)}</tbody></table></div>"""
    return ok(layout(f"How we rank - {SITE}", body, "/how-we-rank", "How the vulnerability score is calculated and where the data comes from."))

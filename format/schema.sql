-- The data file that the components share, format 1. It is an SQLite database, so any language can read and write it.
--
--   A collector writes it. Filters and webpages only read it.
--   Create these tables, fill them, and set the rows in "state". Extra tables and columns are fine: readers ignore them.
--   Do each update in one transaction, so that a reader never sees half of it. WAL mode lets others read while you write.
--   Times are UTC text such as 2026-12-24T02:06:28Z. Dates are text such as 2026-12-24.
--   "May be NULL" means the information is unknown. Check your file with: python3 format/check.py data FILE

-- One row for each published CVE
CREATE TABLE cves(
  id TEXT PRIMARY KEY,     -- such as CVE-2026-12345, in capitals
  title TEXT,              -- may be empty; readers then use kev.name or the start of the description
  vendor TEXT,
  product TEXT,
  description TEXT,        -- plain text
  versions TEXT,           -- the affected versions in one short line for lists, such as "Widget < 1.31 (and 2 more products)".
                           -- The rest is in the table affected. Empty if the record doesn't give any. NULL if not known yet
  published TEXT,          -- time
  updated TEXT,            -- time. Must change whenever the title, vendor, product, description
                           -- or a name in the tables affected and other_names does, because search depends on it
  cvss REAL,               -- severity rating, 0 to 10. May be NULL
  cvss_version TEXT,       -- such as 3.1. May be NULL
  cvss_by TEXT,            -- who set the rating: CNA for the organization that reported the CVE, otherwise a name. May be NULL
  exploitation TEXT,       -- active (used in attacks), poc (exploit code is public) or none. May be NULL
  automatable TEXT,        -- yes or no: whether attacks can be automated. May be NULL
  score REAL,              -- 0 to 100, higher means look at it sooner. This is the ranking
  severity_pts REAL,       -- the parts of the score, which add up to it. May be NULL if your score has no such part
  usage_pts REAL,          --   use in attacks
  publicity_pts REAL,      --   news stories and advisories
  prevalence_pts REAL,     --   number of users. NULL means there was no data and the part was left out
  prevalence_note TEXT     -- where prevalence_pts comes from, as a short sentence. May be NULL
);
CREATE INDEX cves_score ON cves(score DESC);

-- The products that a CVE affects, and in which versions. A CVE has no rows if its record gives no versions
CREATE TABLE affected(
  cve TEXT,
  n INTEGER,               -- order within the CVE, from 0
  vendor TEXT,             -- vendor, product and package may be empty
  product TEXT,
  package TEXT,            -- the package within the product that has the flaw
  versions TEXT,           -- affected versions, as a JSON list of text. Each is one version, or a range such as ">= 2.4, < 2.12.2".
                           -- "all versions" means just that. Some records have a few words here instead of a number
  unaffected TEXT,         -- versions that the record says aren't affected, in the same form. "2.5 (fix)" means that 2.5 has the
                           -- fix, but that later branches may have their own
  others TEXT,             -- whether versions in neither list are affected or unaffected. NULL if the record doesn't say
  PRIMARY KEY(cve, n));

-- Optional table: more names to find a CVE by, such as products that include the affected one, or the names that another
-- organization uses. Only searches use it, because it isn't known which versions of these are affected
CREATE TABLE other_names(
  id TEXT PRIMARY KEY,     -- a CVE number
  names TEXT               -- vendors, products and packages that aren't in cves or affected, one on each line
);

-- CVEs that CISA, or whoever you trust, has confirmed are used in attacks
CREATE TABLE kev(
  id TEXT PRIMARY KEY,     -- a CVE number. It doesn't need to be in cves yet
  name TEXT,
  added TEXT,              -- date
  due TEXT,                -- date by which US federal agencies must act. May be NULL
  ransomware TEXT,         -- Known if ransomware groups have used it
  action TEXT              -- what to do about it. May be NULL
);

-- Optional table: CVEs that Metasploit, a tool for testing defences, has a ready-made exploit for
CREATE TABLE metasploit(
  id TEXT PRIMARY KEY,     -- a CVE number. It doesn't need to be in cves yet
  name TEXT,               -- the module, such as exploit/multi/http/struts2_content_type_ognl
  url TEXT                 -- a page about the module. Must start with https://
);

-- Chance of attack in the next 30 days, from EPSS
CREATE TABLE epss(id TEXT PRIMARY KEY, probability REAL, percentile REAL);  -- both 0 to 1

-- News stories and advisories, and the CVEs that each one names
CREATE TABLE news(
  source TEXT,             -- a name from sources
  key TEXT,                -- anything that identifies the story within its source
  title TEXT,
  url TEXT,                -- must start with https://
  votes INTEGER,           -- 0 if the source has no votes
  published TEXT,          -- time
  PRIMARY KEY(source, key));
CREATE TABLE news_cves(source TEXT, key TEXT, cve TEXT, PRIMARY KEY(source, key, cve));
CREATE INDEX news_cves_cve ON news_cves(cve);

-- Where the data comes from
CREATE TABLE sources(
  name TEXT PRIMARY KEY,   -- short, such as epss
  title TEXT,              -- as shown to people
  url TEXT,
  used_for TEXT,           -- such as "Publicity"
  last_ok TEXT             -- time of the last successful update. NULL if there hasn't been one
);

CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT);
-- Required:
--   format      1
--   scored_at   time of the last scoring. Set it last: filters update their index when it changes
--   rules       any text that stays the same until the way you score changes. When it changes, a filter forgets earlier
--               score jumps, so that your change doesn't look like news about the CVEs
-- Optional:
--   settings    the scoring rules as JSON, in the shape of collector/settings.json. A webpage uses it to explain the
--               scores. Leave it out if yours work differently

"""Reads which versions a CVE applies to from its record in the CVE List. format/schema.sql explains the result.

Ranges are written the way security advisories do it: ">= 2.4, < 2.12.2".
"""
import json
import re

# What people write when they don't know the version
NOT_GIVEN = {"", "-", "?", "n/a", "na", "none", "null", "unknown", "unspecified", "not specified", "not available"}
EVERY = {"*", "all", "any", "all versions", "any version"}
ALL = "all versions"
GIT_RE = re.compile(r"\b[0-9a-f]{40}\b")  # a commit, which few people can compare with what they run
MAX_LENGTH = 500  # the most characters to keep of one version; some records have whole paragraphs there
SHORT = 100       # about how long the versions in a summary may get
SHORT_NAME = 60   # the same, for the product


def clean(value):
    """Text on one line, or "" if it only says that nobody knows."""
    text = " ".join(str(value if value is not None else "").split())[:MAX_LENGTH]
    return "" if text.lower() in NOT_GIVEN else text


def version_range(entry):
    """One entry of a version list as text, or "" if it doesn't name a version."""
    start = clean(entry.get("version"))
    below, last = clean(entry.get("lessThan")), clean(entry.get("lessThanOrEqual"))
    end = below or last
    if not end:
        return ALL if start.lower() in EVERY else start
    if start[:1] in "<>=" and start:  # the whole range is already in the first field
        return start
    since = "" if start == "0" or start.lower() in EVERY else start
    if end.lower() in EVERY or (end[-1] == "*" and not re.search(r"\d", end)):  # some write "log4j-core*"
        return f">= {since}" if since else ALL
    if last and since == last:
        return since
    if since == below:  # nothing is in such a range; those who write it mean everything before that version
        since = ""
    return (f">= {since}, " if since else "") + (f"< {below}" if below else f"<= {last}")


def split_at_changes(entry):
    """A range with status changes in it, as (status, text) pairs.

    Records use changes in two ways. If they switch back and forth, each one starts a new range. Otherwise they list the
    fixed release of each branch, so what lies between them may still be affected. Those are marked "(fix)".
    """
    status, changes = entry.get("status"), entry["changes"]
    points = [(entry.get("version"), status), *((c.get("at"), c.get("status")) for c in changes)]
    end = clean(entry.get("lessThan")) or clean(entry.get("lessThanOrEqual"))
    switches = all(a[1] != b[1] and clean(b[0]) and a[0] != b[0] for a, b in zip(points, points[1:]))
    if not switches or (len(changes) == 1 and "*" not in end):
        mark = " (fix)" if status == "affected" else ""
        fixes = [(c.get("status"), clean(c.get("at"))) for c in changes]
        return [(status, version_range(entry)), *((s, at + mark if at and s == "unaffected" else at) for s, at in fixes)]
    pieces = [(status, version_range({"version": a, "lessThan": b})) for (a, status), (b, _) in zip(points, points[1:])]
    last, status = points[-1]
    if "*" in end:
        pieces.append((status, f">= {clean(last)}"))
    elif clean(last) != end:
        pieces.append((status, version_range({**entry, "version": last})))
    return pieces


def read_product(product):
    """One affected product as (vendor, product, package, affected versions, unaffected versions, others)."""
    found = {"affected": [], "unaffected": []}
    for entry in product.get("versions") or []:
        pieces = split_at_changes(entry) if entry.get("changes") else [(entry.get("status"), version_range(entry))]
        for status, text in pieces:
            if text and status in found:
                found[status].append(text)
    affected, unaffected = found["affected"], found["unaffected"]
    others = product.get("defaultStatus")
    others = others if others in found else None
    if others == "affected":
        # The Linux kernel's way to say "since 5.3": 5.3 is affected, before 5.3 isn't, and anything else is
        affected = [f">= {v}" if f"< {v}" in unaffected else v for v in affected]
    return (clean(product.get("vendor")), clean(product.get("product")), clean(product.get("packageName")),
            affected, unaffected, others)


def read_affected(boxes):
    """The affected products of a CVE, from the containers of its record. Empty if none of them says anything of use.

    The first container that has versions counts, so the organization that reported the CVE goes before anyone else.
    If none has any, products with a number in their name are used, such as "Windows 10 Version 1903".
    """
    named = []
    for box in boxes:
        merged = {}  # records can repeat a product, for example once for each platform
        for product in box.get("affected") or []:
            vendor, name, package, affected, unaffected, others = read_product(product)
            lists = merged.setdefault((vendor, name, package, others), ({}, {}))  # a dict drops repeats, but keeps order
            lists[0].update(dict.fromkeys(affected))
            lists[1].update(dict.fromkeys(unaffected))
        rows = [(vendor, name, package, list(affected), list(unaffected), others)
                for (vendor, name, package, others), (affected, unaffected) in merged.items()]
        if any(affected or unaffected or others == "affected" for *_, affected, unaffected, others in rows):
            # Best first: products with affected versions, and numbers before commits
            return sorted(rows, key=lambda row: (not row[3] and row[5] != "affected", bool(GIT_RE.search(" ".join(row[3])))))
        named = named or [row for row in rows if row[1] and row[5] is None]
    return named if any(re.search(r"\d", row[1]) for row in named) else []


def cut(text, length):
    return text if len(text) <= length else text[:length - 1].rstrip() + "…"


def summary(rows):
    """The affected versions in one short line, which says how much it leaves out. Empty if there are none."""
    if not rows:
        return ""
    _, name, package, affected, unaffected, others = rows[0]
    name = cut(name or package, SHORT_NAME)
    if not any(row[3] or row[4] or row[5] for row in rows):
        more = len(rows) - 1
        return f"{name}, versions not given" + (f" (and {more} more product{'s' if more > 1 else ''})" if more else "")
    if not affected and others != "affected":
        return f"{name} (only unaffected versions are listed)".strip()
    products = {row[:3] for row in rows if row[3] or row[5] == "affected"}
    shown = []
    for version in affected:
        if shown and len("; ".join([*shown, version])) > SHORT:
            break
        shown.append(cut(version, SHORT))
    text = "; ".join(shown) or ALL
    # A range without an end doesn't show that there are fixes
    if unaffected and (others == "affected" or any(v == ALL or (v[:2] == ">=" and "<" not in v) for v in affected)):
        text += ", with exceptions"
    elif others == "affected" and affected and ALL not in affected:
        text += " and any other version"
    more = [f"{n} more {one if n == 1 else one + 's'}" for n, one in
            ((len(affected) - len(shown), "version"), (len(products) - 1, "product")) if n]
    return " ".join(filter(None, (name, text))) + (f" (and {', '.join(more)})" if more else "")


def to_save(rows):
    """The rows with their lists as JSON text, for the database."""
    return [(vendor, name, package, *(json.dumps(v, ensure_ascii=False) for v in (affected, unaffected)), others)
            for vendor, name, package, affected, unaffected, others in rows]

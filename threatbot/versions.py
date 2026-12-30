"""Version comparison.

Vendors describe affected versions in many formats. When a record is unclear
the answer is CONFIRM, never SAFE: a wrong all-clear is the worst mistake this
tool can make.
"""
import re

AFFECTED, SAFE, CONFIRM = "affected", "not affected", "confirm"


def parse(text):
    """'10.2.9-h1' -> (10, 2, 9, 1). None when it is not a plain version."""
    text = str(text or "").strip().lower().lstrip("v")
    if not re.fullmatch(r"\d+(\.\d+)*(-h?\d+(\.\d+)*)?", text):
        return None
    nums = [int(n) for n in re.findall(r"\d+", text)]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def before_release(text):
    """'11.0.0-M1' and '9.0.0.RC2' -> '11.0.0', '9.0.0'. None when it isn't an early test release."""
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)[.\-]?(?:m|milestone|rc|alpha|beta)[.\-]?\d*", str(text or "").strip(), re.I)
    return m[1] if m else None


def branch(v):
    return (v + (0, 0))[:2]


def still_vulnerable(v, fixes):
    """Is v older than the fix that applies to it? Returns the fix, or None if v has it.

    Vendors fix several release lines at once, so the right fix is the one for
    the same release (10.2.8-h21), then the same line (10.2.x), then the newest.
    """
    parsed = [(parse(f), f) for f in fixes]
    release = [x for x in parsed if "-h" in x[1].lower() and x[0][:3] == v[:3]]
    line = [x for x in parsed if branch(x[0]) == branch(v)]
    newest = max(release or line or parsed)
    if v >= newest[0]:
        return None
    return min(x for x in parsed if x[0] > v)[1] if not (release or line) else newest[1]


def check_versions(version, entry):
    """Compare one version with one 'affected' entry of a CVE record.

    Returns (status, fix). Says CONFIRM whenever the record is unclear, because
    a wrong 'you are fine' is worse than one more thing to check.
    """
    v = parse(version)
    if v is None:
        return CONFIRM, None
    unclear = False
    default = entry.get("defaultStatus")
    hits = []         # fixes for ranges that contain v
    cleared = False   # a rule says v is not affected
    outside = []      # affected ranges that do not contain v
    from_zero = []    # fixes for "everything before X", which vendors list once per release line
    up_to = []        # the same, for "X and older"
    open_ended = []   # (start, status) for ">= X" with no end

    for item in entry.get("versions", []):
        bad = item.get("status") == "affected"
        raw = str(item.get("version", "")).strip()
        less, upto = item.get("lessThan"), item.get("lessThanOrEqual")
        if re.search(r"fips|ndcpp", f"{raw} {less} {upto}", re.I):
            continue  # special editions; a plain version number is the standard one
        if re.fullmatch(r"all other versions", raw, re.I):
            default = item.get("status")
            continue
        later = re.fullmatch(r"(?:patch )?version (\S+) and later", raw, re.I)
        if later and not bad and parse(later[1]):
            from_zero.append(later[1])
            continue
        # Some vendors write ranges as text: ">= 1.0, < 1.5" or "All versions prior to 1.5"
        before = re.fullmatch(r"(?:all )?(?:versions? )?(?:prior to|before|earlier than) v?([\d.\-h]+)", raw, re.I)
        through = re.fullmatch(r"(?:all )?(?:versions? )?v?([\d.\-h]+)(?: \([^)]*\))? and (?:prior|earlier|older|below)(?: versions?)?", raw, re.I)
        span = re.fullmatch(r"v?(\d[\w.\-]*) (?:to|through) v?(\d[\w.\-]*)", raw, re.I)
        if span and not (less or upto):
            raw, upto = span[1], span[2]  # "9.2.0 to 9.2.26"
        if before or through:
            raw = f"< {before[1]}" if before else f"<= {through[1]}"
        text = re.findall(r"(<=|>=|<|>)\s*([\w.\-]+)", raw)
        if text and not (less or upto):
            lo = next((x for op, x in text if op in (">=", ">")), None)
            less = next((x for op, x in text if op == "<"), None)
            upto = next((x for op, x in text if op == "<="), None)
            if lo and not (less or upto):
                if parse(lo) is None:
                    unclear = True
                else:
                    open_ended.append((parse(lo), item.get("status")))
                continue
            raw = lo or "0"

        if raw.endswith((".*", ".x")) and (less or upto):
            raw = raw[:-2]  # "8.2.*, before 8.2.35"
        elif raw.endswith((".*", ".x")):
            prefix = parse(raw[:-2])
            if prefix and v[:len(prefix)] == prefix:
                hits += [None] if bad else []
                cleared = cleared or not bad
            continue
        if not (less or upto):
            exact = parse(raw)
            if exact == v:
                hits += [None] if bad else []
                cleared = cleared or not bad
            elif exact is None or v[:len(exact)] == exact:
                unclear = unclear or bad
            elif bad:
                outside.append((exact, exact))
            continue

        # Test releases come just before the finished one, so for a finished version v,
        # "from 11.0.0-M1" means from 11.0.0, and "up to 11.0.0-M11" means before 11.0.0
        raw = before_release(raw) or raw
        if before_release(less or upto):
            less, upto = before_release(less or upto), None
        zero = raw.lower() in ("", "0", "unspecified", "n/a", "*", "all")
        lo = (0,) if zero else parse(raw)
        bounds = [x.strip() for x in str(less or upto).split(",")]
        if str(item.get("versionType")).lower() == "patch" and not zero and "-" not in bounds[0]:
            bounds = [f"{raw}-{x}" for x in bounds]  # "13.1, before 49.15" is build 13.1-49.15
        if bounds == ["unspecified"] and lo:
            # Half of a range split in two. Its other half is a "before X" item.
            open_ended.append((lo, "half"))
            continue
        fixes = [*bounds, *(str(c.get("at")) for c in item.get("changes", []))]
        parsed = [parse(x) for x in fixes]
        nonsense = lo is None or None in parsed or max(parsed) < lo \
            or (0 < lo[0] < 1000 and max(parsed)[0] >= lo[0] + 10) \
            or any(c.get("status") != "unaffected" for c in item.get("changes", [])) and bad
        if nonsense:
            unclear = unclear or bad
        elif not bad:
            hi = parse(bounds[0])
            cleared = cleared or (lo <= v and (v < hi if less else v <= hi))
        elif less and zero:
            from_zero += fixes
        elif less:
            fix = still_vulnerable(v, fixes) if lo <= v else None
            if fix:
                hits.append(fix)
            else:
                outside.append((lo, max(parsed)))
        else:
            hi = parse(bounds[0])
            patched = item.get("changes") and not still_vulnerable(v, fixes[1:])
            if zero and not item.get("changes"):
                up_to.append(bounds[0])
            elif lo <= v <= hi and not patched:
                hits.append(f"after {bounds[0]}")
            else:
                outside.append((lo, hi))

    if from_zero:
        fix = still_vulnerable(v, from_zero)
        if fix:
            hits.append(fix)
        else:
            cleared = True
    if up_to:
        # With one entry per release line, only the entry for this line counts
        line = [x for x in up_to if branch(parse(x)) == branch(v)] or up_to
        last = max(line, key=parse)
        if v <= parse(last):
            hits.append(f"after {last}")
        else:
            cleared = True
    if hits:
        return AFFECTED, max((h for h in hits if h), key=fix_key, default=None)
    if open_ended and not from_zero:
        starts = [x for x in open_ended if x[0] <= v]
        if starts:
            status = max(starts)[1]
            if status == "affected":
                fixes = [lo for lo, st in open_ended if st == "unaffected" and lo > v]
                return AFFECTED, ".".join(map(str, min(fixes))) if fixes else None
            if status == "half":
                return CONFIRM, None
            cleared = True
    if unclear:
        return CONFIRM, None
    if cleared:
        return SAFE, None
    if outside and default == "unaffected":
        # Older than every line the vendor lists often means "out of support, not assessed"
        return (CONFIRM if v < min(lo for lo, _ in outside) else SAFE), None
    if default == "affected":
        return (CONFIRM if outside and v > max(hi for _, hi in outside) else AFFECTED), None
    if outside and (v > max(hi for _, hi in outside)
                    or any(branch(lo) == branch(v) and v >= hi for lo, hi in outside)):
        return SAFE, None
    return CONFIRM, None


def includes_fix(version, entry):
    """True if this version already contains the fix from this entry, in its own release line.

    That proves the version came out after the fix, which helps date it. Being outside the
    affected range isn't enough: 10.2 is also outside a range that only covers 11.0.
    """
    v = parse(version)
    for item in entry.get("versions", []) if v else []:
        raw, less, upto = str(item.get("version")), item.get("lessThan"), item.get("lessThanOrEqual")
        if item.get("status") != "affected" or re.search(r"fips|ndcpp", f"{raw} {less} {upto}", re.I):
            continue
        if str(item.get("versionType")).lower() == "patch" and parse(raw) and raw != "0":
            less, upto = (f"{raw}-{x}" if x and "-" not in x else x for x in (less, upto))  # "13.1, before 49.15"
        less, upto = parse(less), parse(upto)
        if less and branch(less) == branch(v) and v >= less or upto and branch(upto) == branch(v) and v > upto:
            return True
    return False


def fix_key(fix):
    """Sorts '7.4.9' < 'after 7.4.9' < 'after 7.4.10'."""
    last = fix.split()[-1]
    # Build numbers (13.1-49.15, 10.2.9-h1) sort after the plain version; rc and dev tags before it
    return (parse(last), 1, ()) if parse(last) else release_key(last) or ((0,), 0, ()), fix.startswith("after")


def release_key(text):
    """Sort key for package versions, where 2.0.0-rc1 and 2.0.0.dev7 come before 2.0.0."""
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", str(text).strip().lower().split("+")[0])
    if not m:
        return None
    nums = [int(n) for n in m[1].split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    tag = m[2].strip(".-_")
    parts = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.findall(r"\d+|[a-z]+", tag))
    return tuple(nums), 1 if not tag else 2 if tag.startswith("post") else 0, parts


def package_status(affected, version):
    """Check one version against one 'affected' block of an advisory. Returns (hit, fix)."""
    v = release_key(version)
    for r in affected.get("ranges", []):
        if r.get("type") == "GIT":
            continue
        events = [(k, x) for e in r.get("events", []) for k, x in e.items()]
        start = next((x for k, x in events if k == "introduced"), "0")
        fixed = next((x for k, x in events if k == "fixed"), None)
        last = next((x for k, x in events if k == "last_affected"), None)
        if not (fixed or last):  # GitHub sometimes keeps the upper limit here instead
            m = re.fullmatch(r"\s*(<=?)\s*(\S+)\s*",
                             affected.get("database_specific", {}).get("last_known_affected_version_range") or "")
            if m:
                fixed, last = (m[2], None) if m[1] == "<" else (None, m[2])
        if v < release_key(start):
            continue
        if fixed and v < release_key(fixed):
            return True, fixed
        if last and v <= release_key(last):
            return True, f"after {last}"
        if not (fixed or last):
            return True, None
    return version in affected.get("versions", []), None

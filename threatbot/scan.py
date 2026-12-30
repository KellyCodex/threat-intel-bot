"""Builds a stack CSV from the lock files in a folder of cloned repos.

Nothing is installed, run or uploaded.
"""
import csv
import json
import os
import re
from pathlib import Path

SKIP = {"node_modules", "vendor", ".git", "bin", "obj", ".venv", "venv", "dist"}
COLUMNS = ["client", "asset", "vendor", "product", "version", "ecosystem",
           "internet_facing", "managed", "aliases", "owner"]


def composer(text):
    data = json.loads(text)
    for section, dev in (("packages", False), ("packages-dev", True)):
        for p in data.get(section) or []:
            yield "Packagist", p["name"], p["version"].lstrip("v"), dev


def npm(text):
    data = json.loads(text)
    if "packages" in data:
        for path, p in data["packages"].items():
            if "node_modules/" in path and p.get("version") and not p.get("link"):
                name = p.get("name") or path.rsplit("node_modules/", 1)[1]
                yield "npm", name, p["version"], bool(p.get("dev"))
        return

    def walk(deps):
        for name, p in (deps or {}).items():
            yield "npm", name, p.get("version", ""), bool(p.get("dev"))
            yield from walk(p.get("dependencies"))
    yield from walk(data.get("dependencies"))


def nuget_lock(text):
    for deps in json.loads(text).get("dependencies", {}).values():
        for name, p in deps.items():
            if p.get("resolved"):
                yield "NuGet", name, p["resolved"], False


def csproj(text):
    for tag in re.findall(r"<PackageReference\b[^>]*?(?:/>|>.*?</PackageReference>)", text, re.S):
        name = re.search(r'Include="([^"]+)"', tag)
        version = re.search(r'Version="([^"]+)"|<Version>([^<]+)</Version>', tag)
        if name:
            yield "NuGet", name[1], (version[1] or version[2]) if version else "", False


def poetry(text):
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "(.+?)"', block, re.M)
        version = re.search(r'^version = "(.+?)"', block, re.M)
        if name and version:
            yield "PyPI", name[1], version[1], False


def requirements(text):
    for line in text.splitlines():
        m = re.match(r"\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(==\s*([^\s;#\\]+))?", line)
        if m and not line.lstrip().startswith(("-", "#")):
            yield "PyPI", m[1], m[3] or "", False


def reader(name):
    exact = {"composer.lock": composer, "package-lock.json": npm, "npm-shrinkwrap.json": npm,
             "packages.lock.json": nuget_lock, "poetry.lock": poetry}
    if name.endswith(".csproj"):
        return csproj
    if re.fullmatch(r"requirements.*\.txt", name):
        return requirements
    return exact.get(name)


def scan(root):
    """Returns {(ecosystem, package, version): {places}}, files read, and problems."""
    root = Path(root)
    found, files, problems = {}, [], []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        present = set(names)
        for name in sorted(names):
            where = Path(folder, name).relative_to(root).as_posix()
            # A manifest without its lock file means the exact versions are unknown
            if name == "composer.json" and "composer.lock" not in present:
                problems.append(f"{where}: no composer.lock beside it, so its packages were not read")
            if name == "package.json" and not present & {"package-lock.json", "npm-shrinkwrap.json"}:
                problems.append(f"{where}: no package-lock.json beside it, so its packages may be missing")
            read = reader(name)
            if not read or (read is csproj and "packages.lock.json" in present):
                continue
            try:
                items = list(read(Path(folder, name).read_text(encoding="utf-8-sig")))
            except Exception as e:
                problems.append(f"{where}: couldn't be read ({type(e).__name__})")
                continue
            files.append(where)
            unpinned = set()
            for ecosystem, package, version, dev in items:
                if not re.match(r"\d", version):
                    unpinned.add(package)
                    continue
                place = where + (" (dev only)" if dev else "")
                found.setdefault((ecosystem, package, version), set()).add(place)
            if unpinned:
                problems.append(f"{where}: no exact version for {', '.join(sorted(unpinned))}")
    return found, files, problems


def write_csv(found, client, path, internet_facing=False):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        out = csv.DictWriter(fh, COLUMNS)
        out.writeheader()
        for (ecosystem, package, version), places in sorted(found.items()):
            shown = sorted(places)
            text = ", ".join(shown[:4]) + (f" and {len(shown) - 4} more" if len(shown) > 4 else "")
            only_dev = all(p.endswith("(dev only)") for p in places)
            out.writerow({"client": client, "asset": f"{package} in {text}", "vendor": package.split("/")[0],
                          "product": package, "version": version, "ecosystem": ecosystem,
                          "internet_facing": "yes" if internet_facing and not only_dev else ""})

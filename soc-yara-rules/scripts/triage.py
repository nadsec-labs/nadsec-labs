#!/usr/bin/env python3
"""Offline IOC correlation, read-only authorized ADB collection, and bounded file scanning."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import zipfile
from urllib.parse import urlsplit
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
MAX = 100 * 1024 * 1024
ALGOS = {"md5": 32, "sha1": 40, "sha256": 64}


def host(value):
    try:
        s = value.strip().lower().replace("[.]", ".")
        h = urlsplit(s if "://" in s else "//" + s).hostname
        return h.rstrip(".") if h else ""
    except ValueError:
        return ""


def match(iocs, kind, value, platform=None):
    value = value.strip()
    found = []
    for i in iocs:
        if i["type"] != kind or (platform and i["platform"] != platform):
            continue
        target = i["value"]
        if kind == "domain":
            h = host(value)
            ok = h == target or h.endswith("." + target)
        elif kind in ALGOS:
            ok = bool(re.fullmatch(r"[a-fA-F0-9]{%d}" % ALGOS[kind], value)) and value.lower() == target
        else:
            ok = value == target
        if ok:
            found.append(i)
    return found


def correlate(args, iocs):
    hits, errors, count = [], [], 0
    fields = {}
    for spec in args.column:
        kind, sep, col = spec.partition("=")
        if not sep or kind not in {"domain", "sha256", "sha1", "md5", "path"} or not col:
            raise ValueError("use --column TYPE=HEADER")
        fields[kind] = col
    with args.csv.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter=args.delimiter)
        if not reader.fieldnames or any(c not in reader.fieldnames for c in fields.values()):
            raise ValueError("CSV headers do not match mapping")
        for count, row in enumerate(reader, 1):
            for kind, col in fields.items():
                value = row.get(col)
                if value is None:
                    errors.append({"row": count, "type": kind, "reason": "missing_field"})
                    continue
                for item in match(iocs, kind, value, args.platform):
                    hits.append({"row": count, "indicator": item})
    return {"mode": "csv", "rows": count, "matches": hits, "errors": errors,
            "coverage": "partial" if errors else "mapped_fields_only"}


def adb_scan(args, iocs):
    if not re.fullmatch(r"[A-Za-z0-9_.:\-\[\]]+", args.serial) or args.serial.startswith("-"):
        raise ValueError("invalid serial")
    hits, errors, observations, checked = [], [], [], 0

    def adb(*cmd):
        p = subprocess.run(["adb", "-s", args.serial, *cmd], capture_output=True,
                           text=True, errors="replace", timeout=40)
        if p.returncode or p.stderr.strip():
            raise RuntimeError("ADB command failed or returned warnings")
        return p.stdout.strip()

    if adb("get-state") != "device" or not adb("shell", "getprop", "ro.build.version.sdk").isdigit():
        raise ValueError("authorized Android target required")

    def read(label, *cmd):
        try:
            return adb("shell", *cmd)
        except (RuntimeError, subprocess.TimeoutExpired, OSError):
            errors.append({"check": label, "reason": "unavailable"})
            return None

    for key in ("ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.build.type",
                "ro.build.tags", "ro.debuggable", "ro.secure"):
        v = read(key, "getprop", key)
        observations.append({"check": key, "value": v or "unknown"})
    for key in ("adb_enabled", "adb_wifi_enabled"):
        v = read(key, "settings", "get", "global", key)
        observations.append({"check": key, "value": v if v in {"0", "1"} else "unknown"})
    v = read("selinux", "getenforce")
    observations.append({"check": "selinux", "value": v or "unknown"})
    v = read("accessibility_enabled", "settings", "get", "secure", "accessibility_enabled")
    observations.append({"check": "accessibility_enabled", "value": v if v in {"0", "1"} else "unknown"})
    paths = {i["value"] for i in iocs if i["platform"] == "android" and i["type"] == "path"}
    paths.update("/system/" + lib + "/" + name for lib in ("lib", "lib64")
                 for name in ("libandroid_runtime.so", "liblog.so"))
    for package in args.package:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", package):
            raise ValueError("invalid package name")
        result = read("package_path", "pm", "path", package)
        if not result:
            errors.append({"check": "package_path", "reason": "not_found_or_unavailable"})
            continue
        for line in result.splitlines():
            if line.startswith("package:"):
                path = line[8:].strip()
                if path.startswith("/") and path.endswith(".apk") and re.fullmatch(r"[/A-Za-z0-9_.=~+\-]+", path):
                    paths.add(path)
    for path in sorted(paths):
        # A nonzero stat may mean absent OR inaccessible; never claim absence.
        stat = read("stat", "stat", "-c", "%s", shlex.quote(path))
        if stat is None or not stat.isdigit():
            errors.append({"check": "file_access", "reason": "absent_or_inaccessible"})
            continue
        size = int(stat)
        checked += 1
        for item in match(iocs, "path", path, "android"):
            hits.append({"artifact": "system_path", "indicator": item})
        if size > MAX:
            errors.append({"check": "hash", "reason": "size_limit"})
            continue
        for algo in ALGOS:
            result = read("hash_" + algo, algo + "sum", shlex.quote(path))
            if not result or not re.fullmatch(r"[a-fA-F0-9]{%d}" % ALGOS[algo], result.split()[0]):
                errors.append({"check": "hash_" + algo, "reason": "missing_or_invalid_digest"})
                continue
            for item in match(iocs, algo, result.split()[0], "android"):
                hits.append({"artifact": "apk" if path.endswith(".apk") else "system_file",
                             "indicator": item})
    return {"mode": "adb", "files_checked": checked, "matches": hits,
            "observations": observations, "errors": errors, "coverage": "partial_by_design"}


def scan(args, iocs):
    import yara
    rules = {str(p.relative_to(ROOT)): str(p) for p in (ROOT / "rules").rglob("*.yar")}
    compiled = yara.compile(filepaths=rules)
    matches, errors = [], []
    path = args.file
    if not path.is_file() or path.stat().st_size > MAX:
        raise ValueError("regular input file <=100 MiB required")
    data = path.read_bytes()
    if len(data) > MAX:
        raise ValueError("input exceeds limit")

    def inspect(blob, label):
        for algo in ALGOS:
            for item in match(iocs, algo, hashlib.new(algo, blob).hexdigest()):
                matches.append({"artifact": label, "indicator": item})
        for result in compiled.match(data=blob, timeout=15):
            matches.append({"artifact": label, "rule": result.rule, "metadata": result.meta})

    inspect(data, "input")
    if args.apk:
        try:
            with zipfile.ZipFile(path) as archive:
                total = 0
                for n, member in enumerate(archive.infolist()):
                    if n >= 10000:
                        errors.append({"reason": "member_limit"})
                        break
                    if member.is_dir() or not (member.filename.endswith((".dex", ".so", ".jar")) or member.filename == "AndroidManifest.xml"):
                        continue
                    if member.file_size > 32*1024*1024 or total + member.file_size > MAX:
                        errors.append({"reason": "decompression_limit"})
                        continue
                    with archive.open(member) as stream:
                        blob = stream.read(member.file_size + 1)
                    if len(blob) != member.file_size:
                        errors.append({"reason": "unexpected_size"})
                        continue
                    total += len(blob)
                    inspect(blob, "member_" + str(n))
        except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError):
            errors.append({"reason": "archive_read_failed"})
    return {"mode": "file", "matches": matches, "errors": errors,
            "coverage": "partial" if errors else "selected_artifacts_only"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new local JSON report")
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("csv")
    p.add_argument("csv", type=Path)
    p.add_argument("--column", action="append", required=True)
    p.add_argument("--delimiter", default=",")
    p.add_argument("--platform", choices=["android", "windows"], default="android")
    p = sub.add_parser("adb")
    p.add_argument("--serial", required=True)
    p.add_argument("--package", action="append", default=[], help="optional authorized APK package; repeatable")
    p = sub.add_parser("file")
    p.add_argument("file", type=Path)
    p.add_argument("--apk", action="store_true")
    args = parser.parse_args()
    iocs = json.loads((ROOT / "ioc/indicators.json").read_text(encoding="utf-8"))
    try:
        result = {"csv": correlate, "adb": adb_scan, "file": scan}[args.mode](args, iocs)
        result["timestamp_utc"] = datetime.now(timezone.utc).isoformat()
        result["status"] = "MATCHES_FOUND" if result["matches"] else "NO_MATCH_OBSERVED"
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
        return 1 if result["matches"] else (2 if result["errors"] else 0)
    except Exception as exc:
        # Avoid dumping device data, command lines or CSV contents.
        print("Scan failed: " + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

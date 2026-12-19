#!/usr/bin/env python3
"""
npm-pypi-health-cli — Zero-dependency Python CLI auditing npm & PyPI packages for
release freshness, monthly download momentum, maintainer metadata, and live Google OSV.dev CVEs.
No API keys required. Pure Python 3 stdlib.
"""

import argparse
import csv
import datetime
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "npm-pypi-health-cli/1.0 (+https://github.com/toanbt09091997/npm-pypi-health-cli)"


def http_json(url: str, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_osv(ecosystem: str, name: str, version: str):
    if not version:
        return []
    try:
        res = http_json(
            "https://api.osv.dev/v1/query",
            {"package": {"ecosystem": ecosystem, "name": name}, "version": version},
        )
        return [v.get("id", "") for v in res.get("vulns", []) if v.get("id")]
    except Exception:
        return []


def days_since(iso_str: str):
    if not iso_str:
        return None
    try:
        clean = iso_str.split(".")[0].replace("Z", "")
        dt = datetime.datetime.strptime(clean[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        return max(0, int((datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds() // 86400))
    except Exception:
        return None


def compute_score(age_days, cve_count: int, downloads_30d):
    score = 100
    if cve_count > 0:
        score -= min(60, 25 + cve_count * 10)
    if age_days is not None:
        if age_days > 730:
            score -= 35
        elif age_days > 365:
            score -= 20
        elif age_days > 180:
            score -= 8
    if downloads_30d is not None and downloads_30d < 1000:
        score -= 10
    score = max(0, min(100, score))
    if cve_count > 0:
        status = "VULNERABLE"
    elif age_days is not None and age_days > 365:
        status = "STALE"
    else:
        status = "HEALTHY"
    return score, status


def audit_npm(pkg: str):
    enc = urllib.parse.quote(pkg, safe="")
    meta = http_json(f"https://registry.npmjs.org/{enc}")
    latest = (meta.get("dist-tags") or {}).get("latest", "")
    pub_time = (meta.get("time") or {}).get(latest, "")
    age = days_since(pub_time)

    dl = None
    try:
        dl_data = http_json(f"https://api.npmjs.org/downloads/point/last-month/{enc}")
        dl = int(dl_data.get("downloads", 0))
    except Exception:
        dl = None

    cves = query_osv("npm", pkg, latest)
    score, status = compute_score(age, len(cves), dl)
    lic = meta.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type", "")
    return {
        "ecosystem": "npm",
        "package": pkg,
        "latest_version": latest,
        "last_release": pub_time[:10] if pub_time else "",
        "age_days": age if age is not None else "",
        "downloads_30d": dl if dl is not None else "",
        "maintainers": len(meta.get("maintainers") or []),
        "license": str(lic or "Unknown")[:30],
        "cve_count": len(cves),
        "cve_ids": ", ".join(cves[:5]),
        "health_score": score,
        "status": status,
    }


def audit_pypi(pkg: str):
    enc = urllib.parse.quote(pkg, safe="")
    meta = http_json(f"https://pypi.org/pypi/{enc}/json")
    info = meta.get("info") or {}
    latest = info.get("version", "")
    releases = (meta.get("releases") or {}).get(latest) or []
    pub_time = releases[0].get("upload_time_iso_8601", "") if releases else ""
    age = days_since(pub_time)
    cves = query_osv("PyPI", pkg, latest)
    score, status = compute_score(age, len(cves), None)
    lic = (info.get("license") or info.get("license_expression") or "Unknown").splitlines()[0][:30]
    return {
        "ecosystem": "PyPI",
        "package": pkg,
        "latest_version": latest,
        "last_release": pub_time[:10] if pub_time else "",
        "age_days": age if age is not None else "",
        "downloads_30d": "",
        "maintainers": 1 if (info.get("author") or info.get("maintainer")) else 0,
        "license": lic or "Unknown",
        "cve_count": len(cves),
        "cve_ids": ", ".join(cves[:5]),
        "health_score": score,
        "status": status,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Zero-dependency npm & PyPI package health, release freshness & OSV.dev CVE auditor."
    )
    parser.add_argument("--npm", action="append", default=[], help="npm package name (repeatable, e.g. --npm axios)")
    parser.add_argument("--pypi", action="append", default=[], help="PyPI package name (repeatable, e.g. --pypi fastapi)")
    parser.add_argument("--format", choices=["table", "json", "csv"], default="table", help="Output format")
    parser.add_argument("--out", default="", help="Optional output file path")
    args = parser.parse_args()

    if not args.npm and not args.pypi:
        parser.print_help()
        sys.exit(2)

    rows = []
    for p in args.npm:
        rows.append(audit_npm(p.strip()))
    for p in args.pypi:
        rows.append(audit_pypi(p.strip()))

    if args.format == "json":
        output = json.dumps({"count": len(rows), "packages": rows}, indent=2, ensure_ascii=False)
    elif args.format == "csv":
        from io import StringIO

        buf = StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        output = buf.getvalue()
    else:
        lines = [f"AUDITED {len(rows)} PACKAGE(S):"]
        for i, r in enumerate(rows, 1):
            dl_txt = f" | 30d_dl={r['downloads_30d']:,}" if isinstance(r["downloads_30d"], int) else ""
            cve_txt = f" | CVEs={r['cve_count']} ({r['cve_ids']})" if r["cve_count"] else " | CVEs=0"
            lines.append(
                f"{i}. [{r['ecosystem']}] {r['package']}@{r['latest_version']} | {r['status']} ({r['health_score']}/100) | released={r['last_release']} ({r['age_days']}d ago){dl_txt}{cve_txt}"
            )
        output = "\n".join(lines)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"Saved audit report to {args.out}")
    else:
        print(output)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

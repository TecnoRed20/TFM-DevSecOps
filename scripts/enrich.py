#!/usr/bin/env python3
# =========================================================================
# enrich.py — enriquece findings.json con EPSS y CISA KEV.
#
# Fuentes:
#   - EPSS (FIRST): https://api.first.org/data/v1/epss?cve=CVE-XXXX,CVE-YYYY
#                   (alternativa offline: CSV diario en data/epss.csv)
#   - KEV (CISA):   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
#                   (alternativa offline: data/kev.json)
#
# Uso:
#   enrich.py --in reports/findings.json --out reports/findings.enriched.json
#   enrich.py --in ... --out ... --epss-csv data/epss.csv --kev-json data/kev.json --offline
# =========================================================================
from __future__ import annotations
import argparse, csv, json, os, re, sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

def load_kev(path: str | None, offline: bool) -> set[str]:
    if path:
        with open(path, "r", encoding="utf-8-sig") as stream:
            data = json.load(stream)
    elif offline:
        raise ValueError("Offline enrichment requires --kev-json")
    else:
        import urllib.request
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        with urllib.request.urlopen(url, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("Invalid KEV feed")
    return {item["cveID"].upper() for item in data["vulnerabilities"]}

def epss_score(value: Any) -> float:
    score = float(value)
    if not 0 <= score <= 1:
        raise ValueError("EPSS must be between 0 and 1")
    return score

def load_epss(csv_path: str | None, offline: bool, cves: list[str]) -> dict[str, float]:
    epss: dict[str, float] = {}
    if csv_path:
        header_found = False
        with open(csv_path, "r", encoding="utf-8-sig") as f:
            # FIRST publica un CSV con cabecera de metadatos; saltamos hasta encontrar "cve,epss,..."
            for raw in f:
                if raw.lower().startswith("cve,"):
                    header_found = True
                    reader = csv.DictReader([raw] + list(f))
                    for row in reader:
                        cve = (row.get("cve") or "").upper()
                        epss[cve] = epss_score(row.get("epss"))
                    break
        if not header_found:
            raise ValueError("EPSS CSV header not found")
        return epss
    if not cves:
        return epss
    if offline:
        raise ValueError("Offline enrichment requires --epss-csv")
    import urllib.request, urllib.parse
    for offset in range(0, len(cves), 80):
        batch = ",".join(cves[offset:offset+80])
        url = "https://api.first.org/data/v1/epss?cve=" + urllib.parse.quote(batch)
        with urllib.request.urlopen(url, timeout=20) as response:
            data = json.loads(response.read().decode("utf-8"))
            if data.get("status") != "OK" or not isinstance(data.get("data"), list):
                raise ValueError("Invalid EPSS response")
            for item in data["data"]:
                epss[item["cve"].upper()] = epss_score(item["epss"])
    return epss

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--epss-csv", default=None)
    ap.add_argument("--kev-json", default=None)
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args()

    data = json.load(open(args.inp, "r", encoding="utf-8"))
    findings = data.get("findings", []) or []

    cves = sorted({f["id"].upper() for f in findings if CVE_RE.fullmatch(f.get("id", ""))})
    kev = load_kev(args.kev_json, args.offline) if cves else set()
    epss = load_epss(args.epss_csv, args.offline, cves) if cves else {}

    for f in findings:
        fid = (f.get("id") or "").upper()
        if CVE_RE.fullmatch(fid):
            f["epss"] = epss.get(fid)
            f["kev"] = fid in kev

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    data["enrichment"] = {
        "mode": ("offline" if args.offline else "online") if cves else "not_required",
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "missing_epss": sorted(set(cves) - epss.keys()),
    }
    if cves:
        snapshots = Path(args.out).parent / "feed-snapshots"
        snapshots.mkdir(exist_ok=True)
        with (snapshots / "epss.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["cve", "epss"])
            writer.writerows(sorted(epss.items()))
        with (snapshots / "kev.json").open("w", encoding="utf-8") as stream:
            json.dump({"vulnerabilities": [{"cveID": cve} for cve in sorted(kev)]}, stream)
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
    print(f"enrich: enriched={sum(1 for f in findings if f.get('epss') or f.get('kev'))}/{len(findings)} → {args.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())

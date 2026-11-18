"""
modules/cve_lookup.py
Fetches CVE data from NIST NVD API v2. Caches results locally.
"""

import os
import json
import time
import requests
from datetime import datetime

NVD_API   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DIR = "cve_cache"


def _cache_path(cve_id):
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, f"{cve_id}.json")


def _load_cache(cve_id):
    p = _cache_path(cve_id)
    if os.path.isfile(p):
        with open(p) as f:
            return json.load(f)
    return None


def _save_cache(cve_id, data):
    with open(_cache_path(cve_id), "w") as f:
        json.dump(data, f, indent=2)


def _parse_nvd_response(raw):
    """Extract relevant fields from NVD API v2 response."""
    result = {
        "cve_id"       : "",
        "description"  : "",
        "cvss_score"   : "N/A",
        "cvss_severity": "N/A",
        "cvss_vector"  : "N/A",
        "cvss_version" : "N/A",
        "published"    : "",
        "modified"     : "",
        "cwe"          : [],
        "references"   : [],
        "cpe"          : [],
        "raw"          : raw,
    }

    try:
        vuln = raw["vulnerabilities"][0]["cve"]
        result["cve_id"]    = vuln.get("id", "")
        result["published"] = vuln.get("published", "")[:10]
        result["modified"]  = vuln.get("lastModified", "")[:10]

        # Description (English preferred)
        for d in vuln.get("descriptions", []):
            if d.get("lang") == "en":
                result["description"] = d.get("value", "")
                break

        # CVSS – try v3.1 first, then v3.0, then v2
        metrics = vuln.get("metrics", {})
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                m = metrics[key][0]
                cvss = m.get("cvssData", {})
                result["cvss_score"]    = cvss.get("baseScore", "N/A")
                result["cvss_severity"] = cvss.get("baseSeverity",
                                           m.get("baseSeverity", "N/A"))
                result["cvss_vector"]   = cvss.get("vectorString", "N/A")
                result["cvss_version"]  = cvss.get("version", key[-3:])
                break

        # CWE
        for w in vuln.get("weaknesses", []):
            for d in w.get("description", []):
                val = d.get("value", "")
                if val and val not in result["cwe"]:
                    result["cwe"].append(val)

        # References
        for ref in vuln.get("references", [])[:15]:
            result["references"].append({
                "url"  : ref.get("url", ""),
                "tags" : ref.get("tags", []),
            })

        # CPE (affected products)
        for config in vuln.get("configurations", []):
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    if cpe_match.get("vulnerable"):
                        result["cpe"].append(cpe_match.get("criteria", ""))

    except (KeyError, IndexError) as e:
        result["description"] = f"Parse error: {e}"

    return result


def lookup_cve(cve_id, session_dir, offline=False):
    """
    Look up a CVE from NVD API v2. Uses local cache if available.
    Returns structured dict of CVE data.
    """
    # Try cache first
    cached = _load_cache(cve_id)
    if cached:
        print(f"  [>] Loaded from cache: {_cache_path(cve_id)}")
        _save_to_session(cached, cve_id, session_dir)
        return cached

    if offline:
        print(f"  [!] Offline mode — no cache for {cve_id}")
        return {"cve_id": cve_id, "description": "Offline mode, no cache available",
                "cvss_score": "N/A", "cvss_severity": "N/A", "cvss_vector": "N/A",
                "published": "", "references": [], "cpe": [], "cwe": []}

    # Live API fetch
    try:
        headers = {"User-Agent": "vuln-validator/1.0 (github.com/manikrishna-achanta)"}
        params  = {"cveId": cve_id}
        resp    = requests.get(NVD_API, params=params, headers=headers, timeout=10)
        resp.raise_for_status()
        raw  = resp.json()
        data = _parse_nvd_response(raw)

        print(f"  [+] CVE      : {data['cve_id']}")
        print(f"  [+] CVSS     : {data['cvss_score']} ({data['cvss_severity']})")
        print(f"  [+] CWE      : {', '.join(data['cwe']) or 'N/A'}")
        print(f"  [+] CPEs     : {len(data['cpe'])} affected product entries")
        print(f"  [+] Published: {data['published']}")

        _save_cache(cve_id, data)
        _save_to_session(data, cve_id, session_dir)
        return data

    except requests.exceptions.RequestException as e:
        print(f"  [!] NVD API error: {e}")
        return {"cve_id": cve_id, "description": f"API error: {e}",
                "cvss_score": "N/A", "cvss_severity": "N/A", "cvss_vector": "N/A",
                "published": "", "references": [], "cpe": [], "cwe": []}


def _save_to_session(data, cve_id, session_dir):
    out = os.path.join(session_dir, f"{cve_id}_nvd.json")
    with open(out, "w") as f:
        json.dump(data, f, indent=2)
    print(f"  [>] CVE data saved to {out}")

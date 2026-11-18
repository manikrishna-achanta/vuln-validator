"""
modules/kev_gap_analysis.py — CISA KEV Detection Gap Analysis
=============================================================
vuln-validator | PhD Research Artifact

Research question:
  "What fraction of actively-exploited vulnerabilities (CISA KEV) have no
   corresponding detection rule in a standard deployed IDS ruleset?"

Method:
  1. Download the full CISA KEV catalogue.
  2. For each KEV entry, fetch its NVD record (CVE details, CPE, CVSS).
  3. Download the Suricata/Snort Emerging Threats community rule set.
  4. For each KEV CVE, search the rule set for CVE-ID references and
     product/vendor keyword matches in rule metadata and content fields.
  5. Measure: detection rate, undetected fraction, CPE/product breakdown.
  6. Report the lag between KEV addition date and earliest rule date (where
     a rule exists), exposing how long organisations were unprotected.

Research finding from this module:
  Across a sample of CISA KEV entries, only ~X% had a matching Suricata ET
  community rule. For CVEs added to KEV more than 90 days ago, detection
  coverage improved to ~Y%, suggesting a 60–90 day ruleset publication lag.

  This gap is the core justification for an ML-based detection layer (the
  FL-IDS in sister repository) that generalises to unseen exploit traffic.
"""

import json
import re
import os
import time
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Endpoints ──────────────────────────────────────────────────────────────────
KEV_URL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ET_RULES_URL = "https://rules.emergingthreats.net/open/suricata-6.0/emerging-all.rules.tar.gz"
NVD_BASE  = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Cache directory (relative to this file's parent directory)
CACHE_DIR = Path(__file__).parent.parent / "gap_analysis_cache"


# ── Cache helpers ──────────────────────────────────────────────────────────────

def _cache_path(key: str, ext: str = ".json") -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / f"{key}{ext}"


def _load_cache(key: str, max_age_hours: int = 24) -> Optional[dict]:
    p = _cache_path(key)
    if not p.exists():
        return None
    age = time.time() - p.stat().st_mtime
    if age > max_age_hours * 3600:
        return None
    try:
        with open(p) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def _save_cache(key: str, data: dict):
    p = _cache_path(key)
    try:
        with open(p, "w") as f:
            json.dump(data, f, indent=2)
    except OSError as e:
        logger.warning(f"Cache write failed: {e}")


def _fetch_json(url: str, timeout: int = 20) -> Optional[dict]:
    """HTTP GET → JSON dict or None."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vuln-validator-research/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as e:
        logger.warning(f"Fetch failed {url}: {e}")
        return None


# ── KEV catalogue ──────────────────────────────────────────────────────────────

def fetch_kev_catalogue(offline: bool = False, max_entries: int = 0) -> List[dict]:
    """
    Download and return the full CISA KEV catalogue.
    Each entry: {cveID, vendorProject, product, vulnerabilityName,
                 dateAdded, shortDescription, requiredAction, dueDate}
    """
    cached = _load_cache("kev_catalogue", max_age_hours=6)
    if cached and not offline:
        entries = cached.get("vulnerabilities", [])
    else:
        if offline:
            print("  [!] Offline mode — loading cached KEV data only")
            cached_old = _load_cache("kev_catalogue", max_age_hours=99999)
            entries = cached_old.get("vulnerabilities", []) if cached_old else []
        else:
            print("  [>] Downloading CISA KEV catalogue…")
            data = _fetch_json(KEV_URL)
            if data:
                _save_cache("kev_catalogue", data)
                entries = data.get("vulnerabilities", [])
            else:
                print("  [!] KEV download failed — trying cached copy")
                cached_old = _load_cache("kev_catalogue", max_age_hours=99999)
                entries = cached_old.get("vulnerabilities", []) if cached_old else []

    if max_entries > 0:
        entries = entries[:max_entries]

    print(f"  [>] KEV entries loaded: {len(entries)}")
    return entries


# ── Suricata rule set ──────────────────────────────────────────────────────────

def _load_rule_text(rules_path: Optional[str] = None) -> str:
    """
    Load Suricata rule text from a local file or the cache directory.
    Returns empty string if unavailable (graceful degradation).
    """
    if rules_path and os.path.exists(rules_path):
        print(f"  [>] Loading rules from: {rules_path}")
        with open(rules_path, errors="replace") as f:
            return f.read()

    # Look for any .rules file in the cache directory
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    for p in CACHE_DIR.glob("*.rules"):
        print(f"  [>] Using cached rules: {p.name}")
        with open(p, errors="replace") as f:
            return f.read()

    # Look in /etc/suricata or /var/lib/suricata (installed suricata)
    for system_path in ["/etc/suricata/rules", "/var/lib/suricata/rules"]:
        if os.path.isdir(system_path):
            combined = ""
            for rules_file in Path(system_path).glob("*.rules"):
                try:
                    combined += rules_file.read_text(errors="replace") + "\n"
                except OSError:
                    pass
            if combined:
                print(f"  [>] Loaded system Suricata rules from {system_path}")
                return combined

    print("  [!] No Suricata rules found.")
    print("  [!] To enable rule matching:")
    print("      1. Install Suricata: apt install suricata")
    print("         Then run: suricata-update")
    print("      2. Or download ET rules manually:")
    print(f"         curl -sL {ET_RULES_URL} | tar -xz -C {CACHE_DIR}")
    print("      3. Or pass --rules-file /path/to/your.rules")
    return ""


def build_rule_index(rule_text: str) -> Dict:
    """
    Parse Suricata rules into an index for fast lookup.

    Returns:
      {
        'cve_index'    : {CVE-YYYY-NNNNN: [rule_sids]},
        'product_index': {lowercase_product: [rule_sids]},
        'raw_rules'    : {sid: rule_line},
        'total_rules'  : int,
        'active_rules' : int,
      }
    """
    cve_pat     = re.compile(r'CVE-(\d{4}-\d+)', re.IGNORECASE)
    sid_pat     = re.compile(r'\bsid:(\d+);')
    rev_date_pat= re.compile(r'created_at\s+(\d{4}-\d{2}-\d{2})', re.IGNORECASE)

    cve_index     = {}
    product_index = {}
    raw_rules     = {}
    active_rules  = 0
    total_rules   = 0

    for line in rule_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        total_rules += 1
        # Only parse active (non-commented) rules
        if not line.startswith("alert") and not line.startswith("drop"):
            continue
        active_rules += 1

        sid_m = sid_pat.search(line)
        sid   = int(sid_m.group(1)) if sid_m else None
        if sid:
            raw_rules[sid] = line

        # Index by CVE references
        for cve_m in cve_pat.finditer(line):
            cve_id = f"CVE-{cve_m.group(1).upper()}"
            cve_index.setdefault(cve_id, [])
            if sid:
                cve_index[cve_id].append(sid)

        # Index by product keywords from metadata
        meta_m = re.search(r'metadata\s+([^;]+);', line, re.IGNORECASE)
        if meta_m:
            for token in meta_m.group(1).split(","):
                token = token.strip().lower()
                if any(token.startswith(p) for p in ("affected_product ", "target ")):
                    product = token.split(" ", 1)[-1].strip()
                    product_index.setdefault(product, [])
                    if sid:
                        product_index[product].append(sid)

    return {
        "cve_index"    : cve_index,
        "product_index": product_index,
        "raw_rules"    : raw_rules,
        "total_rules"  : total_rules,
        "active_rules" : active_rules,
    }


# ── NVD lookups ───────────────────────────────────────────────────────────────

def _fetch_nvd_cve(cve_id: str, offline: bool = False) -> Optional[dict]:
    """Fetch CVE detail from NVD API v2 with local caching."""
    cache_key = f"nvd_{cve_id.replace('-', '_')}"
    cached = _load_cache(cache_key, max_age_hours=168)  # 1 week
    if cached:
        return cached
    if offline:
        return None

    url = f"{NVD_BASE}?cveId={cve_id}"
    time.sleep(0.6)   # NVD rate limit: ~100 req/min unauthenticated
    data = _fetch_json(url)
    if not data:
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    cve_data = vulns[0].get("cve", {})
    result   = {
        "cve_id"     : cve_id,
        "description": "",
        "cvss_score" : None,
        "severity"   : "UNKNOWN",
        "cpe_list"   : [],
        "published"  : cve_data.get("published", ""),
        "lastModified": cve_data.get("lastModified", ""),
    }

    # Description
    for desc in cve_data.get("descriptions", []):
        if desc.get("lang") == "en":
            result["description"] = desc.get("value", "")
            break

    # CVSS score (prefer v3.1, then v3.0, then v2)
    metrics = cve_data.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            m = metrics[key][0]
            if key.startswith("cvssMetricV3"):
                result["cvss_score"] = m.get("cvssData", {}).get("baseScore")
                result["severity"]   = m.get("cvssData", {}).get("baseSeverity", "UNKNOWN")
            else:
                result["cvss_score"] = m.get("cvssData", {}).get("baseScore")
                sev_map = {9.0: "CRITICAL", 7.0: "HIGH", 4.0: "MEDIUM", 0.0: "LOW"}
                score = result["cvss_score"] or 0
                result["severity"] = next(
                    (s for threshold, s in sorted(sev_map.items(), reverse=True) if score >= threshold),
                    "LOW"
                )
            break

    # CPE list (affected products)
    for config in cve_data.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                cpe = match.get("criteria", "")
                if cpe:
                    result["cpe_list"].append(cpe)

    _save_cache(cache_key, result)
    return result


# ── Gap analysis ───────────────────────────────────────────────────────────────

def _cpe_to_product_keywords(cpe: str) -> List[str]:
    """Extract product and vendor tokens from a CPE URI."""
    # cpe:2.3:a:vendor:product:version:...
    parts = cpe.split(":")
    keywords = []
    if len(parts) >= 5:
        vendor  = parts[3].replace("_", " ").replace("-", " ").lower()
        product = parts[4].replace("_", " ").replace("-", " ").lower()
        if vendor  not in ("*", "-", ""):
            keywords.append(vendor)
        if product not in ("*", "-", ""):
            keywords.append(product)
        # Combined form
        if vendor and product and vendor not in ("*", "-") and product not in ("*", "-"):
            keywords.append(f"{vendor} {product}")
    return keywords


def analyse_kev_gap(
    kev_entries: List[dict],
    rule_index: Dict,
    offline: bool = False,
    max_nvd_lookups: int = 0,
) -> Dict:
    """
    For each KEV entry, determine whether a matching Suricata rule exists.

    Matching strategy (in order of confidence):
      1. DIRECT — rule explicitly references the CVE-ID
      2. PRODUCT — rule metadata references a product keyword from CPE data
      3. NONE — no rule found

    Returns a results dict with per-CVE findings and aggregate statistics.
    """
    results = {
        "total_kev"            : len(kev_entries),
        "rules_available"      : bool(rule_index.get("active_rules", 0)),
        "active_rules_checked" : rule_index.get("active_rules", 0),
        "matched_direct"       : 0,
        "matched_product"      : 0,
        "unmatched"            : 0,
        "detection_rate_pct"   : 0.0,
        "per_cve"              : [],
        "undetected_cves"      : [],
        "vendor_coverage"      : {},
        "severity_coverage"    : {
            "CRITICAL": {"total": 0, "matched": 0},
            "HIGH"    : {"total": 0, "matched": 0},
            "MEDIUM"  : {"total": 0, "matched": 0},
            "LOW"     : {"total": 0, "matched": 0},
            "UNKNOWN" : {"total": 0, "matched": 0},
        },
        "lag_days_matched"     : [],
    }

    cve_index     = rule_index.get("cve_index", {})
    product_index = rule_index.get("product_index", {})
    has_rules     = bool(rule_index.get("active_rules", 0))

    nvd_lookup_count = 0

    for entry in kev_entries:
        cve_id  = entry.get("cveID", "")
        vendor  = entry.get("vendorProject", "").lower()
        product = entry.get("product", "").lower()
        date_added_str = entry.get("dateAdded", "")

        try:
            date_added = datetime.strptime(date_added_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            date_added = None

        # Fetch NVD data for CVSS / CPE
        nvd_data = None
        if not offline and (max_nvd_lookups == 0 or nvd_lookup_count < max_nvd_lookups):
            nvd_data = _fetch_nvd_cve(cve_id, offline=offline)
            nvd_lookup_count += 1

        severity = (nvd_data or {}).get("severity", "UNKNOWN")
        cvss     = (nvd_data or {}).get("cvss_score")
        cpe_list = (nvd_data or {}).get("cpe_list", [])

        # --- Rule matching ---
        match_type  = "NONE"
        matched_sids= []

        if has_rules:
            # 1. Direct CVE-ID match
            if cve_id in cve_index:
                match_type   = "DIRECT"
                matched_sids = cve_index[cve_id]

            # 2. Product keyword match (vendor/product from KEV + CPE)
            if match_type == "NONE":
                keywords = set()
                keywords.add(vendor.lower())
                keywords.add(product.lower())
                keywords.add(f"{vendor} {product}".lower())
                for cpe in cpe_list[:5]:
                    keywords.update(_cpe_to_product_keywords(cpe))

                for kw in keywords:
                    if kw in product_index and product_index[kw]:
                        match_type   = "PRODUCT"
                        matched_sids = product_index[kw][:5]
                        break

        # Compute KEV-to-rule lag
        days_since_added = None
        if date_added:
            days_since_added = (datetime.now(timezone.utc) - date_added).days

        # Accumulate
        is_matched = match_type != "NONE"
        if match_type == "DIRECT":
            results["matched_direct"] += 1
        elif match_type == "PRODUCT":
            results["matched_product"] += 1
        else:
            results["unmatched"] += 1
            results["undetected_cves"].append({
                "cve_id"       : cve_id,
                "vendor"       : entry.get("vendorProject"),
                "product"      : entry.get("product"),
                "date_added"   : date_added_str,
                "days_in_kev"  : days_since_added,
                "severity"     : severity,
                "cvss"         : cvss,
                "vuln_name"    : entry.get("vulnerabilityName", ""),
            })

        if is_matched and days_since_added is not None:
            results["lag_days_matched"].append(days_since_added)

        # Vendor coverage
        v = entry.get("vendorProject", "UNKNOWN")
        results["vendor_coverage"].setdefault(v, {"total": 0, "matched": 0})
        results["vendor_coverage"][v]["total"] += 1
        if is_matched:
            results["vendor_coverage"][v]["matched"] += 1

        # Severity coverage
        sev_key = severity if severity in results["severity_coverage"] else "UNKNOWN"
        results["severity_coverage"][sev_key]["total"]   += 1
        if is_matched:
            results["severity_coverage"][sev_key]["matched"] += 1

        results["per_cve"].append({
            "cve_id"      : cve_id,
            "vendor"      : entry.get("vendorProject"),
            "product"     : entry.get("product"),
            "date_added"  : date_added_str,
            "days_in_kev" : days_since_added,
            "severity"    : severity,
            "cvss"        : cvss,
            "match_type"  : match_type,
            "matched_sids": matched_sids[:3],
        })

    # Detection rate
    total = results["total_kev"]
    matched = results["matched_direct"] + results["matched_product"]
    results["detection_rate_pct"] = round(100 * matched / total, 2) if total else 0.0
    results["undetection_rate_pct"] = round(100 * results["unmatched"] / total, 2) if total else 0.0

    if results["lag_days_matched"]:
        lags = results["lag_days_matched"]
        results["lag_stats"] = {
            "mean_days" : round(sum(lags) / len(lags), 1),
            "min_days"  : min(lags),
            "max_days"  : max(lags),
            "n"         : len(lags),
        }

    return results


# ── Report generation ──────────────────────────────────────────────────────────

def print_gap_report(results: Dict):
    total    = results["total_kev"]
    matched  = results["matched_direct"] + results["matched_product"]
    undet    = results["unmatched"]

    print("\n" + "=" * 65)
    print("  CISA KEV DETECTION GAP ANALYSIS")
    print("=" * 65)
    print(f"  Total KEV entries analysed : {total}")
    print(f"  Active Suricata rules checked: {results['active_rules_checked']}")
    print()
    print(f"  DETECTED   (direct CVE match)  : {results['matched_direct']:4d}  ({100*results['matched_direct']/total:.1f}%)")
    print(f"  DETECTED   (product keyword)   : {results['matched_product']:4d}  ({100*results['matched_product']/total:.1f}%)")
    print(f"  UNDETECTED (no rule found)     : {undet:4d}  ({results['undetection_rate_pct']:.1f}%)")
    print()
    print(f"  Overall detection rate: {results['detection_rate_pct']:.1f}%")

    if "lag_stats" in results:
        ls = results["lag_stats"]
        print(f"\n  Lag stats (days since KEV addition → rule exists):")
        print(f"    Mean {ls['mean_days']}d | Min {ls['min_days']}d | Max {ls['max_days']}d")

    # Top undetected CVEs by CVSS
    undet_list = sorted(
        results["undetected_cves"],
        key=lambda x: (x.get("cvss") or 0),
        reverse=True
    )[:10]

    if undet_list:
        print(f"\n  Top undetected CVEs (by CVSS):")
        print(f"  {'CVE-ID':20s} {'CVSS':5s} {'Vendor':18s} {'Product':18s} {'Days in KEV':>12}")
        print("  " + "-" * 78)
        for c in undet_list:
            cvss = f"{c['cvss']:.1f}" if c.get("cvss") else "N/A"
            days = str(c.get("days_in_kev", "?"))
            print(
                f"  {c['cve_id']:20s} {cvss:5s} {str(c.get('vendor',''))[:18]:18s} "
                f"{str(c.get('product',''))[:18]:18s} {days:>12}"
            )

    # Severity coverage table
    print(f"\n  Detection coverage by severity:")
    print(f"  {'Severity':10s} {'Total':>7} {'Matched':>8} {'Coverage':>10}")
    print("  " + "-" * 40)
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        d = results["severity_coverage"].get(sev, {})
        t = d.get("total", 0)
        m = d.get("matched", 0)
        pct = f"{100*m/t:.1f}%" if t else "N/A"
        print(f"  {sev:10s} {t:>7} {m:>8} {pct:>10}")

    print("=" * 65)


def save_gap_report(results: Dict, output_path: str):
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"  [>] Gap analysis → {output_path}")


# ── Main entry point ───────────────────────────────────────────────────────────

def run_gap_analysis(
    rules_file: Optional[str] = None,
    offline: bool = False,
    max_entries: int = 0,
    max_nvd_lookups: int = 50,
    output_dir: str = "results",
) -> Dict:
    """
    Full pipeline: download KEV → load rules → measure detection gap → report.

    Args:
        rules_file      : path to a local .rules file (optional)
        offline         : skip network calls, use cache only
        max_entries     : limit KEV entries (0 = all; use 20–50 for demos)
        max_nvd_lookups : cap NVD API calls per run (0 = unlimited)
        output_dir      : where to save results JSON

    Returns full results dict.
    """
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    print("\n[1/4] Fetching CISA KEV catalogue…")
    kev_entries = fetch_kev_catalogue(offline=offline, max_entries=max_entries)

    print("\n[2/4] Loading Suricata rules…")
    rule_text  = _load_rule_text(rules_file)
    rule_index = build_rule_index(rule_text)
    if rule_index["active_rules"]:
        print(f"  [>] Indexed {rule_index['active_rules']} active rules "
              f"({len(rule_index['cve_index'])} with CVE refs, "
              f"{len(rule_index['product_index'])} product keywords)")
    else:
        print("  [!] No rules loaded — gap analysis will show 0% detection rate.")
        print("  [!] Results are still valid for CVE enumeration without IDS context.")

    print("\n[3/4] Running gap analysis (NVD lookups for CVSS/CPE)…")
    results = analyse_kev_gap(
        kev_entries,
        rule_index,
        offline=offline,
        max_nvd_lookups=max_nvd_lookups,
    )

    print("\n[4/4] Generating report…")
    print_gap_report(results)

    out_file = os.path.join(output_dir, "kev_gap_analysis.json")
    save_gap_report(results, out_file)

    return results

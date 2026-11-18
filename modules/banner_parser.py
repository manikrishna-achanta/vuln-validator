"""
modules/banner_parser.py
Parses service banners and matches against a local vulnerability signature database.
"""

import os
import re
import json

# ── Signature Database ────────────────────────────────────────────────────────
# Format: regex pattern → {product, version_group, cves, notes}
BANNER_SIGNATURES = [
    # Apache HTTP
    {"pattern": r"Apache[/ ](\d+\.\d+\.\d+)",
     "product": "Apache HTTP Server",
     "cves": {
         "2.4.49": ["CVE-2021-41773", "CVE-2021-42013"],
         "2.4.50": ["CVE-2021-42013"],
         "2.4.48": ["CVE-2021-40438"],
         "2.4.46": ["CVE-2020-11984", "CVE-2020-11993"],
         "2.4.43": ["CVE-2020-9490"],
         "2.4.41": ["CVE-2019-10082"],
         "2.4.39": ["CVE-2019-0211"],
     }},
    # OpenSSH
    {"pattern": r"OpenSSH[_/ ](\d+\.\d+[p\d]*)",
     "product": "OpenSSH",
     "cves": {
         "7.2":  ["CVE-2016-0777", "CVE-2016-0778"],
         "7.4":  ["CVE-2017-15906"],
         "8.5":  ["CVE-2021-28041"],
         "3.4":  ["CVE-2002-0639"],
         "6.6":  ["CVE-2014-2532"],
         "7.7":  ["CVE-2018-15473"],
     }},
    # nginx
    {"pattern": r"nginx[/ ](\d+\.\d+\.\d+)",
     "product": "nginx",
     "cves": {
         "1.20.0": ["CVE-2021-23017"],
         "1.16.1": ["CVE-2019-20372"],
         "1.14.0": ["CVE-2018-16845"],
         "1.13.2": ["CVE-2017-7529"],
         "1.9.5" : ["CVE-2016-4450"],
     }},
    # IIS
    {"pattern": r"Microsoft-IIS[/ ](\d+\.\d+)",
     "product": "Microsoft IIS",
     "cves": {
         "6.0": ["CVE-2017-7269", "CVE-2003-0109"],
         "7.5": ["CVE-2010-1256"],
         "8.5": ["CVE-2015-1635"],
         "10.0": ["CVE-2017-0055"],
     }},
    # vsFTPd
    {"pattern": r"vsFTPd (\d+\.\d+\.\d+)",
     "product": "vsFTPd",
     "cves": {
         "2.3.4": ["CVE-2011-2523"],   # famous backdoor
         "3.0.2": ["CVE-2015-1419"],
     }},
    # ProFTPD
    {"pattern": r"ProFTPD (\d+\.\d+\.\d+)",
     "product": "ProFTPD",
     "cves": {
         "1.3.5": ["CVE-2015-3306"],
         "1.3.3": ["CVE-2010-4221"],
     }},
    # Samba
    {"pattern": r"Samba (\d+\.\d+\.\d+)",
     "product": "Samba",
     "cves": {
         "3.5.0": ["CVE-2017-7494"],   # EternalRed / SambaCry
         "4.5.9": ["CVE-2017-7494"],
         "3.0.20": ["CVE-2007-2447"],
     }},
    # OpenSSL
    {"pattern": r"OpenSSL[/ ](\d+\.\d+\.\d+[a-z]?)",
     "product": "OpenSSL",
     "cves": {
         "1.0.1":  ["CVE-2014-0160"],   # Heartbleed
         "1.0.1f": ["CVE-2014-0160"],
         "1.0.2":  ["CVE-2016-2107", "CVE-2015-0291"],
         "3.0.0":  ["CVE-2022-0778", "CVE-2022-3602"],
         "1.1.1":  ["CVE-2021-3449", "CVE-2021-3450"],
     }},
    # PHP
    {"pattern": r"PHP[/ ](\d+\.\d+\.\d+)",
     "product": "PHP",
     "cves": {
         "5.6.40": ["CVE-2019-11043"],
         "7.1.33": ["CVE-2019-11043"],
         "7.2.26": ["CVE-2019-11043"],
         "8.1.0":  ["CVE-2022-31625"],
         "5.3.3" : ["CVE-2012-1823"],
     }},
    # Tomcat
    {"pattern": r"Apache Tomcat[/ ](\d+\.\d+\.\d+)",
     "product": "Apache Tomcat",
     "cves": {
         "9.0.0":  ["CVE-2020-1938"],    # Ghostcat
         "8.5.0":  ["CVE-2020-1938"],
         "7.0.0":  ["CVE-2017-12617"],
         "10.0.0": ["CVE-2021-25122"],
     }},
    # MySQL
    {"pattern": r"MySQL[/ ](\d+\.\d+\.\d+)",
     "product": "MySQL",
     "cves": {
         "5.7.29": ["CVE-2020-2574"],
         "8.0.18": ["CVE-2020-2574"],
         "5.6.46": ["CVE-2020-2574"],
     }},
    # Log4j (version in banner sometimes)
    {"pattern": r"[Ll]og4j[- ](\d+\.\d+\.\d+)",
     "product": "Apache Log4j",
     "cves": {
         "2.14.1": ["CVE-2021-44228"],   # Log4Shell
         "2.15.0": ["CVE-2021-45046"],
         "2.16.0": ["CVE-2021-45105"],
         "2.0":    ["CVE-2021-44228"],
     }},
]


def parse_banner(banner_str, session_dir):
    """
    Match a banner string against the signature database.
    Returns dict with product, version, matched CVEs, risk notes.
    """
    result = {
        "raw_banner"   : banner_str,
        "product"      : "Unknown",
        "version"      : "",
        "matched_cves" : [],
        "match_type"   : "none",
        "notes"        : [],
        "all_matches"  : [],
    }

    for sig in BANNER_SIGNATURES:
        m = re.search(sig["pattern"], banner_str, re.IGNORECASE)
        if not m:
            continue

        version   = m.group(1)
        product   = sig["product"]
        cve_db    = sig.get("cves", {})
        cves_for_v = cve_db.get(version, [])

        # Partial version match (major.minor only)
        if not cves_for_v:
            short_v = ".".join(version.split(".")[:2])
            for db_ver, db_cves in cve_db.items():
                if db_ver.startswith(short_v):
                    cves_for_v.extend(db_cves)

        match_entry = {
            "product" : product,
            "version" : version,
            "cves"    : list(set(cves_for_v)),
        }
        result["all_matches"].append(match_entry)

        if cves_for_v:
            result["product"]       = product
            result["version"]       = version
            result["matched_cves"] += list(set(cves_for_v))
            result["match_type"]    = "exact" if version in cve_db else "partial"

            for cve in set(cves_for_v):
                result["notes"].append(f"{product} {version} → {cve}")
            print(f"  [+] {product} {version} → {', '.join(set(cves_for_v))}")
        else:
            result["product"] = product
            result["version"] = version
            result["notes"].append(f"{product} {version} — version in database range but no direct CVE match. Review manually.")
            print(f"  [~] {product} {version} — no exact CVE match in local DB")

    if not result["all_matches"]:
        print(f"  [-] No signature match for: {banner_str}")
        result["notes"].append("No known signature matched. Try NVD search manually.")

    # Deduplicate
    result["matched_cves"] = list(set(result["matched_cves"]))

    # Save
    out = os.path.join(session_dir, "banner_match.json")
    import json
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    print(f"  [>] Banner match saved to {out}")

    return result

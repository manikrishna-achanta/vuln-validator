"""
modules/gap_analyzer.py
Analyses all collected data to produce a detection gap analysis.
Calculates coverage score, identifies gaps, and gives remediation guidance.
"""

REMEDIATION_MAP = {
    "no_exploit_db_coverage": {
        "title"      : "No Exploit-DB detection rule",
        "severity"   : "HIGH",
        "description": "CVE has public exploits in Exploit-DB but no matching IDS/SIEM rule was found.",
        "remediation": "Write a Snort/Suricata rule for the known exploit payload. Reference the generated .rules file.",
    },
    "no_metasploit_coverage": {
        "title"      : "No Metasploit module detection",
        "severity"   : "HIGH",
        "description": "A Metasploit module exists for this CVE but default IDS signatures may not fire on MSF payloads.",
        "remediation": "Enable Metasploit-specific detection signatures (ET/OPEN or custom). Test using the generated rules.",
    },
    "cisa_kev_undetected": {
        "title"      : "CISA KEV entry with detection gap",
        "severity"   : "CRITICAL",
        "description": "This CVE is actively exploited (CISA KEV) but at least one detection test was NOT fired.",
        "remediation": "Immediately deploy detection rule. Prioritise patching — this is being actively exploited in the wild.",
    },
    "evasion_bypass": {
        "title"      : "Detection rule bypassed by evasion variant",
        "severity"   : "MEDIUM",
        "description": "A bypass/obfuscation variant of the exploit payload evades the current Snort pattern.",
        "remediation": "Add PCRE-based rules to cover obfuscated variants. Consider content normalisation in your IDS config.",
    },
    "no_snort_rule": {
        "title"      : "No IDS signature available",
        "severity"   : "HIGH",
        "description": "No detection signature exists in the local signature database for this CVE.",
        "remediation": "Develop a custom Snort/Suricata rule using the CVE payload patterns. Use the NVD references for payload details.",
    },
    "high_cvss_no_detection": {
        "title"      : "High CVSS score with no detection",
        "severity"   : "HIGH",
        "description": "CVE has a high/critical CVSS score but no detection test was found in the signature library.",
        "remediation": "Prioritise creating a detection rule. Consult vendor advisories for payload indicators.",
    },
    "poc_no_detection": {
        "title"      : "Public PoC exists with detection gap",
        "severity"   : "MEDIUM",
        "description": "A public PoC is available on GitHub but detection coverage may not include all PoC variants.",
        "remediation": "Obtain the PoC, analyse its network signature, and tune detection rules accordingly.",
    },
}


def analyze_gaps(results):
    """
    Produce a gap analysis from all collected results.
    Returns structured dict with gaps, coverage score, and remediation steps.
    """
    gaps           = []
    positive_checks = 0
    total_checks    = 0

    cve_data   = results.get("cve_data",        {})
    exploit    = results.get("exploitability",  {})
    detection  = results.get("detection",       [])
    banner     = results.get("banner_match",    {})

    def add_gap(key, extra=None):
        entry = {**REMEDIATION_MAP[key]}
        if extra:
            entry.update(extra)
        gaps.append(entry)

    # ── Check 1: Exploit-DB with no detection ────────────────────────────────
    total_checks += 1
    if exploit.get("exploit_db"):
        has_coverage = any(t.get("detected") for t in detection)
        if not has_coverage and detection:
            add_gap("no_exploit_db_coverage")
        else:
            positive_checks += 1
    else:
        positive_checks += 1  # Not in ExploitDB = not a gap

    # ── Check 2: Metasploit module ───────────────────────────────────────────
    total_checks += 1
    if exploit.get("metasploit"):
        if not any(t.get("detected") for t in detection):
            add_gap("no_metasploit_coverage")
        else:
            positive_checks += 1
    else:
        positive_checks += 1

    # ── Check 3: CISA KEV + detection ────────────────────────────────────────
    total_checks += 1
    if exploit.get("cisa_kev"):
        undetected = [t for t in detection if not t.get("detected")]
        if undetected:
            add_gap("cisa_kev_undetected", {
                "description": f"CISA KEV entry — {len(undetected)} test(s) evaded detection.",
            })
        else:
            positive_checks += 1
    else:
        positive_checks += 1

    # ── Check 4: Evasion bypass ───────────────────────────────────────────────
    total_checks += 1
    evasion_tests = [t for t in detection if t.get("evasion_possible")]
    if evasion_tests:
        for et in evasion_tests:
            add_gap("evasion_bypass", {
                "description": (
                    f"{et['test_name']}: rule fires on base payload but "
                    f"{sum(1 for b in et['bypass_variants'] if not b['detected'])} "
                    f"bypass variant(s) evade detection."
                ),
            })
    else:
        positive_checks += 1

    # ── Check 5: No signatures at all ────────────────────────────────────────
    total_checks += 1
    if results.get("exploitability", {}).get("cves_checked") and not detection:
        add_gap("no_snort_rule")
    else:
        positive_checks += 1

    # ── Check 6: High CVSS, no detection ─────────────────────────────────────
    total_checks += 1
    try:
        cvss = float(cve_data.get("cvss_score", 0))
    except (TypeError, ValueError):
        cvss = 0
    if cvss >= 7.0 and not any(t.get("detected") for t in detection) and not detection:
        add_gap("high_cvss_no_detection", {
            "description": f"CVSS {cvss} — no detection test was available for this CVE.",
        })
    else:
        positive_checks += 1

    # ── Check 7: PoC on GitHub ────────────────────────────────────────────────
    total_checks += 1
    if exploit.get("poc_github"):
        undetected = [t for t in detection if not t.get("detected")]
        if undetected:
            add_gap("poc_no_detection")
        else:
            positive_checks += 1
    else:
        positive_checks += 1

    # ── Coverage Score ────────────────────────────────────────────────────────
    # Also factor in detection test pass rate
    detection_pass = sum(1 for t in detection if t.get("detected"))
    detection_total = len(detection)
    if detection_total:
        det_pct = (detection_pass / detection_total) * 100
    else:
        det_pct = 50  # unknown — neutral

    check_pct = (positive_checks / total_checks * 100) if total_checks else 0
    coverage  = (check_pct * 0.5) + (det_pct * 0.5)

    # Priority sort: CRITICAL first
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    gaps.sort(key=lambda g: severity_order.get(g.get("severity", "LOW"), 9))

    return {
        "total_gaps"             : len(gaps),
        "gaps"                   : gaps,
        "detection_coverage_pct" : round(coverage, 1),
        "detection_pass"         : detection_pass,
        "detection_total"        : detection_total,
        "positive_checks"        : positive_checks,
        "total_checks"           : total_checks,
        "summary"                : _summary_label(coverage, gaps),
    }


def _summary_label(coverage, gaps):
    critical = sum(1 for g in gaps if g.get("severity") == "CRITICAL")
    if critical:
        return "CRITICAL — Actively exploited with undetected variants"
    elif coverage >= 80:
        return "GOOD — Most vectors are covered"
    elif coverage >= 50:
        return "MODERATE — Detection gaps present, remediation recommended"
    else:
        return "POOR — Significant detection gaps, immediate action required"

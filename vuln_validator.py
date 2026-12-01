#!/usr/bin/env python3
"""
vuln-validator — CVE validation, exploitability scoring & KEV detection gap analysis
Research artifact | Mani Krishna

Answers two research questions:
  1. "Is this CVE actively exploited and has it reached production IDS rulesets?"
     → Checks NVD, CISA KEV, Exploit-DB, Metasploit, GitHub PoCs.

  2. "What fraction of actively-exploited vulnerabilities (CISA KEV) have no
     corresponding detection rule in a standard deployed Suricata ruleset?"
     → Run with --kev-gap to measure the detection gap across the full KEV catalogue.

Usage:
  python3 vuln_validator.py --cve CVE-2021-44228
  python3 vuln_validator.py --banner "Apache/2.4.49"
  python3 vuln_validator.py --cve CVE-2021-44228 --test-detection --report
  python3 vuln_validator.py --kev-gap --max-kev 100 --rules-file /var/lib/suricata/rules/suricata.rules
"""

import argparse
import sys
import os
from datetime import datetime

from modules.cve_lookup        import lookup_cve
from modules.banner_parser     import parse_banner
from modules.exploit_check     import check_exploitability
from modules.detection_tester  import run_detection_tests
from modules.gap_analyzer      import analyze_gaps
from modules.report_gen        import generate_report
from modules.kev_gap_analysis  import run_gap_analysis

BANNER = r"""
 __   ___   _ _    _ _  __   __   _    ___ ___   _ _____ ___  ___ 
 \ \ / / | | | |  | \ \/ /  \ \ / /  /_\ | |   |_ |   __|   \/ _ \
  \ V /| |_| | |__| |>  <    \ V /  / _ \| |__  | | |  | |) | |_| |
   \_/  \___/|____|_/_/\_\    \_/  /_/ \_|____|  |_|___||___/ \___/

  vuln-validator | CVE Validation & Detection Gap Analysis
  github.com/manikrishna-achanta
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="vuln-validator: Validate CVEs, check exploitability, test detection gaps",
        formatter_class=argparse.RawTextHelpFormatter
    )

    input_grp = parser.add_argument_group("Input (at least one required)")
    input_grp.add_argument("--cve",    help="CVE ID to validate (e.g. CVE-2021-44228)")
    input_grp.add_argument("--banner", help='Service banner to fingerprint (e.g. "Apache/2.4.49")')
    input_grp.add_argument("--target", help="Target IP/host for live detection tests (optional)")

    parser.add_argument("--test-detection", action="store_true",
                        help="Run IDS/SIEM signature tests against detection signatures")
    parser.add_argument("--report", action="store_true",
                        help="Generate HTML gap analysis report")
    parser.add_argument("-o", "--output", default="reports",
                        help="Output directory (default: reports/)")
    parser.add_argument("--offline", action="store_true",
                        help="Use cached CVE data only (no NVD API calls)")

    # ── KEV detection gap analysis (research mode) ───────────────────────────
    kev_grp = parser.add_argument_group(
        "KEV Detection Gap Analysis (research mode)",
        "Measures the fraction of CISA KEV entries with no Suricata rule — "
        "use this independently of --cve/--banner."
    )
    kev_grp.add_argument("--kev-gap", action="store_true",
                         help="Run KEV detection gap analysis across the full CISA KEV catalogue")
    kev_grp.add_argument("--rules-file", default=None,
                         help="Path to a Suricata .rules file (optional; tool will search system paths)")
    kev_grp.add_argument("--max-kev", type=int, default=0,
                         help="Limit KEV entries analysed (0 = all; use 20–100 for demos)")
    kev_grp.add_argument("--max-nvd", type=int, default=50,
                         help="Max NVD API lookups per run (default: 50; 0 = unlimited)")

    return parser.parse_args()


def main():
    print(BANNER)
    args = parse_args()

    if not args.cve and not args.banner and not args.kev_gap:
        print("[!] Provide at least --cve <CVE-ID>, --banner <string>, or --kev-gap")
        sys.exit(1)

    # KEV gap analysis on its own: skip the per-CVE report entirely
    if args.kev_gap and not args.cve and not args.banner:
        _run_kev_gap(args)
        return

    os.makedirs(args.output, exist_ok=True)
    timestamp  = datetime.now().strftime("%Y%m%d_%H%M%S")
    session_id = (args.cve or "banner").replace("-", "_") + f"_{timestamp}"
    session_dir = os.path.join(args.output, session_id)
    os.makedirs(session_dir, exist_ok=True)

    print(f"[*] Session : {session_dir}")
    print(f"[*] Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    results = {
        "session_id"   : session_id,
        "timestamp"    : timestamp,
        "cve_id"       : args.cve,
        "banner_input" : args.banner,
        "target"       : args.target,
        "cve_data"     : {},
        "banner_match" : {},
        "exploitability": {},
        "detection"    : [],
        "gap_analysis" : {},
    }

    # ── 1. CVE Lookup ────────────────────────────────────────────────────────
    if args.cve:
        print(f"[*] Looking up {args.cve} via NVD API...")
        results["cve_data"] = lookup_cve(args.cve, session_dir, offline=args.offline)

    # ── 2. Banner Parsing ────────────────────────────────────────────────────
    if args.banner:
        print(f"[*] Parsing banner: {args.banner}")
        results["banner_match"] = parse_banner(args.banner, session_dir)

    # ── 3. Exploitability Check ───────────────────────────────────────────────
    print("[*] Checking exploitability...")
    results["exploitability"] = check_exploitability(
        results["cve_data"], results["banner_match"]
    )

    # ── 4. Detection Testing ─────────────────────────────────────────────────
    if args.test_detection:
        print("[*] Running detection gap tests...")
        results["detection"] = run_detection_tests(
            results["cve_data"], results["banner_match"],
            args.target, session_dir
        )

    # ── 5. Gap Analysis (per-CVE) ────────────────────────────────────────────
    print("[*] Performing gap analysis...")
    results["gap_analysis"] = analyze_gaps(results)

    # ── 6. Console Summary ───────────────────────────────────────────────────
    _print_summary(results)

    # ── 7. Report ────────────────────────────────────────────────────────────
    if args.report:
        print("\n[*] Generating HTML report...")
        report_path = generate_report(results, session_dir)
        print(f"[+] Report: {report_path}")

    print(f"\n[+] Done. Output saved to: {session_dir}")

    # ── 8. KEV Detection Gap Analysis (research mode) ─────────────────────
    if args.kev_gap:
        _run_kev_gap(args)


def _run_kev_gap(args):
    print("\n" + "="*65)
    print("  CISA KEV DETECTION GAP ANALYSIS — RESEARCH MODE")
    print("="*65)
    print(f"  Analysing {args.max_kev or 'ALL'} KEV entries against Suricata rules.")
    print("  This measures the fraction of actively-exploited CVEs with no")
    print("  corresponding rule in the loaded ruleset.\n")
    run_gap_analysis(
        rules_file=args.rules_file,
        offline=args.offline,
        max_entries=args.max_kev,
        max_nvd_lookups=args.max_nvd,
        output_dir=os.path.join(args.output, "kev_gap"),
    )


def _print_summary(r):
    exp  = r["exploitability"]
    gaps = r["gap_analysis"]

    print("\n" + "═" * 60)
    print("  VULNERABILITY VALIDATION SUMMARY")
    print("═" * 60)

    if r["cve_id"]:
        cve = r["cve_data"]
        print(f"  CVE          : {r['cve_id']}")
        print(f"  Description  : {cve.get('description','N/A')[:80]}...")
        print(f"  CVSS Score   : {cve.get('cvss_score','N/A')}  ({cve.get('cvss_severity','N/A')})")
        print(f"  Vector       : {cve.get('cvss_vector','N/A')}")
        print(f"  Published    : {cve.get('published','N/A')}")
        print(f"  References   : {len(cve.get('references',[]))} link(s)")

    if r["banner_input"]:
        bm = r["banner_match"]
        print(f"  Banner       : {r['banner_input']}")
        print(f"  Matched CVEs : {', '.join(bm.get('matched_cves', [])) or 'None'}")
        print(f"  Product      : {bm.get('product','?')}  {bm.get('version','')}")

    print()
    print(f"  Exploit DB   : {'✔ PUBLIC EXPLOIT EXISTS' if exp.get('exploit_db') else '✘ Not in Exploit-DB'}")
    print(f"  Metasploit   : {'✔ MODULE EXISTS' if exp.get('metasploit') else '✘ No module found'}")
    print(f"  PoC GitHub   : {'✔ PoC FOUND' if exp.get('poc_github') else '✘ None found'}")
    kev = exp.get("cisa_kev")
    kev_text = ("⚠ IN CISA KEV LIST" if kev
                else "? Unknown (KEV download failed)" if kev is None
                else "✘ Not in KEV")
    print(f"  CISA KEV     : {kev_text}")
    risk = exp.get("risk_rating", "UNKNOWN")
    color = {"CRITICAL": "\033[91m", "HIGH": "\033[93m",
             "MEDIUM": "\033[33m",   "LOW": "\033[92m"}.get(risk, "")
    reset = "\033[0m"
    print(f"  Risk Rating  : {color}{risk}{reset}")

    print()
    print(f"  Detection Gaps Found : {gaps.get('total_gaps', 0)}")
    for g in gaps.get("gaps", []):
        print(f"    ⚠ [{g['severity']}] {g['description']}")

    score = gaps.get("detection_coverage_pct", 0)
    bar   = "█" * int(score / 5) + "░" * (20 - int(score / 5))
    print(f"\n  Detection Coverage : [{bar}] {score:.0f}%")
    print("═" * 60)


if __name__ == "__main__":
    main()

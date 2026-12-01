# vuln-validator

**A CVE exploitability validator and a measurement of the gap between actively-exploited vulnerabilities and deployed IDS detection.**

> **Research question.** CISA's Known Exploited Vulnerabilities (KEV) catalogue lists
> CVEs confirmed to be exploited in the wild. A standard Suricata/Snort community
> ruleset is what most organisations actually deploy. *What fraction of KEV
> vulnerabilities have no corresponding detection rule* — i.e. how large is the gap
> between "known exploited" and "detectable with off-the-shelf signatures"?

The tool has two modes. The per-CVE validator answers "is *this* CVE exploitable and
has it reached a ruleset?"; the **KEV gap analysis** (`--kev-gap`) answers the
research question at catalogue scale.

---

## Mode 1 — per-CVE exploitability validation

Given a CVE ID or a service banner, it enriches and scores:

- **NVD API v2** (`cve_lookup.py`) — CVSS v3.1/3.0/v2, CWE, CPE, references, with local caching
- **CISA KEV** (`exploit_check.py`) — is it on the actively-exploited list?
- **Exploit-DB / Metasploit / GitHub PoCs** (`exploit_check.py`) — public exploit availability
- **Composite risk score** weighting CVSS by the *count* of real exploitability signals

```bash
python3 vuln_validator.py --cve CVE-2021-44228
python3 vuln_validator.py --banner "Apache/2.4.49"
python3 vuln_validator.py --cve CVE-2021-44228 --test-detection --report
```

> **On the risk score.** The composite score (`cvss × 5 + 20 per exploit signal`) is
> a heuristic triage aid, **not** an empirically-calibrated model. It is deliberately
> transparent and simple; it is not presented as a research result. The research is
> in Mode 2.

---

## Mode 2 — CISA KEV detection-gap analysis (the contribution)

```bash
# Measure the gap across the whole KEV catalogue against a Suricata ruleset
python3 vuln_validator.py --kev-gap --rules-file /var/lib/suricata/rules/suricata.rules

# Bounded demo run (first 100 KEV entries, cap NVD calls)
python3 vuln_validator.py --kev-gap --max-kev 100 --max-nvd 100
```

What `kev_gap_analysis.py` does:

1. Downloads the full CISA KEV catalogue.
2. Loads a Suricata ruleset (passed via `--rules-file`, found in `/etc/suricata`, or
   fetched — see below) and indexes it by **CVE reference** and by **product keyword**.
   CVE references are recognised in all three forms used by Emerging Threats rules:
   `CVE-2021-44228` in the message, `reference:cve,2021-44228`, and
   `cve CVE_2021_44228` in the metadata.
3. For each KEV entry, enriches with NVD (CVSS, CPE) and classifies detection as:
   - **DIRECT** — a rule cites the CVE ID (exact)
   - **PRODUCT** — a rule's `affected_product` matches the KEV product (loose;
     vendor alone never counts)
   - **NONE** — no matching rule found
4. Reports two rates: the **exact detection rate** (DIRECT only, the headline figure)
   and an **upper bound** that also counts PRODUCT matches. Also: coverage by severity,
   the top undetected CVEs by CVSS, and how long each undetected CVE has been on the
   KEV list with no matching rule.

Output: a console report plus `results/kev_gap/kev_gap_analysis.json`.

### Checking the matcher (offline)

```bash
bash tests/run_kev_fixture.sh
```

A known-answer test: 5 KEV entries against 4 rules written in Emerging Threats syntax,
covering each CVE citation form, a product-only match, a vendor-only near-miss and a
commented-out rule. The correct result is **exact 40.0%, upper bound 60.0%**. The script
restores the KEV cache afterwards, so the fixture never leaks into a real run.

### Getting a ruleset

```bash
# Option A (recommended) — suricata-update downloads ET Open into one file
sudo apt install suricata && sudo suricata-update
python3 vuln_validator.py --kev-gap --rules-file /var/lib/suricata/rules/suricata.rules

# Option B — download the ET Open archive and merge its rule files into one
curl -sL https://rules.emergingthreats.net/open/suricata-6.0/emerging.rules.tar.gz \
  | tar -xz -C /tmp
cat /tmp/rules/*.rules > et_open.rules
python3 vuln_validator.py --kev-gap --rules-file et_open.rules

# Option C — point at any .rules file you already have
python3 vuln_validator.py --kev-gap --rules-file ./my.rules
```

If no ruleset is available the tool still runs and enumerates the KEV catalogue with
NVD enrichment; it just reports 0% detection and says why, so the run is never
silently meaningless.

### Why this matters for the research narrative
A measured KEV-to-detection gap is the empirical motivation for an ML-based IDS that
generalises to exploit traffic it has no signature for — which is the sister
[`federated-iot-ids`](../federated-iot-ids) project. The two connect: this tool
measures the hole; that one is a candidate way to fill it.

---

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

No API key is required for NVD, but unauthenticated calls are rate-limited
(~1 req/0.6 s, handled automatically). Responses are cached under
`gap_analysis_cache/` and `cve_cache/`.

---

## Repository layout

```
vuln-validator/
├── vuln_validator.py          # CLI — per-CVE validation + --kev-gap mode
├── tests/                     # offline known-answer test for the KEV matcher
└── modules/
    ├── cve_lookup.py          # NVD API v2 + CVSS/CWE/CPE parsing + cache
    ├── banner_parser.py       # service banner → product/version → candidate CVEs
    ├── exploit_check.py       # CISA KEV, Exploit-DB, Metasploit, GitHub PoC checks
    ├── kev_gap_analysis.py    # KEV ↔ Suricata rule gap measurement  ← contribution
    ├── detection_tester.py    # per-CVE signature test harness
    ├── gap_analyzer.py        # per-session gap summary
    └── report_gen.py          # HTML report
```

### Known limitations
- Product-keyword matching is a heuristic and can over- or under-count against a
  hand-audited ground truth, which is why it only feeds the upper bound. DIRECT
  (CVE-ID) matches are exact.
- A rule that cites a CVE is counted as covering it; whether the rule actually fires
  on real exploit traffic is a separate question this module does not test.
- No detection-gap figure has been measured yet. Report the ruleset, its date and
  the run date alongside any number this produces.
- The gap figure depends on which ruleset you load; report the ruleset + date
  alongside any number.
- NVD/KEV/exploit feeds change daily — results are a snapshot, and the JSON records
  the run so it can be dated.

---

## License
MIT — see `LICENSE`. For authorised vulnerability assessment only.

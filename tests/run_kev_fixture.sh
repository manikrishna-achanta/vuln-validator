#!/usr/bin/env bash
# Known-answer test for the KEV gap matcher (offline, no internet needed).
# 5 KEV entries vs 4 rules in Emerging Threats syntax. Correct answer:
#   CVE-2021-44228  exact   (cited only as reference:cve,2021-44228)
#   CVE-2022-22965  exact   (cited only as metadata "cve CVE_2022_22965")
#   CVE-2099-0001   product (affected_product Widget_Server, no CVE)
#   CVE-2099-0002   none    (only a Microsoft *Office* rule: vendor alone must not match)
#   CVE-2099-0003   none    (its only rule is commented out)
#   => exact 40.0%, upper bound 60.0%
# Run from the repository root:  bash tests/run_kev_fixture.sh
set -e
cd "$(dirname "$0")/.."
CACHE=gap_analysis_cache/kev_catalogue.json
mkdir -p gap_analysis_cache
[ -f "$CACHE" ] && mv "$CACHE" "$CACHE.bak"
# Always restore: the tool reuses a cached KEV list for 6 hours, so the
# 5-entry fixture must never be left behind for a real run to pick up.
trap 'rm -f "$CACHE"; [ -f "$CACHE.bak" ] && mv "$CACHE.bak" "$CACHE"; true' EXIT
cp tests/kev_fixture/kev_catalogue.json "$CACHE"
python3 vuln_validator.py --kev-gap --offline \
  --rules-file tests/kev_fixture/fixture.rules -o tests/fixture_output \
  | grep -E "Total KEV|Exact CVE|Product-level|No matching|Detection rate|Upper bound"

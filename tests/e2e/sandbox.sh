#!/bin/bash
# Verifies the ucostats Admin viewer and CSV export against the sandbox: run `vendor/bin/sandbox up` first.
set -euo pipefail

base="${SANDBOX_URL:-http://localhost:8080}/simplesaml"
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT
fetch() { curl -sS -b "$jar" -c "$jar" "$@"; }
fail() { echo "e2e: $1" >&2; exit 1; }

# 1. Log in as admin and reach the stats viewer
form_url=$(fetch -fL -o /dev/null -w '%{url_effective}' "$base/module.php/ucostats/stats")
page=$(fetch -fL "$form_url" --data-urlencode username=admin --data-urlencode password=admin)
grep -q '<h2>Usage statistics</h2>' <<< "$page" || fail "stats viewer did not render after admin login"

# 2. Verify Admin -> Configuration includes the ucostats link via hook_configpage
admin_cfg=$(fetch -fL "$base/module.php/admin/")
grep -q 'module.php/ucostats/stats' <<< "$admin_cfg" || fail "ucostats link missing from Admin -> Configuration"

# 3. Verify CSV export endpoint responds with valid headers
csv=$(fetch -fL "$base/module.php/ucostats/stats/export.csv?days=30")
head -n 1 <<< "$csv" | grep -q '^protocol,sp,sp_name,logins,unique_users' \
    || fail "CSV export missing expected header"

echo "e2e: ok"

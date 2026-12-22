#!/usr/bin/env bash
# Tests scripts/chart-bump.sh (dGvyZVta): appVersion follows the agent, the
# chart version gets its own minor bump, and nothing else in the file changes.
set -euo pipefail
cd "$(dirname "$0")/.."
script=scripts/chart-bump.sh
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
fails=0

check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; fails=$((fails + 1)); fi
}

chart() {
  cat >"${tmp}/Chart.yaml" <<YAML
apiVersion: v2
name: aegis-agent
description: Agent with version: 9.9.9 in text
type: application
version: $1
appVersion: "$2"
YAML
}

chart 0.10.0 0.3.4
out=$("${script}" "${tmp}/Chart.yaml" 0.4.0 2>/dev/null)
check "minor bump of the chart version" "chart_version=0.11.0
changed=true" "${out}"
check "appVersion follows the agent" 'appVersion: "0.4.0"' "$(grep '^appVersion' "${tmp}/Chart.yaml")"
check "version is not the agent version" 'version: 0.11.0' "$(grep '^version' "${tmp}/Chart.yaml")"
check "other fields untouched" 'description: Agent with version: 9.9.9 in text' "$(grep '^description' "${tmp}/Chart.yaml")"

out=$("${script}" "${tmp}/Chart.yaml" 0.4.0 2>/dev/null)
check "same appVersion again changes nothing" "chart_version=0.11.0
changed=false" "${out}"

chart 0.10.0 0.3.4
out=$("${script}" "${tmp}/Chart.yaml" 0.4.0-rc1 2>/dev/null)
check "pre-release is not bumped" "changed=false" "${out}"
check "pre-release leaves the file alone" 'appVersion: "0.3.4"' "$(grep '^appVersion' "${tmp}/Chart.yaml")"

chart 0.10.0 0.3.4
warn=$(CHART_TAGS=$'aegis-agent-0.11.0\nother' "${script}" "${tmp}/Chart.yaml" 0.4.0 2>&1 >/dev/null || true)
check "warns when the chart version already exists" "::warning::chart version 0.11.0 already exists in the charts repo; check it before merging" "${warn}"

chart 1.2.3 0.3.4
out=$("${script}" "${tmp}/Chart.yaml" 0.2.0 2>/dev/null)
check "the agent going backwards still bumps the chart forward" "chart_version=1.3.0
changed=true" "${out}"

chart not-a-version 0.3.4
if "${script}" "${tmp}/Chart.yaml" 0.4.0 >/dev/null 2>&1; then
  echo "FAIL  an unreadable chart version must fail"; fails=$((fails + 1))
else echo "ok    an unreadable chart version fails"; fi

[ "${fails}" -eq 0 ] && echo "All chart-bump tests passed." || { echo "${fails} failed"; exit 1; }

#!/usr/bin/env bash
# Bumps the aegis-agent chart for a new agent release (dGvyZVta).
#
#   chart-bump.sh <Chart.yaml> <agent version, without the v>
#
# - appVersion becomes the agent version (it is the only field the agent owns).
# - version, the chart's own, gets a MINOR bump computed from the file: the
#   chart changes at its own pace (values, templates), so it must never be
#   overwritten with the agent version, which can go backwards or collide.
# - Prints "chart_version=<new>" and "changed=true|false" for the caller.
# - With an already-published chart version, the caller is warned (see
#   CHART_TAGS: a newline list of existing tags/versions, optional).
set -euo pipefail

chart=${1:?usage: chart-bump.sh <Chart.yaml> <agent version>}
agent=${2:?usage: chart-bump.sh <Chart.yaml> <agent version>}

if ! printf '%s' "${agent}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "::warning::agent version '${agent}' is not a stable x.y.z, the chart is not bumped" >&2
  echo "changed=false"
  exit 0
fi

current_app=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\} *$/\1/p' "${chart}")
current=$(sed -n 's/^version: *\([0-9][0-9.]*\) *$/\1/p' "${chart}")
if [ -z "${current}" ] || ! printf '%s' "${current}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "::error::cannot read a x.y.z chart version from ${chart}" >&2
  exit 1
fi

if [ "${current_app}" = "${agent}" ]; then
  echo "chart already at appVersion ${agent}" >&2
  echo "chart_version=${current}"
  echo "changed=false"
  exit 0
fi

major=${current%%.*}
rest=${current#*.}
minor=${rest%%.*}
next="${major}.$((minor + 1)).0"

if [ -n "${CHART_TAGS:-}" ] && printf '%s\n' "${CHART_TAGS}" | grep -Eqx "(aegis-agent-?)?v?${next//./\\.}"; then
  echo "::warning::chart version ${next} already exists in the charts repo; check it before merging" >&2
fi

sed -i -E "s/^version: .*/version: ${next}/; s/^appVersion: .*/appVersion: \"${agent}\"/" "${chart}"
echo "chart_version=${next}"
echo "changed=true"

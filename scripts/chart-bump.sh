#!/usr/bin/env bash
# Bumps the aegis-agent chart for a new agent release (dGvyZVta).
#
#   chart-bump.sh <Chart.yaml> <agent version, without the v> [image digest]
#
# - appVersion becomes the agent version (it is the only field the agent owns).
# - version, the chart's own, gets a MINOR bump computed from the file: the
#   chart changes at its own pace (values, templates), so it must never be
#   overwritten with the agent version, which can go backwards or collide.
# - With a third argument (sha256:<64 hex>, the multi-arch index of the image
#   just published) image.digest in values.yaml, next to Chart.yaml, is set in
#   the same change, so the default image is always pinned to the appVersion.
# - Prints "chart_version=<new>" and "changed=true|false" for the caller.
# - With an already-published chart version, the caller is warned. CHART_OCI
#   (optional) is the chart's OCI ref, e.g.
#   oci://ghcr.io/oppervisiontech/charts/aegis-agent: the chart is published
#   only there (helm-publish.yml in dodo_helm_charts), never as a git tag, so
#   the check is "helm show chart --version" (fails = not published).
set -euo pipefail

chart=${1:?usage: chart-bump.sh <Chart.yaml> <agent version>}
agent=${2:?usage: chart-bump.sh <Chart.yaml> <agent version>}
digest=${3:-}
if [ -n "${digest}" ] && ! printf '%s' "${digest}" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
  echo "::error::image digest '${digest}' is not sha256: plus 64 lowercase hex" >&2
  exit 1
fi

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

if [ -n "${CHART_OCI:-}" ]; then
  if ! command -v helm >/dev/null 2>&1; then
    echo "::warning::helm not found; cannot check whether chart ${next} is already published at ${CHART_OCI}" >&2
  elif helm show chart "${CHART_OCI}" --version "${next}" >/dev/null 2>&1; then
    echo "::warning::chart version ${next} is already published at ${CHART_OCI}; helm-publish skips it, bump the chart version before merging" >&2
  fi
fi

sed -i -E "s/^version: .*/version: ${next}/; s/^appVersion: .*/appVersion: \"${agent}\"/" "${chart}"
if [ -n "${digest}" ]; then
  values="$(dirname "${chart}")/values.yaml"
  # image.digest is the only key indented by exactly two spaces named digest
  # (stateInit.image.digest has four).
  if [ "$(grep -c '^  digest: ' "${values}")" != 1 ]; then
    echo "::error::expected exactly one '  digest:' line in ${values}" >&2
    exit 1
  fi
  sed -i -E "s|^  digest: .*|  digest: \"${digest}\"|" "${values}"
fi
echo "chart_version=${next}"
echo "changed=true"

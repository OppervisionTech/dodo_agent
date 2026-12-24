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

# image.digest in values.yaml follows the bump (rBJ7TMo3). stateInit.image.digest
# (four spaces) must stay as it is.
values() {
  cat >"${tmp}/values.yaml" <<YAML
image:
  repository: ghcr.io/oppervisiontech/aegis-agent
  tag: ""
  digest: ""
stateInit:
  image:
    digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
YAML
}
d=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
chart 0.10.0 0.3.4
values
"${script}" "${tmp}/Chart.yaml" 0.4.0 "${d}" >/dev/null 2>&1
check "digest is written to image.digest" "  digest: \"${d}\"" "$(grep '^  digest:' "${tmp}/values.yaml")"
check "stateInit digest is untouched" '    digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"' "$(grep '^    digest:' "${tmp}/values.yaml")"
chart 0.10.0 0.3.4
values
if "${script}" "${tmp}/Chart.yaml" 0.4.0 "latest" >/dev/null 2>&1; then rc=0; else rc=$?; fi
check "a digest that is not sha256 plus 64 hex fails" "1" "${rc}"
check "and changes nothing" 'appVersion: "0.3.4"' "$(grep '^appVersion' "${tmp}/Chart.yaml")"
chart 0.10.0 0.3.4
values
"${script}" "${tmp}/Chart.yaml" 0.4.0 >/dev/null 2>&1
check "without a digest the values file is left alone" '  digest: ""' "$(grep '^  digest:' "${tmp}/values.yaml")"

# Fake helm: "show chart <ref> --version <v>" succeeds only for the versions in
# FAKE_PUBLISHED, like the real one against GHCR; every call is logged.
mkdir -p "${tmp}/bin"
cat >"${tmp}/bin/helm" <<'SH'
#!/usr/bin/env bash
echo "$*" >>"${FAKE_HELM_LOG}"
[ "$1 $2" = "show chart" ] && [ "$4" = "--version" ] || exit 2
printf '%s\n' ${FAKE_PUBLISHED:-} | grep -qx "$5"
SH
chmod +x "${tmp}/bin/helm"
oci=oci://ghcr.io/oppervisiontech/charts/aegis-agent
export FAKE_HELM_LOG="${tmp}/helm.log"

chart 0.10.0 0.3.4
warn=$(PATH="${tmp}/bin:${PATH}" FAKE_PUBLISHED="0.10.0 0.11.0" CHART_OCI="${oci}" "${script}" "${tmp}/Chart.yaml" 0.4.0 2>&1 >/dev/null || true)
check "warns when the chart version is already published in the OCI registry" "::warning::chart version 0.11.0 is already published at ${oci}; helm-publish skips it, bump the chart version before merging" "${warn}"
check "asks helm for the computed version at the OCI ref" "show chart ${oci} --version 0.11.0" "$(tail -n 1 "${FAKE_HELM_LOG}")"

chart 0.10.0 0.3.4
warn=$(PATH="${tmp}/bin:${PATH}" FAKE_PUBLISHED="0.10.0" CHART_OCI="${oci}" "${script}" "${tmp}/Chart.yaml" 0.4.0 2>&1 >/dev/null || true)
check "no warning when the computed version is not published" "" "${warn}"

chart 0.10.0 0.3.4
rm -f "${FAKE_HELM_LOG}"
"${script}" "${tmp}/Chart.yaml" 0.4.0 >/dev/null 2>&1
check "without CHART_OCI helm is not called" "no" "$([ -e "${FAKE_HELM_LOG}" ] && echo yes || echo no)"

# Only bash, sed and grep on PATH: no helm.
mkdir -p "${tmp}/nohelm"
for t in bash sed grep; do ln -s "$(command -v "${t}")" "${tmp}/nohelm/${t}"; done
chart 0.10.0 0.3.4
warn=$(PATH="${tmp}/nohelm" CHART_OCI="${oci}" "${script}" "${tmp}/Chart.yaml" 0.4.0 2>&1 >/dev/null || true)
check "warns when helm is missing instead of passing silently" "::warning::helm not found; cannot check whether chart 0.11.0 is already published at ${oci}" "${warn}"

chart 1.2.3 0.3.4
out=$("${script}" "${tmp}/Chart.yaml" 0.2.0 2>/dev/null)
check "the agent going backwards still bumps the chart forward" "chart_version=1.3.0
changed=true" "${out}"

chart not-a-version 0.3.4
if "${script}" "${tmp}/Chart.yaml" 0.4.0 >/dev/null 2>&1; then
  echo "FAIL  an unreadable chart version must fail"; fails=$((fails + 1))
else echo "ok    an unreadable chart version fails"; fi

[ "${fails}" -eq 0 ] && echo "All chart-bump tests passed." || { echo "${fails} failed"; exit 1; }

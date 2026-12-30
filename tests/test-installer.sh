#!/usr/bin/env bash
# Contract tests for the public installer (get.sh). Sources it without running
# main, then checks argument parsing, input validation and checksum handling.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../get.sh
source "$repo/get.sh" </dev/null

fail() { echo "FAIL: $*" >&2; exit 1; }

# Both "--flag value" and "--flag=value" forms parse.
parse_args --mode server --version=v1.2.3 --endpoint=grpc.example.test:443 \
  --enrollment-endpoint https://api.example.test/v1/enroll --non-interactive
validate_inputs
[[ "$DODO_MODE" == server && "$DODO_VERSION" == v1.2.3 ]] || fail 'flags not parsed'
[[ "$DODO_ENDPOINT" == grpc.example.test:443 ]] || fail 'endpoint not parsed'
[[ "$DODO_ENROLLMENT_ENDPOINT" == https://api.example.test/v1/enroll ]] || fail 'enrollment endpoint not parsed'
[[ "$DODO_NON_INTERACTIVE" == true ]] || fail '--non-interactive not parsed'

# Rejections run in subshells: error() exits.
(parse_args --unknown=value) >/dev/null 2>&1 && fail 'unknown flag accepted'
(parse_args --endpoint) >/dev/null 2>&1 && fail 'missing value accepted'
(parse_args --endpoint --non-interactive) >/dev/null 2>&1 && fail 'flag taken as a value'
(DODO_ENROLLMENT_ENDPOINT=http://example.test/v1/enroll; validate_inputs) >/dev/null 2>&1 \
  && fail 'plaintext enrollment accepted'
(DODO_MODE=desktop; validate_inputs) >/dev/null 2>&1 && fail 'unknown mode accepted'
(DODO_ENDPOINT='grpc.example.test'; validate_inputs) >/dev/null 2>&1 && fail 'endpoint without port accepted'
(parse_args --help) | grep -q -- "--mode server|k8s|dev" || fail "--help does not print usage"

# HU-agent-producao (AC2, AC3, SAC2): production is the only default; staging
# is opt-in through its gRPC endpoint; any other endpoint needs both values.
prod_grpc=ingest.dodo.oppervision.com.br:443
prod_enroll=https://api.dodo.oppervision.com.br/v1/enroll
[[ "$DEFAULT_GRPC_ENDPOINT" == "$prod_grpc" ]] || fail 'default gRPC endpoint is not production'
[[ "$DEFAULT_ENROLLMENT_ENDPOINT" == "$prod_enroll" ]] || fail 'default enrollment endpoint is not production'
# Prompt defaults use the constant, never a literal host.
grep -nE 'prompt_if_empty DODO_ENDPOINT .*"[a-z]' "$repo/get.sh" | grep -v DEFAULT_GRPC_ENDPOINT \
  && fail 'a gRPC endpoint prompt has a literal default'
derived=$(DODO_ENDPOINT=$prod_grpc DODO_ENROLLMENT_ENDPOINT='' DODO_NON_INTERACTIVE=true
  derive_enrollment_endpoint; printf '%s' "$DODO_ENROLLMENT_ENDPOINT")
[[ "$derived" == "$prod_enroll" ]] || fail 'production pair not derived'
derived=$(DODO_ENDPOINT=grpc.dodo-stg.oppervision.com.br:443 DODO_ENROLLMENT_ENDPOINT='' DODO_NON_INTERACTIVE=true
  derive_enrollment_endpoint; printf '%s' "$DODO_ENROLLMENT_ENDPOINT")
[[ "$derived" == https://api.dodo-stg.oppervision.com.br/v1/enroll ]] || fail 'staging pair not derived'
(DODO_ENDPOINT=grpc.example.test:443 DODO_ENROLLMENT_ENDPOINT='' DODO_NON_INTERACTIVE=true
  derive_enrollment_endpoint) >/dev/null 2>&1 && fail 'custom endpoint derived an enrollment endpoint'
[[ "$(DODO_ENDPOINT=$prod_grpc DODO_ENROLLMENT_ENDPOINT=$prod_enroll target_environment)" == production ]] \
  || fail 'production pair not labelled production'
[[ "$(DODO_ENDPOINT=grpc.dodo-stg.oppervision.com.br:443 \
  DODO_ENROLLMENT_ENDPOINT=https://api.dodo-stg.oppervision.com.br/v1/enroll target_environment)" == staging ]] \
  || fail 'staging pair not labelled staging'
[[ "$(DODO_ENDPOINT=$prod_grpc DODO_ENROLLMENT_ENDPOINT=https://api.example.test/v1/enroll target_environment)" == staging ]] \
  || fail 'mixed pair labelled production'
(DODO_ENDPOINT=$prod_grpc DODO_ENROLLMENT_ENDPOINT=$prod_enroll warn_if_not_production) 2>&1 | grep -q . \
  && fail 'production install printed the staging warning'
(DODO_ENDPOINT=grpc.dodo-stg.oppervision.com.br:443 \
  DODO_ENROLLMENT_ENDPOINT=https://api.dodo-stg.oppervision.com.br/v1/enroll warn_if_not_production) 2>&1 \
  | grep -q 'NOT production' || fail 'staging install did not warn'
# k8s mode hands Helm the pair and the matching environment label.
helm_call() {
  helm() { printf '%s\n' "$@"; }
  info() { :; }; ok() { :; }
  DODO_NAMESPACE=dodo DODO_VERSION=latest DODO_TLS_SECRET='' _helm_deploy
}
args=$(DODO_ENDPOINT=$prod_grpc DODO_ENROLLMENT_ENDPOINT=$prod_enroll helm_call)
grep -qx "agent.ingestorEndpoint=$prod_grpc" <<<"$args" || fail 'helm: production gRPC endpoint missing'
grep -qx "enrollment.endpoint=$prod_enroll" <<<"$args" || fail 'helm: production enrollment endpoint missing'
grep -qx 'agent.labels.environment=production' <<<"$args" || fail 'helm: production label missing'
args=$(DODO_ENDPOINT=grpc.dodo-stg.oppervision.com.br:443 \
  DODO_ENROLLMENT_ENDPOINT=https://api.dodo-stg.oppervision.com.br/v1/enroll helm_call)
grep -qx 'agent.labels.environment=staging' <<<"$args" || fail 'helm: staging install labelled production'

# Checksum is fail-closed and reads only the hash from the .sha256 file.
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
printf 'synthetic release archive\n' > "$fixture/download.tar.gz"
sha256sum "$fixture/download.tar.gz" | sed 's#  .*#  aegis-agent-linux-amd64.tar.gz#' > "$fixture/check.sha256"
verify_checksum "$fixture/download.tar.gz" "$fixture/check.sha256"
printf corrupt >> "$fixture/download.tar.gz"
(verify_checksum "$fixture/download.tar.gz" "$fixture/check.sha256") >/dev/null 2>&1 && fail 'corrupt archive accepted'
printf 'not-a-hash  x\n' > "$fixture/bad.sha256"
(verify_checksum "$fixture/download.tar.gz" "$fixture/bad.sha256") >/dev/null 2>&1 && fail 'malformed checksum accepted'

# Re-install with a different API key moves the old identity aside.
data="$fixture/data"; mkdir -p "$data/certs" "$data/buffer"
echo old-id > "$data/agent_id"; echo cert > "$data/certs/agent.pem"
printf 'DODO_API_KEY=dodo_aaaa\n' > "$fixture/agent.env"
[[ -z "$(DODO_API_KEY=dodo_aaaa _reset_identity_on_key_change "$fixture/agent.env" "$data")" ]] \
  || fail 'same key rotated the identity'
[[ -f "$data/agent_id" ]] || fail 'same key removed agent_id'
moved="$(DODO_API_KEY=dodo_bbbb _reset_identity_on_key_change "$fixture/agent.env" "$data")"
[[ -n "$moved" && -f "$moved/agent_id" && -f "$moved/certs/agent.pem" ]] || fail 'old identity not moved aside'
[[ ! -e "$data/agent_id" && -d "$data/certs" && ! -e "$data/certs/agent.pem" ]] || fail 'fresh identity not prepared'
[[ -z "$(DODO_API_KEY=dodo_bbbb _reset_identity_on_key_change "$fixture/missing.env" "$data")" ]] \
  || fail 'first install rotated the identity'
[[ "$(stat -c %a "$moved")" == 700 ]] || fail 'backup dir not 0700'
# A symlinked identity entry (planted by the service user) is refused.
ln -s /etc "$data/agent_id"
(DODO_API_KEY=dodo_cccc _reset_identity_on_key_change "$fixture/agent.env" "$data") >/dev/null 2>&1 \
  && fail 'symlinked agent_id was moved'
[[ -L "$data/agent_id" ]] || fail 'symlink was touched'

# yQbqrJcW: the air-gapped hint must not suggest --reuse-values, which renders
# with only the old release's values and breaks on the keys a newer chart adds.
hint=$(
  kubectl() { :; }
  sleep() { :; }
  DODO_NAMESPACE=dodo DODO_TLS_SECRET=
  verify_k8s 2>/dev/null
)
grep -q -- '--reset-then-reuse-values --set tls.secretName=aegis-tls' <<<"$hint" \
  || fail 'the helm upgrade hint does not use --reset-then-reuse-values'
if grep -Eq -- '(^|[[:space:]])--reuse-values' <<<"$hint"; then
  fail 'the helm upgrade hint still suggests --reuse-values'
fi
grep -q 'Helm 3.14' <<<"$hint" || fail 'the hint does not say which Helm it needs'

echo INSTALLER_CONTRACT_OK

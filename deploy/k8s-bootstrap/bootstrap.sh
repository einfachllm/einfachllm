#!/usr/bin/env bash
# k8s-bootstrap: stand up a local k3d (K3s) cluster with ingress-nginx,
# cert-manager, in-cluster data services (Postgres 16, Redis 7, MinIO, alert
# webhook receiver), build & import the einfachllm image, install the Helm
# chart with Ingress + TLS, and run smoke tests.
#
# Usage (from the repo root):
#   bash deploy/k8s-bootstrap/bootstrap.sh
#
# Env overrides:
#   CLUSTER_NAME        k3d cluster name                  (default: einfachllm)
#   HOST                ingress host + cert CN            (default: einfachllm.local)
#   HTTP_PORT           host port mapped to ingress :80   (default: 80)
#   HTTPS_PORT          host port mapped to ingress :443  (default: 443)
#   IMAGE_REPO          image repository                  (default: einfachllm)
#   IMAGE_TAG           tag for the built image           (default: dev)
#   SKIP_BUILD          set to 1 to skip docker build     (default: 0)
#   MASTER_KEY          admin API master key              (default: reused/random)
#   MISTRAL_API_KEY     Mistral API key                   (default: unused)
#   OPENAI_API_KEY      OpenAI API key                    (default: unused)
#   SSO_CLIENT_SECRET   OIDC client secret                (default: bootstrap-local-dev)
#   K3S_IMAGE           optional explicit k3s image tag   (default: k3d default)

set -euo pipefail

# --- helpers (defined before any call site) ----------------------------------
log()  { printf '\033[1;32m[k8s-bootstrap]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[k8s-bootstrap:warn]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[k8s-bootstrap:ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

START_TS=$(date +%s)
elapsed() { local s; s=$(date +%s); printf '%dm%02ds' $(( (s-START_TS)/60 )) $(( (s-START_TS)%60 )); }
section() { log "── $* ── ($(elapsed))"; }

PF_PID=""
TMP_FILES=()
cleanup() {
  if [ -n "${PF_PID}" ]; then
    kill "${PF_PID}" 2>/dev/null || true
  fi
  if [ "${#TMP_FILES[@]}" -gt 0 ]; then
    rm -f "${TMP_FILES[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

make_temp() {
  local f
  f="$(mktemp)"
  chmod 600 "${f}"
  TMP_FILES+=("${f}")
  printf '%s' "${f}"
}

# Download `url` to `dest` and refuse it unless its SHA-256 matches `sha256`.
# Every tool this script installs is fetched this way: an unverified binary is
# run as root (`install_bin` moves it into /usr/local/bin), so a compromised
# mirror or a truncated download must fail here, not at execution time.
fetch_verified() {
  local url="$1" dest="$2" sha256="$3" name="$4"
  [ -n "${sha256}" ] || die "no pinned SHA-256 for ${name}; refusing to install an unverified binary"
  curl -fsSL "${url}" -o "${dest}" || die "download failed: ${url}"
  local actual
  actual="$(sha256_of "${dest}")"
  [ "${actual}" = "${sha256}" ] \
    || die "SHA-256 mismatch for ${name}: want ${sha256}, got ${actual} (refusing to install)"
  log "verified ${name} sha256 ${actual}"
}

# The SHA-256 of a file, whatever checksum tool this host has.
sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "no sha256sum/shasum found (required to verify downloaded binaries)"
  fi
}

# Create/update a Secret from `KEY=VALUE` pairs, with the values travelling
# over stdin as a manifest instead of as `--from-literal=...` command-line
# arguments: every local user can read another process's argv from /proc, and
# these are database and master-key secrets. Idempotent (`kubectl apply`).
apply_secret() {
  local name="$1"
  shift
  {
    printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n  namespace: einfachllm\ntype: Opaque\ndata:\n' "${name}"
    local pair key value
    for pair in "$@"; do
      key="${pair%%=*}"
      value="${pair#*=}"
      printf '  %s: %s\n' "${key}" "$(printf '%s' "${value}" | base64 | tr -d '\n')"
    done
  } | kubectl apply -f - >/dev/null
}

install_bin() {
  local src="$1" name="$2"
  chmod +x "${src}"
  if [ -w /usr/local/bin ]; then
    mv "${src}" "/usr/local/bin/${name}"
  else
    mkdir -p "${HOME}/.local/bin"
    mv "${src}" "${HOME}/.local/bin/${name}"
    case ":${PATH}:" in
      *":${HOME}/.local/bin:"*) ;;
      *) export PATH="${HOME}/.local/bin:${PATH}" ;;
    esac
  fi
}

# --- resolve paths & options -------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CHART_DIR="${REPO_ROOT}/deploy/helm/einfachllm"
STACK_DIR="${SCRIPT_DIR}/stack"

CLUSTER_NAME="${CLUSTER_NAME:-einfachllm}"
HOST="${HOST:-einfachllm.local}"
HTTP_PORT="${HTTP_PORT:-80}"
HTTPS_PORT="${HTTPS_PORT:-443}"
IMAGE_REPO="${IMAGE_REPO:-einfachllm}"
IMAGE_TAG="${IMAGE_TAG:-dev}"
SKIP_BUILD="${SKIP_BUILD:-0}"
FULL_IMAGE="${IMAGE_REPO}:${IMAGE_TAG}"
K3S_IMAGE="${K3S_IMAGE:-}"

MISTRAL_API_KEY="${MISTRAL_API_KEY:-unused}"
OPENAI_API_KEY="${OPENAI_API_KEY:-unused}"
SSO_CLIENT_SECRET="${SSO_CLIENT_SECRET:-bootstrap-local-dev}"

# Pinned versions (bump deliberately, not implicitly).
K3D_VERSION="v5.7.1"
HELM_VERSION="v3.16.4"
# Pinned like the rest, and not overridable from the environment: the
# checksum below only verifies the version it was taken from, so any other
# version would fail as a "SHA-256 mismatch" that reads like a tampered mirror.
KUBECTL_VERSION="v1.31.5"
INGRESS_NGINX_VERSION="4.11.3"
CERT_MANAGER_VERSION="v1.16.0"

# Pinned SHA-256 of the binaries above, per architecture. Publishing the
# version without the digest would let a swapped mirror serve any bytes;
# a bump has to touch both lines. Values are the vendors' own published sums:
# kubectl from dl.k8s.io/release/<ver>/bin/linux/<arch>/kubectl.sha256, helm
# from get.helm.sh/helm-<ver>-linux-<arch>.tar.gz.sha256sum, k3d from its
# release `checksums.txt`.
# `case` rather than an associative array: macOS still ships bash 3.2, and a
# tool that installs binaries must not need bash 4 to start.
pinned_sha256() {
  local tool="$1" arch="$2"
  case "${tool}:${arch}" in
    kubectl:amd64) printf '%s' "fbecbfd375b3686002c2e81d51c390172f5ffba3d6b47920d55342cb03f557af" ;;
    kubectl:arm64) printf '%s' "697c8b4239f9e53cba46296e114bcc02c726b5c7a45e1c464804aad56e5c7a86" ;;
    helm:amd64) printf '%s' "fc307327959aa38ed8f9f7e66d45492bb022a66c3e5da6063958254b9767d179" ;;
    helm:arm64) printf '%s' "d3f8f15b3d9ec8c8678fbf3280c3e5902efabe5912e2f9fcf29107efbc8ead69" ;;
    k3d:amd64) printf '%s' "24441b1ed9796f519e3fdaa9f076df1a92fd7b38c90d68717b1cdd0915ba6673" ;;
    k3d:arm64) printf '%s' "12320bd26fbce2e9314934a6be688274ca9f138227a5f5fb6830538ab4f8b567" ;;
    *) printf '%s' "" ;;
  esac
}

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: ${ARCH}" ;;
esac

# --- 0. preflight ------------------------------------------------------------
section "Preflight"
[ -d "${CHART_DIR}" ] || die "chart dir not found: ${CHART_DIR}"
[ -f "${STACK_DIR}/data-services.yaml" ] || die "missing ${STACK_DIR}/data-services.yaml"
[ -f "${STACK_DIR}/alert-receiver.yaml" ] || die "missing ${STACK_DIR}/alert-receiver.yaml"
[ -f "${STACK_DIR}/config.yaml" ] || die "missing ${STACK_DIR}/config.yaml"
command -v docker >/dev/null || die "docker not found (required for k3d + image build)"
docker info >/dev/null 2>&1 || die "docker daemon is not running"
command -v curl >/dev/null || die "curl not found (required for tooling install + smoke tests)"
command -v openssl >/dev/null || die "openssl not found (required to generate secrets)"

# --- 1. tooling --------------------------------------------------------------
section "Tooling (kubectl / helm / k3d)"
if ! command -v kubectl >/dev/null; then
  warn "installing kubectl ${KUBECTL_VERSION}"
  TMP_KUBECTL="$(make_temp)"
  fetch_verified \
    "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl" \
    "${TMP_KUBECTL}" "$(pinned_sha256 kubectl "${ARCH}")" "kubectl ${KUBECTL_VERSION} (${ARCH})"
  install_bin "${TMP_KUBECTL}" kubectl
fi
if ! command -v helm >/dev/null; then
  warn "installing helm ${HELM_VERSION}"
  TMP_HELM_TGZ="$(make_temp)"
  TMP_HELM_DIR="$(mktemp -d)"
  fetch_verified \
    "https://get.helm.sh/helm-${HELM_VERSION}-linux-${ARCH}.tar.gz" \
    "${TMP_HELM_TGZ}" "$(pinned_sha256 helm "${ARCH}")" "helm ${HELM_VERSION} (${ARCH})"
  tar -xzf "${TMP_HELM_TGZ}" -C "${TMP_HELM_DIR}"
  install_bin "${TMP_HELM_DIR}/linux-${ARCH}/helm" helm
  rm -rf "${TMP_HELM_DIR}"
fi
if ! command -v k3d >/dev/null; then
  warn "installing k3d ${K3D_VERSION}"
  TMP_K3D="$(make_temp)"
  fetch_verified \
    "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/k3d-linux-${ARCH}" \
    "${TMP_K3D}" "$(pinned_sha256 k3d "${ARCH}")" "k3d ${K3D_VERSION} (${ARCH})"
  install_bin "${TMP_K3D}" k3d
fi
log "kubectl: $(kubectl version --client 2>/dev/null | head -1)"
log "helm:    $(helm version --short)"
log "k3d:     $(k3d version | head -1)"

# --- 2. cluster --------------------------------------------------------------
section "k3d cluster: ${CLUSTER_NAME}"
if k3d cluster list --no-headers 2>/dev/null | awk '{print $1}' | grep -qx "${CLUSTER_NAME}"; then
  warn "cluster '${CLUSTER_NAME}' already exists — reusing"
else
  K3S_ARGS=()
  [ -n "${K3S_IMAGE}" ] && K3S_ARGS+=(--image "${K3S_IMAGE}")
  k3d cluster create "${CLUSTER_NAME}" \
    --agents 1 \
    --api-port 6443 \
    -p "${HTTP_PORT}:80@loadbalancer" \
    -p "${HTTPS_PORT}:443@loadbalancer" \
    --k3s-arg "--disable=traefik@server:0" \
    "${K3S_ARGS[@]}"
fi

KUBECONFIG_FILE="$(make_temp)"
if ! k3d kubeconfig get "${CLUSTER_NAME}" > "${KUBECONFIG_FILE}" 2>/dev/null || [ ! -s "${KUBECONFIG_FILE}" ]; then
  docker cp "k3d-${CLUSTER_NAME}-server-0:/output/kubeconfig.yaml" "${KUBECONFIG_FILE}" 2>/dev/null \
    || die "cannot read kubeconfig for cluster ${CLUSTER_NAME}"
  sed -i -E "s#^server: https?://.*#server: https://127.0.0.1:6443#" "${KUBECONFIG_FILE}"
fi
export KUBECONFIG="${KUBECONFIG_FILE}"
kubectl cluster-info >/dev/null || die "cannot reach cluster ${CLUSTER_NAME}"
log "cluster is up: $(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}')"

# --- 3. ingress-nginx --------------------------------------------------------
section "ingress-nginx ${INGRESS_NGINX_VERSION}"
# If an older cluster was reused with traefik still present, remove it so
# ingress-nginx can bind ports 80/443 cleanly.
if kubectl -n kube-system get deployment traefik >/dev/null 2>&1; then
  log "removing traefik from reused cluster to free ports 80/443"
  kubectl delete ds -n kube-system -l svccontroller.k3s.cattle.io/svcname=traefik --ignore-not-found --wait=true 2>/dev/null || true
  kubectl delete deploy -n kube-system traefik --ignore-not-found --wait=true 2>/dev/null || true
  kubectl delete svc -n kube-system traefik --ignore-not-found --wait=true 2>/dev/null || true
fi
if ! kubectl -n ingress-nginx get deployment ingress-nginx-controller >/dev/null 2>&1; then
  helm repo add ingress-nginx https://kubernetes.github.io/ingress-nginx 2>/dev/null || true
  helm repo update ingress-nginx >/dev/null 2>&1 || helm repo update >/dev/null 2>&1 || true
  helm upgrade --install ingress-nginx ingress-nginx/ingress-nginx \
    -n ingress-nginx --create-namespace \
    --version "${INGRESS_NGINX_VERSION}" \
    --wait --timeout 5m
fi
kubectl -n ingress-nginx rollout status deploy/ingress-nginx-controller --timeout 3m

# Self-heal empty admission webhook CA bundle if k3s/k3d hit a timing race.
WEBHOOK_CA="$(kubectl get validatingwebhookconfiguration ingress-nginx-admission -o jsonpath='{.webhooks[0].clientConfig.caBundle}' 2>/dev/null || true)"
if [ -z "${WEBHOOK_CA}" ]; then
  SECRET_CA="$(kubectl -n ingress-nginx get secret ingress-nginx-admission -o jsonpath='{.data.ca}' 2>/dev/null || true)"
  if [ -n "${SECRET_CA}" ]; then
    log "patching ingress-nginx admission webhook CA bundle"
    kubectl patch validatingwebhookconfiguration ingress-nginx-admission \
      -p "{\"webhooks\":[{\"name\":\"validate.nginx.ingress.kubernetes.io\",\"clientConfig\":{\"caBundle\":\"${SECRET_CA}\"}}]}" \
      >/dev/null 2>&1 || true
  fi
fi

# --- 4. cert-manager ---------------------------------------------------------
section "cert-manager ${CERT_MANAGER_VERSION}"
if ! kubectl -n cert-manager get deployment cert-manager >/dev/null 2>&1; then
  helm repo add jetstack https://charts.jetstack.io 2>/dev/null || true
  helm repo update jetstack >/dev/null 2>&1 || helm repo update >/dev/null 2>&1 || true
  helm upgrade --install cert-manager jetstack/cert-manager \
    -n cert-manager --create-namespace \
    --version "${CERT_MANAGER_VERSION}" \
    --set crds.enabled=true \
    --wait --timeout 5m
fi
kubectl -n cert-manager rollout status deploy/cert-manager --timeout 3m
kubectl -n cert-manager rollout status deploy/cert-manager-webhook --timeout 3m

# --- 5. image ----------------------------------------------------------------
if [ "${SKIP_BUILD}" != "1" ]; then
  section "docker build ${FULL_IMAGE}"
  docker build -f "${REPO_ROOT}/docker/Dockerfile" -t "${FULL_IMAGE}" "${REPO_ROOT}"
else
  log "SKIP_BUILD=1 — using existing ${FULL_IMAGE}"
  docker image inspect "${FULL_IMAGE}" >/dev/null || die "image ${FULL_IMAGE} not present locally"
fi

section "k3d image import ${FULL_IMAGE}"
k3d image import "${FULL_IMAGE}" -c "${CLUSTER_NAME}"

# --- 6. namespace + TLS certificate ------------------------------------------
section "cert-manager self-signed CA + certificate for ${HOST}"
kubectl create namespace einfachllm --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: bootstrap-selfsigned
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: einfachllm-tls
  namespace: einfachllm
spec:
  secretName: einfachllm-tls
  issuerRef:
    name: bootstrap-selfsigned
    kind: ClusterIssuer
    group: cert-manager.io
  commonName: ${HOST}
  dnsNames:
    - ${HOST}
EOF

log "waiting for certificate einfachllm-tls to be Ready (up to 2 min)"
CERT_READY=0
for _ in $(seq 1 24); do
  if kubectl -n einfachllm get certificate einfachllm-tls \
      -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null | grep -q True; then
    CERT_READY=1
    break
  fi
  sleep 5
done
[ "${CERT_READY}" = "1" ] || die "cert-manager did not issue the certificate in time"
kubectl -n einfachllm get certificate einfachllm-tls

# --- 7. in-cluster data services + alert receiver ----------------------------
section "In-cluster stack (Postgres, Redis, MinIO, alert receiver)"

# Reuse existing Secret values on re-runs so Postgres/Redis/MinIO credentials
# stay consistent with existing PVCs.
if kubectl -n einfachllm get secret einfachllm-postgres >/dev/null 2>&1; then
  PG_PASSWORD="$(kubectl -n einfachllm get secret einfachllm-postgres -o jsonpath='{.data.POSTGRES_PASSWORD}' | base64 -d)"
  log "reusing existing secret einfachllm-postgres"
else
  PG_PASSWORD="$(openssl rand -hex 16)"
  apply_secret einfachllm-postgres "POSTGRES_PASSWORD=${PG_PASSWORD}"
fi

if kubectl -n einfachllm get secret einfachllm-redis >/dev/null 2>&1; then
  REDIS_PASSWORD="$(kubectl -n einfachllm get secret einfachllm-redis -o jsonpath='{.data.REDIS_PASSWORD}' | base64 -d)"
  log "reusing existing secret einfachllm-redis"
else
  REDIS_PASSWORD="$(openssl rand -hex 16)"
  apply_secret einfachllm-redis "REDIS_PASSWORD=${REDIS_PASSWORD}"
fi

if kubectl -n einfachllm get secret einfachllm-minio >/dev/null 2>&1; then
  S3_ACCESS_KEY="$(kubectl -n einfachllm get secret einfachllm-minio -o jsonpath='{.data.MINIO_ROOT_USER}' | base64 -d)"
  S3_SECRET_KEY="$(kubectl -n einfachllm get secret einfachllm-minio -o jsonpath='{.data.MINIO_ROOT_PASSWORD}' | base64 -d)"
  log "reusing existing secret einfachllm-minio"
else
  S3_ACCESS_KEY="einfachllm"
  S3_SECRET_KEY="$(openssl rand -hex 16)"
  apply_secret einfachllm-minio \
    "MINIO_ROOT_USER=${S3_ACCESS_KEY}" \
    "MINIO_ROOT_PASSWORD=${S3_SECRET_KEY}"
fi

if [ -z "${MASTER_KEY:-}" ]; then
  if kubectl -n einfachllm get secret einfachllm-secrets >/dev/null 2>&1; then
    MASTER_KEY="$(kubectl -n einfachllm get secret einfachllm-secrets -o jsonpath='{.data.EINFACHLLM_MASTER_KEY}' | base64 -d)"
    log "reusing existing EINFACHLLM_MASTER_KEY from einfachllm-secrets"
  else
    MASTER_KEY="$(openssl rand -hex 32)"
  fi
fi

# Delete any previous bucket-creation Job so kubectl apply stays idempotent.
kubectl -n einfachllm delete job einfachllm-minio-buckets --ignore-not-found >/dev/null 2>&1 || true

kubectl apply -f "${STACK_DIR}/data-services.yaml"
kubectl apply -f "${STACK_DIR}/alert-receiver.yaml"

kubectl -n einfachllm rollout status deploy/einfachllm-postgres --timeout=3m
kubectl -n einfachllm rollout status deploy/einfachllm-redis --timeout=2m
kubectl -n einfachllm rollout status deploy/einfachllm-minio --timeout=3m
kubectl -n einfachllm rollout status deploy/einfachllm-alert-receiver --timeout=2m
kubectl -n einfachllm wait --for=condition=complete job/einfachllm-minio-buckets --timeout=3m

# --- 8. helm install ---------------------------------------------------------
section "helm upgrade --install einfachllm"
# make_temp gives mode 0600: the values file carries the master key and the
# database password, so it must not be world-readable while it exists. It is
# passed by path (`-f`), never as `--set`, so no secret lands in argv.
VALUES_TMP="$(make_temp)"
cat > "${VALUES_TMP}" <<EOF
postgresql:
  enabled: false

externalDatabase:
  url: "postgresql://einfachllm:${PG_PASSWORD}@einfachllm-postgres:5432/einfachllm"

image:
  repository: "${IMAGE_REPO}"
  tag: "${IMAGE_TAG}"
  pullPolicy: IfNotPresent

ingress:
  enabled: true
  className: nginx
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: "50m"
  hosts:
    - host: "${HOST}"
      paths:
        - path: /
          pathType: Prefix
  tls:
    - hosts:
        - "${HOST}"
      secretName: einfachllm-tls

migrations:
  mode: initContainer

networkPolicy:
  enabled: false

resources:
  requests:
    cpu: 200m
    memory: 256Mi
  limits:
    memory: 512Mi

secrets:
  masterKey: "${MASTER_KEY}"
  providerKeys:
    MISTRAL_API_KEY: "${MISTRAL_API_KEY}"
    OPENAI_API_KEY: "${OPENAI_API_KEY}"
    SSO_CLIENT_SECRET: "${SSO_CLIENT_SECRET}"
    REDIS_PASSWORD: "${REDIS_PASSWORD}"
    S3_ACCESS_KEY: "${S3_ACCESS_KEY}"
    S3_SECRET_KEY: "${S3_SECRET_KEY}"
    ALERT_WEBHOOK_URL: "http://einfachllm-alert-receiver.einfachllm.svc.cluster.local:8080/hook"
EOF

helm upgrade --install einfachllm "${CHART_DIR}" \
  -n einfachllm \
  -f "${VALUES_TMP}" \
  --set-file "config.einfachllm\\.yaml=${STACK_DIR}/config.yaml" \
  --wait --timeout 10m

# --- 9. smoke tests ----------------------------------------------------------
section "Smoke test"
kubectl -n einfachllm rollout status deploy/einfachllm --timeout 3m
log "pod status:"
kubectl -n einfachllm get pods -o wide

log "direct /health and /health/ready (port-forward 127.0.0.1:18000):"
PF_OK=0
for i in $(seq 1 10); do
  kubectl -n einfachllm port-forward svc/einfachllm 18000:8000 >/dev/null 2>&1 &
  PF_PID=$!
  sleep 2
  if curl -fsS http://127.0.0.1:18000/health >/dev/null \
      && curl -fsS http://127.0.0.1:18000/health/ready; then
    PF_OK=1
    echo
    break
  fi
  log "retry ${i}/10 …"
  kill "${PF_PID}" 2>/dev/null || true
  PF_PID=""
  sleep 2
done
[ "${PF_OK}" = "1" ] || die "direct /health/ready failed after 10 retries"
kill "${PF_PID}" 2>/dev/null || true
PF_PID=""

CA_BUNDLE="$(make_temp)"
CA_B64="$(kubectl -n einfachllm get secret einfachllm-tls -o jsonpath='{.data.ca\.crt}' 2>/dev/null || true)"
if [ -z "${CA_B64}" ]; then
  CA_B64="$(kubectl -n einfachllm get secret einfachllm-tls -o jsonpath='{.data.tls\.crt}' 2>/dev/null || true)"
fi
[ -n "${CA_B64}" ] || die "could not extract CA/cert from secret/einfachllm-tls"
printf '%s' "${CA_B64}" | base64 -d > "${CA_BUNDLE}"

PORT_SUFFIX=""
[ "${HTTPS_PORT}" != "443" ] && PORT_SUFFIX=":${HTTPS_PORT}"
log "ingress TLS /health via https://${HOST}${PORT_SUFFIX} (CA-verified via --resolve):"
TLS_OK=0
for i in $(seq 1 10); do
  if curl -fsS --resolve "${HOST}:${HTTPS_PORT}:127.0.0.1" \
      --cacert "${CA_BUNDLE}" "https://${HOST}${PORT_SUFFIX}/health"; then
    TLS_OK=1
    echo
    break
  fi
  log "ingress retry ${i}/10 …"
  sleep 3
done
[ "${TLS_OK}" = "1" ] || die "ingress TLS /health failed after 10 retries"

log "── done in $(elapsed) ──"
log "Admin UI:   https://${HOST}${PORT_SUFFIX}/admin/app"
log "API:        https://${HOST}${PORT_SUFFIX}/v1"
log "Health:     https://${HOST}${PORT_SUFFIX}/health"
if ! grep -qE "^[^#]*[[:space:]]${HOST}([[:space:]]|$)" /etc/hosts 2>/dev/null; then
  log "Browser /etc/hosts hint: echo '127.0.0.1 ${HOST}' | sudo tee -a /etc/hosts"
fi
log "Master key: kubectl -n einfachllm get secret einfachllm-secrets -o jsonpath='{.data.EINFACHLLM_MASTER_KEY}' | base64 -d; echo"
log "Alerts log: kubectl -n einfachllm logs deploy/einfachllm-alert-receiver -f"
log "Tear down:  bash ${SCRIPT_DIR}/cleanup.sh"

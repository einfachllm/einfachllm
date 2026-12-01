#!/usr/bin/env bash
# k8s-bootstrap cleanup: remove the helm releases, in-cluster data services,
# cert-manager Certificate/ClusterIssuer, and the k3d cluster. The locally
# built docker image is left in place (rebuild is the expensive part); remove
# it with `docker rmi einfachllm:$IMAGE_TAG` if you want a full wipe.
#
# Usage (from the repo root):
#   bash deploy/k8s-bootstrap/cleanup.sh
#
# Env overrides:
#   CLUSTER_NAME  k3d cluster name (default: einfachllm)
#   KEEP_CLUSTER  set to 1 to keep the k3d cluster (only remove workloads)

set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-einfachllm}"
KEEP_CLUSTER="${KEEP_CLUSTER:-0}"

log()  { printf '\033[1;32m[k8s-cleanup]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[k8s-cleanup:warn]\033[0m %s\n' "$*"; }

KUBECONFIG_FILE=""
cleanup() {
  if [ -n "${KUBECONFIG_FILE}" ]; then
    rm -f "${KUBECONFIG_FILE}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if command -v k3d >/dev/null \
    && k3d cluster list --no-headers 2>/dev/null | awk '{print $1}' | grep -qx "${CLUSTER_NAME}"; then
  KUBECONFIG_FILE="$(mktemp)"
  chmod 600 "${KUBECONFIG_FILE}"
  KUBE_OK=0
  if k3d kubeconfig get "${CLUSTER_NAME}" > "${KUBECONFIG_FILE}" 2>/dev/null && [ -s "${KUBECONFIG_FILE}" ]; then
    KUBE_OK=1
  elif docker cp "k3d-${CLUSTER_NAME}-server-0:/output/kubeconfig.yaml" "${KUBECONFIG_FILE}" 2>/dev/null; then
    sed -i -E "s#^server: https?://.*#server: https://127.0.0.1:6443#" "${KUBECONFIG_FILE}"
    KUBE_OK=1
  fi

  if [ "${KUBE_OK}" = "1" ]; then
    export KUBECONFIG="${KUBECONFIG_FILE}"

    log "uninstalling helm releases"
    helm uninstall einfachllm -n einfachllm --ignore-not-found || true
    helm uninstall ingress-nginx -n ingress-nginx --ignore-not-found || true
    helm uninstall cert-manager -n cert-manager --ignore-not-found || true

    log "removing cert-manager CA + certificate"
    kubectl delete certificate einfachllm-tls -n einfachllm --ignore-not-found || true
    kubectl delete clusterissuer bootstrap-selfsigned --ignore-not-found || true

    log "deleting namespaces (removes in-cluster Postgres, Redis, MinIO, alert receiver)"
    kubectl delete namespace einfachllm --ignore-not-found --wait=false || true
    kubectl delete namespace ingress-nginx --ignore-not-found --wait=false || true
    kubectl delete namespace cert-manager --ignore-not-found --wait=false || true
  else
    warn "cannot read kubeconfig for '${CLUSTER_NAME}'; skipping in-cluster uninstall"
  fi

  if [ "${KEEP_CLUSTER}" != "1" ]; then
    log "deleting k3d cluster ${CLUSTER_NAME}"
    k3d cluster delete "${CLUSTER_NAME}" || true
  else
    log "KEEP_CLUSTER=1 — cluster ${CLUSTER_NAME} left running"
  fi
else
  log "cluster '${CLUSTER_NAME}' not present (or k3d not installed)"
fi

# Clean up any leftover host containers from older bootstrap runs.
if command -v docker >/dev/null; then
  for c in einfachllm-bootstrap-db einfachllm-bootstrap-redis; do
    if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "${c}"; then
      log "removing leftover host container (${c})"
      docker rm -f "${c}" >/dev/null 2>&1 || true
    fi
  done
fi

log "done. Docker image 'einfachllm:dev' left in place (remove with: docker rmi einfachllm:dev)"

# k8s-bootstrap — local Kubernetes cluster for Helm testing

One-shot scripts and in-cluster manifests that stand up a **k3d** (K3s) cluster
with **ingress-nginx**, **cert-manager**, in-cluster **Postgres 16**, **Redis
7**, **MinIO (S3)**, and a **budget-alert webhook receiver**, build and import
the local `einfachllm:dev` image, and install `deploy/helm/einfachllm` with
Ingress + TLS enabled.

## What it does

```
bootstrap.sh
├── 1. install tooling     kubectl, helm, k3d                      (~2 min)
├── 2. start cluster       k3d cluster create (traefik disabled)   (~2 min)
├── 3. ingress controller  ingress-nginx helm                      (~1 min)
├── 4. cert-manager        cert-manager helm + self-signed cert    (~1 min)
├── 5. build & load image  docker build + k3d image import         (~5-10 min)
├── 6. in-cluster stack    Postgres 16, Redis 7, MinIO, webhook    (~1 min)
├── 7. helm install        einfachllm chart + stack/config.yaml    (~2 min)
└── 8. smoke test          /health, /health/ready, Ingress TLS     (~1 min)
```

`cleanup.sh` tears the whole cluster down (`helm uninstall`, namespace cleanup,
`k3d cluster delete`).

## Usage

```bash
# From the repo root:
bash deploy/k8s-bootstrap/bootstrap.sh

# Or with overrides (e.g. non-privileged host ports):
CLUSTER_NAME=my-test HOST=llm.local HTTP_PORT=8080 HTTPS_PORT=8443 \
  bash deploy/k8s-bootstrap/bootstrap.sh

# Skip the docker build (reuses an existing local image):
SKIP_BUILD=1 bash deploy/k8s-bootstrap/bootstrap.sh
```

After a successful run the script verifies both direct `/health/ready` and
CA-verified HTTPS via Ingress (`curl --resolve`), then prints the admin URL and
helper commands. All generated credentials (`einfachllm-postgres`,
`einfachllm-redis`, `einfachllm-minio`, and `EINFACHLLM_MASTER_KEY`) are stored
as Kubernetes Secrets in the `einfachllm` namespace and reused on re-runs. They
reach the cluster over `kubectl apply -f -` stdin, never as `--from-literal`
arguments in a process's argv.

Downloaded tooling (`kubectl`, `helm`, `k3d`) is verified against a pinned
SHA-256 before it is installed; a mismatched or truncated download aborts the
run. Bumping one of the pinned versions in `bootstrap.sh` means updating the
matching digest in `pinned_sha256` in the same change.

To read the admin master key back at any time:

```bash
kubectl -n einfachllm get secret einfachllm-secrets \
  -o jsonpath='{.data.EINFACHLLM_MASTER_KEY}' | base64 -d; echo
```

## Options

| Env var             | Default               | Description                                              |
|---------------------|-----------------------|----------------------------------------------------------|
| `CLUSTER_NAME`      | `einfachllm`          | k3d cluster name (must be unique per Docker host)        |
| `HOST`              | `einfachllm.local`    | Ingress host + cert-manager cert CN                      |
| `HTTP_PORT`         | `80`                  | Host port mapped to the k3d load balancer `:80`          |
| `HTTPS_PORT`        | `443`                 | Host port mapped to the k3d load balancer `:443`         |
| `IMAGE_REPO`        | `einfachllm`          | Image repository (matches the `docker build -t` target)  |
| `IMAGE_TAG`         | `dev`                 | Tag applied to the built `einfachllm` image              |
| `SKIP_BUILD`        | `0`                   | Set to `1` to skip `docker build` (reuses local image)   |
| `MASTER_KEY`        | reused / random       | Admin API master key (chart refuses empty / `change-me`) |
| `MISTRAL_API_KEY`   | `unused`              | Placeholder or real Mistral API key                      |
| `OPENAI_API_KEY`    | `unused`              | Placeholder or real OpenAI API key                       |
| `SSO_CLIENT_SECRET` | `bootstrap-local-dev` | Placeholder or real OIDC client secret                   |
| `K3S_IMAGE`         | k3d default           | Optional explicit k3s image override                     |

## Prerequisites

- Docker (running daemon)
- `curl`, `openssl`
- Internet access (downloads `kubectl`/`helm`/`k3d` if missing; pulls
  `ingress-nginx`, `cert-manager`, `postgres:16`, `redis:7-alpine`,
  `cgr.dev/chainguard/minio`, `node:24-slim`)
- ~15 GB free disk, ~8 GB RAM

## Notes

- **In-cluster data services:** the vendored Bitnami Postgres subchart image is
  unavailable on Docker Hub, so the bootstrap disables `postgresql.enabled` and
  runs plain in-cluster manifests (`stack/data-services.yaml`) instead — no host
  Docker containers required.
- **Single gateway config source:** `stack/config.yaml` is mounted via
  `--set-file 'config.einfachllm\.yaml=deploy/k8s-bootstrap/stack/config.yaml'`,
  so the Helm values carry deployment settings and Secret entries only. See
  `stack/README.md` for manual installation on an existing cluster.
- **Self-signed TLS:** cert-manager issues a self-signed certificate for `HOST`.
  The smoke test validates it against `ca.crt` from `secret/einfachllm-tls`. For
  browser access add `127.0.0.1 einfachllm.local` to `/etc/hosts` and replace
  the `ClusterIssuer` with a real CA (e.g. Let's Encrypt) outside local testing.
- **NetworkPolicy:** disabled in the bootstrap values (k3s's default CNI does
  not enforce NetworkPolicy; see `docs/deploy-kubernetes.md` § NetworkPolicy).

## File layout

```
deploy/k8s-bootstrap/
├── README.md                          (this file)
├── bootstrap.sh                       (one-shot k3d + stack + chart setup)
├── cleanup.sh                         (teardown)
└── stack/
    ├── README.md                      (manual apply & operational notes)
    ├── config.yaml                    (complete gateway seed config)
    ├── data-services.yaml             (Postgres 16, Redis 7, MinIO + bucket Job)
    ├── alert-receiver.yaml            (budget-alert webhook receiver)
    └── values-incluster.example.yaml  (deployment-only Helm values example)
```

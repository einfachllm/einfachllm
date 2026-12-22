# stack — in-cluster data services for the einfachllm chart

Postgres 16, Redis 7, MinIO (S3) and a webhook receiver for budget alerts, all
running in the `einfachllm` namespace. `../bootstrap.sh` deploys this stack
automatically; use the manual steps below if you already have a Kubernetes
cluster and want to apply the manifests yourself.

```
config.yaml                     gateway start configuration (providers, models,
                                aliases, budgets, tenancy seed, Redis, S3 audit
                                archive, alert webhook)
data-services.yaml              Postgres 16, Redis 7, MinIO, bucket-creation Job
alert-receiver.yaml             node:24-slim receiver that logs alert POSTs
values-incluster.example.yaml   deployment-only Helm values
```

## Configuration

`config.yaml` carries the gateway seed configuration (matching
`config/einfachllm.yaml.example`, plus in-cluster Redis, S3 audit archive, and
the alert webhook). It is mounted as the chart's single config key so the Helm
values do not duplicate it:

```bash
--set-file 'config.einfachllm\.yaml=deploy/k8s-bootstrap/stack/config.yaml'
```

The values file keeps only deployment concerns: image and tag, replicas and
resources, ingress, the database URL, migration mode, and Secret entries.
Credentials never enter `config.yaml` — it references them as `${...}` and the
chart Secret (`secrets.providerKeys`) supplies the values. `config.yaml` is
complete on purpose: `--set-file` replaces the chart's default config string
instead of merging into it.

## Manual apply (existing cluster)

### 1. Create namespace and Secrets

```bash
kubectl create namespace einfachllm --dry-run=client -o yaml | kubectl apply -f -

PG_PASSWORD="$(openssl rand -hex 16)"
REDIS_PASSWORD="$(openssl rand -hex 16)"
S3_SECRET_KEY="$(openssl rand -hex 16)"

kubectl -n einfachllm create secret generic einfachllm-postgres \
  --from-literal=POSTGRES_PASSWORD="${PG_PASSWORD}"
kubectl -n einfachllm create secret generic einfachllm-redis \
  --from-literal=REDIS_PASSWORD="${REDIS_PASSWORD}"
kubectl -n einfachllm create secret generic einfachllm-minio \
  --from-literal=MINIO_ROOT_USER=einfachllm \
  --from-literal=MINIO_ROOT_PASSWORD="${S3_SECRET_KEY}"
```

Copy `values-incluster.example.yaml` to a gitignored file and fill in the
placeholders with the generated values (plus a random `secrets.masterKey`).

### 2. Apply manifests and install the chart

```bash
kubectl apply -f deploy/k8s-bootstrap/stack/data-services.yaml
kubectl apply -f deploy/k8s-bootstrap/stack/alert-receiver.yaml
kubectl -n einfachllm rollout status deploy/einfachllm-postgres --timeout=3m
kubectl -n einfachllm rollout status deploy/einfachllm-redis --timeout=2m
kubectl -n einfachllm rollout status deploy/einfachllm-minio --timeout=3m
kubectl -n einfachllm wait --for=condition=complete job/einfachllm-minio-buckets --timeout=3m

helm upgrade --install einfachllm deploy/helm/einfachllm -n einfachllm \
  -f /path/to/values-incluster.yaml \
  --set-file 'config.einfachllm\.yaml=deploy/k8s-bootstrap/stack/config.yaml' \
  --wait --timeout 10m
```

## Verify

```bash
kubectl -n einfachllm port-forward svc/einfachllm 8000:8000
curl -fsS http://127.0.0.1:8000/health/ready

# Audit archive objects (60 s cycle, lag 0 on this test cluster)
kubectl -n einfachllm logs deploy/einfachllm | grep -i "s3 archive"

# Alert webhook payloads (budget thresholds)
kubectl -n einfachllm logs deploy/einfachllm-alert-receiver -f
```

The receiver answers `200` to every POST and logs one JSON line per payload.

## Operational notes

- **The config document is seeded once.** After the first boot the live config
  lives in the database; editing `config.yaml` or the values file and
  restarting does not change it. Use the admin SPA /
  `PATCH /admin/api/config/items/...` / `POST /admin/reload` for live changes.
- **Audit archive:** `interval_seconds: 60`, `lag_seconds: 0` are deliberately
  short for a test cluster. Raise them with `einfachllm admin config-edit metadata.json` and restart the
  gateway for longer-lived clusters (the archive task is spawned at boot). The
  bucket is `einfachllm-audit` (`audit/` prefix); an `einfachllm-usage` bucket
  is also created for optional usage export.
- **Alert webhook:** the receiver is a local placeholder. To use
  Slack/Teams/ntfy, set `secrets.providerKeys.ALERT_WEBHOOK_URL` in your Helm
  values and `helm upgrade`; the alerts channel is built at boot, so the pod
  restarts to pick up the new URL.
- **Redis:** password-protected via `routing.resilience.redis.url`
  (`redis://:${REDIS_PASSWORD}@einfachllm-redis:6379/0`). An unreachable Redis
  falls back to per-pod counters (fail-open).
- **Offline / air-gapped k3d nodes:** all manifests set
  `imagePullPolicy: IfNotPresent`, so pre-imported images (`k3d image import`)
  are reused without hitting an external registry.

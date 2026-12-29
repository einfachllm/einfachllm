# Deploying to Kubernetes (Helm)

The chart lives in [`deploy/helm/einfachllm/`](../deploy/helm/einfachllm/). It
deploys the gateway `Deployment` + `Service`, renders its `config` values (by
default one `einfachllm.yaml`) into a `ConfigMap` mounted at
`EINFACHLLM_CONFIG_DIR`, holds secrets in a single `Secret` (`envFrom`), and by
default runs `einfachllm migrate` as an init container before the gateway
starts.

Postgres is **optional** and bundled (`postgresql.enabled`, default
`true`) for local clusters. For production, disable it and point
`externalDatabase.url` at managed Postgres.

## Prerequisites

- [kind](https://kind.sigs.k8s.io/) or [minikube](https://minikube.sigs.k8s.io/)
- `kubectl`
- `helm` >= 3

## 1. Choose the image

Releases are published as `ghcr.io/einfachllm/einfachllm:<version>` (for example
`0.6.0`). To use one, add this to every install and upgrade command below and
skip the build:

```bash
--set image.repository=ghcr.io/einfachllm/einfachllm --set image.tag=<version>
```

The chart itself defaults to `einfachllm:dev` with `pullPolicy: IfNotPresent`,
a locally built image:

```bash
docker build -f docker/Dockerfile -t einfachllm:dev .
```

Load it into the cluster:

```bash
# kind
kind load docker-image einfachllm:dev

# minikube
minikube image load einfachllm:dev
```

## 2. Install

Default install (in-cluster Postgres):

```bash
# 32+ random characters; the chart and the gateway refuse anything shorter.
export EINFACHLLM_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"
helm install einfachllm deploy/helm/einfachllm \
  --set secrets.masterKey="$EINFACHLLM_MASTER_KEY" \
  --set postgresql.auth.password="$(openssl rand -hex 24)"
```

The bundled Postgres is one pod on the official `postgres:17` image, without a
replica or backups: use it for trials, and an external database in production.
A cluster without access to Docker Hub sets `postgresql.image.repository` to its
mirror.

The chart ships no usable credentials: without `secrets.existingSecret` it
refuses to render while both `secrets.masterKey` and `secrets.encryptionKey` are
empty, while one is `change-me` or shorter than 32 characters, or (with the
bundled Postgres) while `postgresql.auth.password` is empty or
`einfachllm`. The master key is the only key you need to start. To turn it off
later, set `secrets.encryptionKey` and follow
[Running without a master key](admin-auth.md#running-without-a-master-key); the
move is `kubectl exec deploy/einfachllm -- einfachllm rekey`. Keep the Postgres password for later upgrades, e.g. in a values
file; a new value does not change the password of an existing database.

The default `routing.providers` references `${OPENAI_API_KEY}`, and the chart's
Secret already carries `OPENAI_API_KEY: unused`. Replace that placeholder with a
real key. The gateway refuses to start while a referenced `${VAR}` is unset, so
add a `secrets.providerKeys` entry for every `${VAR}` in your `config` value.

## 3. Smoke test

```bash
kubectl rollout status deploy/einfachllm
kubectl port-forward svc/einfachllm 8000:8000 &

curl -fsS localhost:8000/health        # -> {"status":"ok",...}

export EINFACHLLM_BASE_URL=http://localhost:8000
# EINFACHLLM_MASTER_KEY is still exported from the install step.
einfachllm admin mint --team platform --user alice --name smoke
```

A successful `mint` (returns an `ein_…` key) confirms the full path: image →
migrations → Postgres → master key → config are all wired.

## Production: external Postgres

Disable the bundled Postgres and supply a managed DSN:

```bash
helm install einfachllm deploy/helm/einfachllm \
  --set postgresql.enabled=false \
  --set externalDatabase.url='postgresql://user:pass@db.internal:5432/einfachllm' \
  --set secrets.masterKey="$EINFACHLLM_MASTER_KEY" \
  --set secrets.providerKeys.OPENAI_API_KEY="$OPENAI_API_KEY"
```

Each pod opens up to 10 database connections (8, plus 2 for the usage writer).
Size `max_connections` for the highest replica count; the variables are in
[operations.md](operations.md#environment-variables).

Or supply a pre-created Secret (carrying `EINFACHLLM_MASTER_KEY`, `DATABASE_URL`,
and any provider `${VAR}`s) via `--set secrets.existingSecret=my-secret`; the
chart then creates no application Secret of its own.

## Common Helm values

The full list with comments is
[`values.yaml`](../deploy/helm/einfachllm/values.yaml). The ones most installs
touch:

| Value | Purpose |
| --- | --- |
| `image.repository`, `image.tag`, `imagePullSecrets` | Which image to run, and access to a private registry. |
| `secrets.existingSecret` | Use your own Secret instead of the chart's. |
| `secrets.providerKeys.<NAME>` | One entry per `${NAME}` the config references. |
| `extraEnv` | Process variables ([operations.md](operations.md#environment-variables)), e.g. `FORWARDED_ALLOW_IPS` with the ingress addresses: without it, key IP allowlists see the ingress, not the client. |
| `ingress.*`, `service.*`, `resources` | How the gateway is reached and what it may use. |
| `serviceMonitor.enabled`, `prometheusRule.enabled` | Scraping and alert rules for the Prometheus Operator ([observability.md](observability.md#operational-alert-rules)). |
| `autoscaling.*`, `podDisruptionBudget.*`, `networkPolicy.*`, `migrations.*`, `tenancySync.*` | See the sections below. |

## Production hardening

![einfachllm recommended production HA and high-load Kubernetes architecture](production-ha.svg)

Recommended layout for high availability and high load:

- **Stateless horizontal scaling:** run at least 2 replicas across availability zones with **HPA** (`autoscaling.enabled=true`), **PodDisruptionBudget** (`podDisruptionBudget.enabled=true`), and **`migrations.mode=job`** so schema updates run once per upgrade instead of racing across pods. No sticky sessions are required.
- **Cross-pod consistency without a control plane:** Postgres `LISTEN/NOTIFY` broadcasts API key revocations, tenancy changes, and published config reloads to every replica in milliseconds.
- **High-load streaming capacity:** each active LLM stream holds one upstream HTTP connection for the full generation. The gateway sets no limit on those connections; cap a provider with its `max_concurrency`, size the HPA replica count for your peak concurrent streams, and configure generous Ingress/LB read timeouts for long streaming completions.
- **Client connection hygiene:** the gateway closes an inbound connection that has not delivered a complete request head within 75 s (`DP_HEADER_READ_TIMEOUT_SECS`) — a silent connect, a trickled head, a stalled HTTP/2 preface, or an idle keep-alive. Keep the Ingress/LB upstream keep-alive idle timeout below that value (ingress-nginx and AWS ALB default to 60 s; Google Cloud load balancers and Envoy hold idle connections longer, so raise the variable there), or the proxy can reuse a connection the gateway just closed and answer 502. An in-flight request or stream is never cut by this bound.
- **Exact multi-replica rate limits:** attach a shared HA **Redis** (`routing.resilience.redis.url`) for cross-pod RPM/TPM buckets and provider cooldowns (money budgets always enforce cross-pod via Postgres; Redis outages fail open to per-pod buckets).
- **Existing enterprise identity & secrets:** connect your existing corporate OIDC IdP (Entra ID, ADFS, Okta, or production Keycloak) + SCIM and an external secret manager (Vault / KMS / External Secrets), and retire master-key UI login. Do **not** deploy the Compose `docker-compose.sso.yml` dev Keycloak container in production.

All hardening toggles below are opt-in; the defaults stay a correct single-replica install. Backup/restore and the upgrade/rollback runbook live in [operations.md](operations.md).

### Autoscaling (HPA)

```bash
--set autoscaling.enabled=true \
--set autoscaling.minReplicas=2 --set autoscaling.maxReplicas=5
```

CPU target (default 75% of requests) needs metrics-server; add a memory target
via `autoscaling.targetMemoryUtilizationPercentage`, and RPS or other custom
metrics via `autoscaling.extraMetrics` (verbatim `autoscaling/v2` entries,
needs a metrics adapter). When enabled, the HPA owns the replica count and
`replicaCount` is ignored. Rate limits are counted **per pod** unless Redis is
configured, so the effective RPM/TPM ceiling follows the pod count as the HPA
changes it — see the next section.

### Redis for exact rate limits (more than one replica)

Each pod keeps its rate counters in its own memory. Without Redis, a limit of
60 requests per minute on three replicas admits up to 180, and the figure moves
with every scale-up or scale-down. This covers member, team and org RPM/TPM, MCP
tool-call and A2A send ceilings, named limit policies and the per-model
ceilings. Money budgets are not affected: they are checked against Postgres
and hold across replicas.

Redis is optional for a single replica. Treat it as a prerequisite when you run
more than one replica, or autoscaling, and a configured limit has to mean that
number. Deploy any Redis (in-cluster or managed; the chart does
not ship one), set `routing.resilience.redis.url`, and with
`networkPolicy.enabled` allow egress to it via
`networkPolicy.egress.extraEgress` — the built-in egress rules cover only DNS,
Postgres and the provider CIDRs.

- Dividing each limit by the replica count works for a fixed `replicaCount`
  only; it is wrong as soon as the HPA changes the count.
- During a Redis outage the limiters fall back to per-pod counting rather
  than refusing requests, so limits are loose for that time, not traffic lost.
- The URL is bound at startup: changing it needs a pod restart.

Details: [budgets-and-rate-limits.md](budgets-and-rate-limits.md#exact-cross-pod-limits-with-redis-optional).

### PodDisruptionBudget

```bash
--set podDisruptionBudget.enabled=true    # minAvailable: 1 by default
```

Keeps the gateway up through node drains and cluster upgrades. Only enable with
more than one replica — at `replicaCount: 1` with `minAvailable: 1`, drains
block forever.

### Pod shutdown

On a rollout, node drain or scale-down a pod keeps serving for
`shutdown.preStopSeconds` (5) while load balancers take it out of rotation.
Open requests then get `shutdown.drainSeconds` (120) to finish. A stream that
runs longer is cut off, and its usage is still recorded. The chart derives
`terminationGracePeriodSeconds` from both values. Raise `drainSeconds` if your
generations run longer than two minutes; a pod without open requests exits at
once either way.

### Migrations as a Job (`replicaCount > 1`)

The default runs `einfachllm migrate` as an init container in **every**
replica; at `replicaCount: 1` that is the simplest correct setup. (The gateway
migrates at boot anyway; the init container fails the pod early and visibly
when the database is at a schema version the image refuses.) With several
replicas (or the HPA), switch to a single pre-install/pre-upgrade hook Job so a
rollout migrates exactly once:

```bash
--set migrations.mode=job
```

Caveat: on a **first install** the hook runs before any other resource, so it
cannot wait for the bundled PostgreSQL — the chart rejects
`mode=job` + `postgresql.enabled=true` at install time (upgrades are fine, and
`externalDatabase.url` works for both). The Job inlines `DATABASE_URL` (or uses
`secrets.existingSecret`), is bounded by `migrations.job.activeDeadlineSeconds`,
and failed Jobs are kept for debugging until the next rollout replaces them.

### NetworkPolicy (enforceable sovereignty)

```bash
--set networkPolicy.enabled=true \
--set networkPolicy.egress.providerCidrs[0]=<provider CIDR> \
--set networkPolicy.egress.databaseCidr=<DB CIDR>      # external DB only
```

Default-denies egress for the gateway pods, then allowlists DNS, the in-cluster
Postgres (automatic when `postgresql.enabled`) or the external DB CIDR, and the
provider CIDRs on port 443 — the pod *cannot* reach an endpoint that
isn't listed, regardless of configuration bugs. Ingress is allowed only on the
gateway port, and only from the peers in `networkPolicy.ingressFrom`: an
empty list denies all ingress, so list at least your ingress controller's
namespace (and Prometheus, if it scrapes `/metrics`). Add in-cluster targets like Ollama — or the
SMTP relay that alert emails and invites go through (`runtime.smtp`) — via
`networkPolicy.egress.extraEgress`. Requires a CNI that enforces NetworkPolicy
(Calico, Cilium, …; kind's default kindnet does not).

### Scheduling knobs

`topologySpreadConstraints` (spread replicas across nodes/zones) and
`priorityClassName` are passed through verbatim, alongside the existing
`nodeSelector` / `tolerations` / `affinity`.

## Config

The chart ships its own seed config under `config.einfachllm.yaml` (one key per
config file). It is *not* a verbatim copy of the repo-root
`config/einfachllm.yaml`: it is a reduced version with its own provider, model
and tenancy ids (`acme` / `platform` / `alice`) and an example `access.sso`
block for a local Keycloak. Keep the file's contents self-consistent rather than syncing it with the repo seed;
override per-environment with a values file:

```bash
helm install einfachllm deploy/helm/einfachllm --values prod-values.yaml
```

A `helm upgrade` that changes config or the chart-managed Secret rolls the pods
automatically (checksum annotations). The ConfigMap is first-start seed input
only: changing it does not overwrite initialized metadata. With
`secrets.existingSecret` the chart cannot checksum that Secret — restart the
pods yourself after changing it.

### The admin UI edits the shared database

The admin pages save database records. The chart enables
metadata writes by default (`EINFACHLLM_CONFIG_EDITOR: "on"`); set it to `"off"` to
disable writes explicitly. The config volume remains read-only because runtime
editing no longer writes files. Database revisions reject stale edits with 409
across all pods.

### Reload without a rollout

Save through the admin UI/API and publish with `POST /admin/reload` or
`einfachllm admin reload`. One request publishes a shared database version.
Every pod refreshes its snapshot via Postgres notifications, with five-second
polling if an event was missed. Local YAML is never reread on reload.
Some settings still require a pod restart
([operations.md](operations.md#hot-reload-vs-restart)).

See [Database metadata](database-metadata.md) for the first-start import and
storage layout.

## Tenancy sync: orgs/teams/users without Terraform

The `tenancy` section of the chart's config above only **seeds** an empty
database on first boot — the database owns tenancy, and a later edit to that
ConfigMap value is silently ignored (the seed is skipped once an organization
exists). On a GitOps deploy this is a real trap: ArgoCD reports the sync Healthy
while the edit you made to a team's budget never reaches Postgres.

`tenancySync` closes that gap without a Terraform provider. Set
`tenancySync.enabled: true` and `tenancySync.desiredState` (the `tenancy`
section's contents, unwrapped — see
[configuration.md](configuration.md#tenancy-seed-only)); `desiredState` is
required, and the chart fails the render if it is empty. Then every
`helm install`/`helm upgrade` runs a `post-install,post-upgrade` hook Job that
calls `einfachllm admin tenancy-sync` against the live admin API: it creates and
updates orgs/teams/users/memberships, and agents declared with a user's
`agent` block ([configuration.md](configuration.md#agents)), to match the file, using the same
create-then-patch-only-what-differs logic you'd get from `einfachllm admin
tenancy-sync --file desired.yaml` run by hand. It never deletes — remove
something you no longer want via the SPA or the API once you're sure nothing
needs it.

```yaml
tenancySync:
  enabled: true
  desiredState: |
    organizations:
      - id: acme
        name: ACME GmbH
        budget_policy: budget-1000-lifetime
    teams:
      - id: platform
        org: acme
        name: Platform Team
    users:
      - id: alice
        org: acme
        type: human
        email: alice@acme.example
        teams: [platform]
```

`tenancySync.teams` carries the per-team governance files (see
[configuration.md](configuration.md#one-governance-file-per-team-teamsidyaml)),
keyed by team id. It is optional and independent of `desiredState`: leave it
empty and nothing changes. Each value is one team's whole governance, and the
Job projects them next to a `tenancy.yaml` so `einfachllm admin tenancy-sync --dir`
reads the layout it expects.

```yaml
tenancySync:
  enabled: true
  desiredState: |
    organizations:
      - id: acme
        name: ACME GmbH
        budget_policy: budget-1000-lifetime
  teams:
    platform: |
      id: platform
      org: acme
      name: Platform Team
      budget_policy: budget-500-lifetime
      allowed_models: [eu-only]
```

`members:` in those files is skipped whenever the gateway has an `sso:` block —
the IdP owns identity there. See
[configuration.md](configuration.md#members-and-sso).

Two things to get right before relying on this in production:

- **ArgoCD**: a `post-install,post-upgrade` Helm hook becomes an ArgoCD
  `PostSync` hook automatically — no extra annotation needed. ArgoCD waits for
  the Deployment to be `Healthy` before firing it, so the gateway is already
  serving when the Job runs.
- **NetworkPolicy**: when `networkPolicy.enabled: true`, the gateway only
  accepts ingress from `networkPolicy.ingressFrom` (empty = none) — the sync
  Job's pod
  (`app.kubernetes.io/component: tenancy-sync`) needs an entry there too, or it
  times out trying to reach the Service.

The master key travels the same way it already does for the migrate
init-container: from the chart-managed (or `secrets.existingSecret`) Secret,
via `envFrom`, never written to a ConfigMap or logged.

## Upgrading from the Bitnami PostgreSQL

Before chart 0.3.0 the bundled database ran Bitnami's image, which gets no
updates any more. The official image cannot use its volume, so the data moves
once with a dump. An upgrade that still finds the old volume
(`data-<release>-postgresql-0`) and no new database stops before it changes
anything. Installs with `postgresql.enabled=false` are not affected.

```bash
# 1. Stop the gateway (delete its HorizontalPodAutoscaler first, if you use
#    one) and dump the database.
kubectl scale deploy/einfachllm --replicas=0
kubectl exec einfachllm-postgresql-0 -- env PGPASSWORD="$PG_PASSWORD" \
  pg_dump --format=custom -U einfachllm einfachllm > einfachllm.dump
pg_restore --list einfachllm.dump | head     # readable, not empty

# 2. Upgrade to the new, empty database, still without a gateway.
helm upgrade einfachllm deploy/helm/einfachllm -f my-values.yaml \
  --set postgresql.acceptNewDatabase=true \
  --set replicaCount=0 --set autoscaling.enabled=false \
  --set migrations.enabled=false --set tenancySync.enabled=false
kubectl rollout status statefulset/einfachllm-postgres

# 3. Restore, then upgrade with your own values.
kubectl exec -i einfachllm-postgres-0 -- \
  pg_restore --exit-on-error -U einfachllm -d einfachllm < einfachllm.dump
helm upgrade einfachllm deploy/helm/einfachllm -f my-values.yaml
```

`my-values.yaml` holds the values of your release (`helm get values einfachllm`);
remove `global.security` and `postgresql.image` from it. With `--set` alone, use
`--reset-then-reuse-values`, not `--reuse-values`, which would bring the old
image back. Other settings of the Bitnami chart under `postgresql` have no effect
any more; [`values.yaml`](../deploy/helm/einfachllm/values.yaml) lists what
there is. The Service keeps its name, so a `DATABASE_URL` in your own Secret
stays valid, but the password now has to be in `postgresql.auth.password` or in
the Secret `postgresql.auth.existingSecret` names.

The old volume stays until you delete it
(`kubectl delete pvc data-einfachllm-postgresql-0`). Until then the way back is
`helm rollback` to the previous revision.

**ArgoCD and `helm template | kubectl apply`** render without looking at the
cluster, so the check cannot stop them: dump the database before you sync.

## Teardown

```bash
helm uninstall einfachllm
# The database volume persists by design; remove it explicitly if desired
# (release name `einfachllm`):
kubectl delete pvc data-einfachllm-postgres-0
```

## Verification (chart authoring)

```bash
S='--set secrets.masterKey=helm-render-check-master-key-0123456789 --set postgresql.auth.password=p'    # required credentials
helm lint deploy/helm/einfachllm $S
helm template einfachllm deploy/helm/einfachllm $S              # in-cluster Postgres
helm template einfachllm deploy/helm/einfachllm $S \
  --set postgresql.enabled=false \
  --set externalDatabase.url='postgresql://u:p@h:5432/d' # external DB
helm template einfachllm deploy/helm/einfachllm $S \
  --set imagePullSecrets[0].name=ghcr | grep -A1 imagePullSecrets  # private registry
helm template einfachllm deploy/helm/einfachllm $S \
  --set postgresql.enabled=false \
  --set externalDatabase.url='postgresql://u:p@h:5432/d' \
  --set autoscaling.enabled=true \
  --set podDisruptionBudget.enabled=true \
  --set networkPolicy.enabled=true \
  --set migrations.mode=job                                       # hardening toggles
```

Omitting `externalDatabase.url` while `postgresql.enabled=false` triggers a clear
`required` error, as do `migrations.mode=job` on a first install with the
in-cluster Postgres and an unknown `migrations.mode`. `.github/workflows/ci.yml`
renders this matrix (external db, autoscaling, PDB, network policy, migration
job, tenancy sync) on every pull request, so a broken render is caught there —
but still template it by hand after touching the chart, so you learn the shape
before CI does.

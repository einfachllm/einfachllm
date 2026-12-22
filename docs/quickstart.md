# Quickstart: deploy and send your first request

Get einfachllm running, sign in with your master key, connect a model provider,
create your first model and API key, and send a real request in under five
minutes. You need an existing model runtime (such as Ollama) or a provider API
key — the gateway routes to LLMs, it does not host weights itself.

> New to einfachllm or to LLM gateways in general? Read
> [What is einfachllm?](introduction.md) first — ten minutes, no prior
> knowledge assumed.
>
> Just received an `ein_…` API key from your IT team? Skip this guide and use
> the [end-user handbook](../site/handbook/index.md).

## Before you start

You need two things:

1. **A machine to run the gateway on.** Linux or macOS for the one-command
   install, Windows with the release `.zip`, or any machine with Docker.
2. **A model to talk to** — one of:
   - a local [Ollama](https://ollama.com) with at least one model pulled
     (`ollama pull llama3.2`), or
   - an API key from a provider such as Mistral, OpenAI or Anthropic.

What happens in this guide:

1. You start the gateway (one command).
2. You sign in to the admin console in your browser with the **master key** —
   a setup password the gateway generates for you.
3. A setup wizard connects your provider, picks a model and creates an
   application key (`ein_…`).
4. You send a request with that key, the same way you would call OpenAI.

## 1. Start the gateway

Pick the option that matches your environment:

| Option | Choose it when | Database |
| --- | --- | --- |
| [A: Local app](#option-a-local-app-fastest-single-machine-sqlite) | You want to try it on your own Linux, macOS or Windows machine | SQLite (a file) |
| [B: Standalone Docker container](#option-b-standalone-docker-container-fastest-with-docker-no-repo-checkout) | You have Docker (also on macOS/Windows) and want to try it | SQLite (a file) |
| [C: Docker Compose](#option-c-docker-compose-recommended-for-teams-postgres) | You are setting up a pilot for a team | Postgres |

If unsure, start with A or B; you can move to C or Kubernetes later.

### Option A: Local app (fastest, single machine, SQLite)

On Linux or macOS, install the checksum-verified release archive (no root,
into `~/.local`) and start:

```bash
curl -fsSL https://raw.githubusercontent.com/einfachllm/einfachllm/main/install.sh | sh
einfachllm serve
```

On Windows, download `einfachllm-<version>-windows-x86_64.zip` (or
`-aarch64.zip`) and `SHA256SUMS` from the
[latest release](https://github.com/einfachllm/einfachllm/releases/latest),
check the hash, unpack the zip and start the gateway from its folder:

```powershell
(Get-FileHash .\einfachllm-<version>-windows-x86_64.zip -Algorithm SHA256).Hash  # compare with SHA256SUMS
Expand-Archive .\einfachllm-<version>-windows-x86_64.zip -DestinationPath $env:LOCALAPPDATA\einfachllm
& "$env:LOCALAPPDATA\einfachllm\einfachllm-<version>-windows-x86_64\einfachllm.exe" serve
```

Keep `einfachllm.exe` next to its `static\` folder: that is where it finds the
admin console. On Windows the `master-key` file has no unix mode; the folder's
ACL protects it, which for the default data directory under `%APPDATA%` is your
own profile, so keep a custom `--data-dir` just as private. Provider keys pasted
into the console are stored encrypted in the database (the owner-only local
secret directory is a unix feature), and a config reload is
`POST /admin/reload` (there is no `SIGHUP`).

On first run, `einfachllm serve` creates a per-user data directory, generates a
master key file (`master-key`, mode `0600` on Linux and macOS), migrates SQLite, detects local
Ollama models (or `MISTRAL_API_KEY` if set), mints one initial `ein_…` API key
(printed once in the terminal), and opens the admin UI at
`http://127.0.0.1:8000/admin/app`. Later starts leave existing files untouched.

- **Data directory:** `~/.local/share/einfachllm` (Linux, or `$XDG_DATA_HOME/einfachllm`), `~/Library/Application Support/einfachllm` (macOS), `%APPDATA%\einfachllm` (Windows). Override with `--data-dir` or `EINFACHLLM_HOME`.
- **Flags:** `--host`, `--port` (auto-picks a free port if taken), `--data-dir`, `--no-browser`. Explicit `EINFACHLLM_CONFIG_DIR`, `DATABASE_URL`, and `EINFACHLLM_MASTER_KEY` always override defaults.
- **Installer options** (pass after `sh -s --` or as env vars): `--version X` (`EINFACHLLM_VERSION`), `--install-dir D` (`EINFACHLLM_INSTALL_DIR`), `--bin-dir D` (`EINFACHLLM_BIN_DIR`), `EINFACHLLM_DOWNLOAD_URL` (mirror base). If no release archive exists for your OS/CPU, use Docker below or [build from source](development.md#build-from-source).

#### Optional: guided setup in the terminal

Run `einfachllm init` **before** the first `serve` to choose what the admin UI
shows and to connect the first provider:

```bash
einfachllm init
einfachllm serve
```

It asks for the pages (everything, personal, team, or page by page), one
provider (Ollama, LM Studio, OpenRouter or OpenCode Zen) and its models. Local
providers are detected; a cloud key is typed hidden, checked with the provider
and stored in an owner-only file, never in the config. OpenRouter and OpenCode
run in North America, and their prices are taken over in USD.

`init` only prepares a new install. Once `serve` has run, add providers in the
admin UI. For scripts, every answer has a flag:

```bash
einfachllm init --pages personal --provider openrouter \
  --provider-key-env OPENROUTER_API_KEY --model mistralai/mistral-5-flash
```

### Option B: Standalone Docker container (fastest with Docker, no repo checkout)

Run the published image with a named volume for SQLite, config, and secrets:

```bash
docker run -d --name einfachllm -p 127.0.0.1:8000:8000 \
  -v einfachllm-data:/home/app \
  -e EINFACHLLM_CONFIG_DIR= \
  ghcr.io/einfachllm/einfachllm:latest \
  einfachllm serve --host 0.0.0.0 --port 8000 --no-browser
```

`EINFACHLLM_CONFIG_DIR=` clears the image's sample config so `serve` stores its
own config and generated `master-key` inside `/home/app`. To set your own master
key instead of generating one, pass `-e EINFACHLLM_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"`.

To build the image from a local checkout instead of pulling from GHCR:

```bash
docker build -f docker/Dockerfile -t einfachllm .
docker run -d --name einfachllm -p 127.0.0.1:8000:8000 \
  -v einfachllm-data:/home/app \
  -e EINFACHLLM_CONFIG_DIR= \
  einfachllm einfachllm serve --host 0.0.0.0 --port 8000 --no-browser
```

### Option C: Docker Compose (recommended for teams, Postgres)

Clone the repository — `docker-compose.yml` works out of the box without copying
files (put personal overrides in a gitignored `docker-compose.override.yml`, or
set `EINFACHLLM_CONFIG_FILE=./config/einfachllm.yaml` in `.env` if you want to
seed from a custom copy):

```bash
git clone https://github.com/einfachllm/einfachllm.git
cd einfachllm
```

Create a `.env` file next to `docker-compose.yml` with a strong master key (at
least 32 characters; generate with `head -c 32 /dev/urandom | base64`):

```bash
EINFACHLLM_MASTER_KEY=<output of: head -c 32 /dev/urandom | base64>
# Optional provider keys referenced via ${...}:
# OPENAI_API_KEY=sk-...
```

Start the stack (Postgres 16 + locally built gateway + nginx load balancer on `:8000`):

```bash
docker compose up --build
```

For optional overlays (Redis, Keycloak SSO, Prometheus/Grafana, Vault, Langfuse)
or scaling, see [Docker Compose overlays](operations.md#docker-compose-overlays).

## 2. Find your Master Key and sign in

For security, `einfachllm serve` **never prints the master key to stdout** — it
writes it to a file (mode `0600` on Linux and macOS; on Windows the data
directory's ACL protects it) and prints only the file path in the startup
banner.

Where to read your master key:

- **Local app (`einfachllm serve`):** read the `master-key` file in your data directory (the exact path is shown next to `master key` in the terminal):
  ```bash
  # Linux
  cat ~/.local/share/einfachllm/master-key
  # macOS
  cat ~/Library/Application\ Support/einfachllm/master-key
  ```
  ```powershell
  # Windows
  Get-Content $env:APPDATA\einfachllm\master-key
  ```
- **Standalone Docker container:** read the file inside the container (unless you passed `-e EINFACHLLM_MASTER_KEY=...`):
  ```bash
  docker exec einfachllm cat /home/app/.local/share/einfachllm/master-key
  ```
- **Docker Compose:** copy `EINFACHLLM_MASTER_KEY` from your `.env` file.

Now sign in to the admin console:

1. Verify the gateway is up (`curl http://127.0.0.1:8000/health`) and open `http://127.0.0.1:8000/admin/app`.
2. On the login page, click the **Master key** tab (the default tab is username/password for regular users).
3. Paste the master key and click **Sign in**. On a fresh install, the console opens the guided **Setup guide** (`/admin/app/setup`) automatically.

> Keep the master key for admin console access only — never put it in
> application code. Applications authenticate with `ein_…` API keys created in
> Step 3 below.

## 3. Set up your first provider, model, and API key

The **Setup guide** walks through four steps — no YAML editing required:

### Step 1 — Provider

1. Choose a **Provider type** preset (**Ollama**, **Mistral**, or **Custom OpenAI-compatible provider**).
2. Enter a **Provider ID** (e.g. `ollama`, `mistral`, `openai`) and the **Provider URL** without a trailing `/v1` (a trailing `/v1` is stripped automatically). From Docker, use `http://host.docker.internal:11434` to reach Ollama on the host.
3. Select the actual **Provider location**:
   - `On-prem` — self-hosted runtime on your own servers
   - `Europe`, `North America`, `Asia`, … — the continent the cloud endpoint runs in

   All regions are open by default. You can close regions later under **Settings → Open regions (default)** or per organization.
4. Provide the **Provider API key** (optional for local runtimes):
   - By default, the gateway stores the key encrypted in the database (or in its private local secret store on single-node SQLite) — never in browser storage or YAML.
   - Alternatively, switch **Provider credential source** to **Environment or secret reference** and enter `${MY_PROVIDER_KEY}` if the secret is already exported in the gateway environment.
5. Click **Save provider and continue**.

### Step 2 — Model

1. Click **Check connection and discover models** to test the provider connection and fetch its available model IDs.
2. Pick a discovered model (or type the exact **Upstream model name** manually) and choose a **Gateway model name** (the model ID your apps will send in requests, e.g. `llama-local` or `gpt-4o-mini`).
3. Configure billing / pricing:
   - **Flat-rate / subscription model:** tick **Subscription (flat rate)** — per-token prices can stay empty.
   - **Pay-as-you-go cloud model:** enter **Input price** and **Output price** per 1M tokens so cost reports and budgets track spend accurately (or confirm the unpriced notice if you want to add prices later on the **Models** page).
   - **Local model:** leave prices empty.
4. Click **Save model and continue**.

### Step 3 — Application access

1. Choose the **Team** and **Key owner** (on a fresh `serve` install, `Default` and `me` are preselected; if no team exists yet, the wizard lets you create a workspace right here) and give the key a name (e.g. `first-app`).
2. **Only if you have closed the provider's region:** the wizard shows **Region not open** and offers to open it for the key's organization. Tick that box, otherwise Step 4 is rejected with `403`. On a fresh install all regions are open and there is nothing to do.
3. Click **Create application key**. The new `ein_…` key is restricted to the selected model and kept only in page memory (copy it on the next step; it cannot be shown again after leaving or reloading).

### Step 4 — Test connection

1. Click **Send test request** to run a real 16-token chat completion with your `ein_…` application key (never your admin session).
2. Verify the model's reply, then copy the **OpenAI-compatible base URL**, **Model**, **Application API key**, or the ready-to-use `curl` command.
3. Click **Open dashboard** once usage is recorded.

> **How live edits work:** YAML in `config/` seeds an empty database **once**.
> After initialization, add or edit providers (including Anthropic, Azure,
> Bedrock, and Vertex), models, routing aliases, teams, and policies directly in
> the admin UI (or via API/`einfachllm admin`) — changes publish live without a
> restart. See [database-metadata.md](database-metadata.md).

## 4. Send your first request from an app

Point any OpenAI-compatible client at `<base-url>/v1` with your `ein_…` key.
Use the **Gateway model name** you chose in Step 2 of the wizard as `model`
(the examples use `llama-local`). Not sure which names your key may use? Ask
the gateway:

```bash
curl http://localhost:8000/v1/models -H "Authorization: Bearer ein_..."
```

```bash
curl http://localhost:8000/v1/chat/completions \
  -H "Authorization: Bearer ein_..." \
  -H "Content-Type: application/json" \
  -d '{"model": "llama-local", "messages": [{"role": "user", "content": "Hello!"}]}'
```

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8000/v1", api_key="ein_...")
resp = client.chat.completions.create(
    model="llama-local",
    messages=[{"role": "user", "content": "Hello!"}],
    stream=True,
)
for chunk in resp:
    print(chunk.choices[0].delta.content or "", end="")
```

Other built-in surfaces (same auth, sovereignty, budgets, and metering):

- `GET /v1/models` — lists only the models and aliases your key may call.
- `POST /v1/messages` — Anthropic Messages API (Claude Code: `ANTHROPIC_BASE_URL=http://localhost:8000`, `ANTHROPIC_AUTH_TOKEN=ein_…`).
- `POST /v1/responses` — OpenAI Responses API (Codex: `base_url = "http://localhost:8000/v1"`, `wire_api = "responses"`).
- `POST /v1beta/models/{model}:generateContent` / `:streamGenerateContent` — Gemini API (Gemini CLI: `GOOGLE_GEMINI_BASE_URL=http://localhost:8000`, `GEMINI_API_KEY=ein_…`, auth method "Gemini API key"; see [api.md](api.md#gemini-api-v1betamodels)).
- `POST /v1/embeddings` and `POST /v1/rerank` — embeddings and reranking.
- Every response includes `X-Request-Id` for troubleshooting.

## Troubleshooting

- **Can't find the master key:** `einfachllm serve` writes it to `<data-dir>/master-key` (never stdout). Check the `master key` path in the startup banner or see [Find your Master Key and sign in](#2-find-your-master-key-and-sign-in).
- **Provider unreachable:** verify endpoint URL, container-to-host networking (`host.docker.internal`), and that the upstream is running.
- **Provider auth rejected:** fix the provider credential on the **Providers** page, not the gateway `ein_…` key.
- **No models returned:** ensure at least one model is installed/enabled on the provider.
- **Model not found (`404`) or not allowed (`403`) on your first request:** `model` must be a name from `GET /v1/models` for your key — the **Gateway model name** from the wizard, not the provider's upstream name.
- **Request denied (`403` / `429`):** if a provider's region is closed to your organization, open it for the organization (**Organizations** page) — or, if the organization follows the deployment default (no explicit `allowed_regions` list), open it deployment-wide (**Settings → Open regions**) or clear the organization's list first; also check model allowlists, budgets, expiry, and rate limits (see [api.md](api.md#error-envelope)).
- **Configuration is read-only (`409`):** `EINFACHLLM_CONFIG_EDITOR=off` is set. A read-only YAML mount is *not* the cause.
- **Unresolved `${VAR}` reference:** export the variable in the gateway process/container environment.

## Going to production

Before exposing the gateway beyond localhost:

| Area | What to configure | Guide |
| --- | --- | --- |
| **Kubernetes** | Deploy via Helm chart with external Postgres, TLS ingress, and migration initContainer/Job | [deploy-kubernetes.md](deploy-kubernetes.md) |
| **Multi-replica limits** | Add Redis for exact cross-pod RPM/TPM (budgets are always cross-pod via Postgres) | [budgets-and-rate-limits.md](budgets-and-rate-limits.md#exact-cross-pod-limits-with-redis-optional) |
| **Admin access & SSO** | Enable HTTPS (`session_cookie_secure: true`), set up OIDC SSO / passkeys / TOTP, retire master-key UI login, add SCIM offboarding | [admin-auth.md](admin-auth.md) · [sso.md](sso.md) · [scim.md](scim.md) |
| **Secrets** | Supply `${…}` secrets via K8s Secrets or an external secret manager | [secrets.md](secrets.md) |
| **Budgets, pricing & alerts** | Set model prices, org/team/member policies, `access.max_key_lifetime_days`, and budget alerts | [budgets-and-rate-limits.md](budgets-and-rate-limits.md) · [alerts.md](alerts.md) |
| **Observability & audit** | Enable Prometheus (with auth token), OTLP/Langfuse, audit retention, and backups | [observability.md](observability.md) · [compliance.md](compliance.md) · [operations.md](operations.md) |

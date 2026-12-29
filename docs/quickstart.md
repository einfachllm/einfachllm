# Quickstart: deploy and send your first request

Get einfachllm running, sign in with your master key, connect a model provider,
create your first model and API key, and send a real request. Plan about
15 minutes.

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
   - an API key from a provider with an OpenAI-compatible API, such as Mistral
     or OpenAI. Anthropic, Azure, Bedrock and Vertex are added after the setup,
     on the **Providers** page.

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
into `~/.local`):

```bash
curl -fsSL https://raw.githubusercontent.com/einfachllm/einfachllm/main/install.sh | sh
```

Then start the gateway. If you would rather pick the first provider in the
terminal, do the [guided setup](#optional-guided-setup-in-the-terminal) first;
it only works before the first start.

```bash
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
(printed once in the terminal; use it right away or let the setup guide create
another), and opens the admin UI at `http://127.0.0.1:8000/admin/app`. Later
starts leave existing files untouched.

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

It asks who uses the gateway (single, team, enterprise, or page by page; see
[the sets](#who-uses-this-gateway)), one provider (Ollama, LM Studio, OpenRouter
or OpenCode Zen) and its models. Local providers are detected; a cloud key is typed hidden, checked with the provider
and stored in an owner-only file, never in the config. On Windows, put the key
in an environment variable, pass its name with `--provider-key-env`, and keep
the variable set for `serve`. OpenRouter and OpenCode run in North America, and
their prices are taken over in USD.

`init` only prepares a new install. Once `serve` has run, add providers in the
admin UI. The browser setup in section 3 then starts with your provider and
models already there. For scripts, every answer has a flag:

```bash
einfachllm init --pages single --provider openrouter \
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

Write a strong master key (at least 32 characters) to a `.env` file next to
`docker-compose.yml`. If you want to use OpenAI, add `OPENAI_API_KEY=sk-...` to
the same file:

```bash
grep -qs ^EINFACHLLM_MASTER_KEY= .env ||
  echo "EINFACHLLM_MASTER_KEY=$(head -c 32 /dev/urandom | base64)" >> .env
```

Start the stack (Postgres 16 + locally built gateway + nginx load balancer on
`:8000`). The first start compiles the gateway, so it takes a while:

```bash
docker compose up --build
```

The sample configuration creates an example organization (Acme GmbH, with two
teams), the provider `openai` and the model `cloud-large`. It also puts a
**Sign in with your organization** button on the login page; that button works
only with the Keycloak overlay, so ignore it for now.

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
- **Docker Compose:** copy `EINFACHLLM_MASTER_KEY` from your `.env` file. Once
  SSO or a personal admin login works, we recommend a
  [separate encryption key](admin-auth.md#running-without-a-master-key), so that
  you can turn the master key off.

Now sign in to the admin console:

1. Verify the gateway is up (`curl http://127.0.0.1:8000/health`) and open `http://127.0.0.1:8000/admin/app`.
2. On the login page, choose the **Master key** tab. On a fresh install it is already selected.
3. Paste the master key and click **Sign in**. On a fresh install, the console opens the guided **Setup guide** (`/admin/app/setup`) automatically.

> Keep the master key for admin console access only — never put it in
> application code. Applications authenticate with `ein_…` API keys created in
> Step 3 below.

## 3. Set up your first provider, model, and API key

The **Setup guide** walks through four steps — no YAML editing required.

### Who uses this gateway?

The first page asks this above the provider. Pick a set and the navigation
changes at once:

| Set | Pages it shows |
| --- | --- |
| **Single** | Everything except the Team and Enterprise pages below |
| **Team** | Single, plus users, teams, policies, governance and audit |
| **Enterprise** | All pages: Team, plus organizations, compliance and hardware |

A new install starts with Enterprise. The sets only hide pages; they switch
nothing off and change no permission. You can switch sets or tick single pages
later under **Settings → Pages in the navigation**.

### Step 1 — Provider

The first start already created a provider, so one is selected under **Existing
provider**. If it is the one you want, for example the Ollama that `serve` found
or the provider you chose in `init`, click **Next →** and go to Step 2.

Otherwise pick **Add a provider…** in that list:

1. Choose a **Provider type** (**Ollama**, **vLLM**, or **Custom OpenAI-compatible provider** for Mistral, OpenAI and others).
2. Enter a **Provider ID** that is not in the list yet (e.g. `mistral`) and the **Provider URL**, e.g. `https://api.mistral.ai`. A trailing `/v1` is removed automatically.
   - **Gateway in Docker, Ollama on the host:** `localhost` is the container itself, so the existing `ollama` entry does not work. Add a provider with the ID `ollama-host` and the URL `http://host.docker.internal:11434`. On Linux, also start the container with `--add-host=host.docker.internal:host-gateway`, and let Ollama listen on an address the container can reach (`OLLAMA_HOST`; by default it only listens on `127.0.0.1`).
3. Select the actual **Provider location**:
   - `On-prem` — self-hosted runtime on your own servers
   - `Europe`, `North America`, `Asia`, … — the continent the cloud endpoint runs in

   All regions are open by default. You can close regions later under **Settings → Open regions (default)** or per organization.
4. Provide the **Provider API key** (optional for local runtimes):
   - By default, the gateway stores the key encrypted in the database (or in its private local secret store on single-node SQLite) — never in browser storage or YAML.
   - Alternatively, switch **Provider credential source** to **Environment or secret reference** and enter `${MY_PROVIDER_KEY}` if the secret is already exported in the gateway environment.
5. Click **Save provider and continue**.

### Step 2 — Model

If the right model is already selected under **Existing gateway model**, click
**Next →**. Otherwise pick **Add a model…** there (a new provider shows the form
right away):

1. Click **Check connection and discover models** to test the provider connection and fetch its available model IDs.
2. Pick a discovered model (or type the exact **Upstream model name** manually) and choose a **Gateway model name** (the model ID your apps will send in requests, e.g. `llama-local` or `gpt-4o-mini`).
3. Configure billing / pricing:
   - **Flat-rate / subscription model:** tick **Subscription (flat rate)** — per-token prices can stay empty.
   - **Pay-as-you-go cloud model:** enter **Input price** and **Output price** per 1M tokens so cost reports and budgets track spend accurately (or confirm the unpriced notice if you want to add prices later on the **Models** page).
   - **Local model:** leave prices empty.
4. Click **Save model and continue**.

### Step 3 — Application access

1. Choose the **Team** and **Key owner** (on a fresh `serve` install, `Default` and `me` are preselected; with Docker Compose, the example teams are listed; if no team exists yet, the wizard lets you create a workspace right here) and give the key a name (e.g. `first-app`).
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

To connect Claude Code, Codex, Gemini CLI, Cursor or an MCP client, open
**Keys**, choose the key and copy the settings under **Connect a client**. The
same block appears when you create a key there. When you give a key to a
colleague, also send them the base URL and the
[end-user handbook](../site/handbook/index.md).

Other built-in surfaces (same auth, region rules, budgets, and metering):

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
- **Request denied (`403` / `429`):** if a provider's region is closed to your organization, open it for the organization (**Organizations** page) — or, if the organization follows the deployment default (no explicit `allowed_regions` list), open it deployment-wide (**Settings → Open regions (default)**) or clear the organization's list first; also check model allowlists, budgets, and rate limits (see [api.md](api.md#error-envelope)). `access_suspended` means an admin stopped the team or organization: **Resume access** on its page lifts it.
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
| **Emergencies** | Know the **Stop access** button on the team and organization pages: it refuses every key there at once and revokes nothing | [operations.md](operations.md#emergency-stop) |
| **Observability & audit** | Enable Prometheus (with auth token), OTLP/Langfuse, audit retention, and backups | [observability.md](observability.md) · [compliance.md](compliance.md) · [operations.md](operations.md) |

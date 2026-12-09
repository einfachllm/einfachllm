# Security Policy

einfachllm sits on the authentication and authorization path for LLM traffic and
holds hashed API keys, audit records, and spend data. Vulnerability reports are
taken seriously.

## Supported versions

Pre-1.0, only the latest minor release receives security fixes.

| Version | Supported |
| --- | --- |
| 0.3.x | yes |
| < 0.3 | no |

## Reporting a vulnerability

**Do not open a public issue.**

Use GitHub's private vulnerability reporting: the **Security** tab of this
repository → **Report a vulnerability**. That opens a private advisory visible
only to you and the maintainers.

Useful reports include the affected version or commit, a description of the
impact, and the smallest reproduction you can manage — a curl command against a
local `docker compose up` is ideal.

You will get an acknowledgement within 72 hours and an assessment within seven
days. If a report is confirmed, we aim to ship a fix in the next patch release
and credit you in the advisory unless you prefer otherwise. Please give us 90
days before public disclosure, or less if a fix ships sooner.

## In scope

- Authentication or authorization bypass on any `/v1`, `/admin`, `/scim`,
  `/mcp`, or `/a2a` route.
- Cross-tenant access to an A2A task, context, or artifact belonging to another
  team.
- Sovereignty bypass: routing to a provider, MCP server, agent or SaaS
  guardrail in a region the caller's organization has not opened.
- Budget or rate-limit bypass.
- Leakage of API keys, prompt or response content, or another tenant's data.
- Audit log tampering that the hash chain fails to detect.
- Privilege escalation across orgs, teams, or RBAC roles.

## Out of scope

- Anything requiring the master key or an admin credential you were legitimately
  given — that is the documented trust model, not a bypass.
- Running `/metrics` with `observability.exporters.prometheus.require_auth:
  false` on a network-reachable port. The endpoint requires a bearer token by
  default and operators may open it deliberately; see
  [`docs/observability.md`](docs/observability.md).
- Vulnerabilities in an upstream LLM provider, or in a dependency without a
  demonstrated path to exploit through this gateway.
- Findings from automated scanners with no demonstrated impact.
- Denial of service through sheer request volume against an unprotected
  deployment.

## Verifying a release

Releases are built by `.github/workflows/build-release.yml` from the tagged
commit and signed keylessly with the workflow's own GitHub OIDC identity (no
long-lived key exists). Replace `X.Y.Z` with the version.

Container image (multi-arch; signature, SBOM and provenance are on the digest):

```bash
cosign verify ghcr.io/einfachllm/einfachllm:X.Y.Z \
  --certificate-identity "https://github.com/einfachllm/einfachllm/.github/workflows/build-release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/einfachllm/einfachllm:X.Y.Z --repo einfachllm/einfachllm
```

Deploy by the digest you verified (`ghcr.io/einfachllm/einfachllm@sha256:…`),
not by a tag: a tag can be moved after you checked it.

Release archives — `install.sh` checks each download against `SHA256SUMS`;
these commands check that `SHA256SUMS` itself came from the release workflow:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/einfachllm/einfachllm/.github/workflows/build-release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify einfachllm-X.Y.Z-linux-x86_64.tar.gz --repo einfachllm/einfachllm
```

Releases up to and including 0.3.0 carry no signatures or attestations.

## Deployment hardening

The gateway is self-hosted, so several controls are the operator's. See
[`docs/operations.md`](docs/operations.md) and
[`docs/deploy-kubernetes.md`](docs/deploy-kubernetes.md); the short list:

- Terminate TLS in front of the gateway and set `FORWARDED_ALLOW_IPS` to that
  proxy only. Never `*` — it lets a client spoof its source IP and defeat a
  key's IP allowlist.
- Keep `/metrics` off the public network.
- Serve the console over HTTPS with `access.login.session_cookie_secure: true`
  (the default): the session cookie is then `Secure` and every response
  carries `Strict-Transport-Security`. Every response also carries
  `X-Content-Type-Options: nosniff`; the admin SPA and the documentation
  site — which share the admin origin — add a Content-Security-Policy that
  allows scripts from this origin and exactly the page's own inline scripts
  (by hash), refuses framing (`frame-ancestors 'none'`, `X-Frame-Options:
  DENY`) and sends a same-origin `Referrer-Policy`. A reverse proxy in front
  should pass these headers through rather than replace them.
- Supply secrets through the environment or a secret backend, never in YAML.
- Let `einfachllm migrate` (the chart's init container) run before rolling a new version; the binary refuses a schema it does not know rather than guessing.
- Restrict the pods' egress with the chart's `networkPolicy` to the
  providers, MCP servers and sinks you actually use. The gateway itself only
  refuses the one destination no upstream may ever be: every outbound client
  whose target comes from editable configuration (providers, MCP, A2A,
  guardrails, SSO, alert webhook, SIEM, Langfuse) drops a connection to a
  cloud instance-metadata or link-local address (`169.254.0.0/16`,
  `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`) before the request is
  written, judged on the address actually connected — so an IP literal, a
  name resolving there, a redirect hop and DNS rebinding are all covered — and
  follows redirects only within the configured origin. The OTLP endpoint,
  dialled by the exporter's own client, is checked once at startup. Private
  networks stay reachable: on-prem models live there, and narrowing them is
  the NetworkPolicy's job.

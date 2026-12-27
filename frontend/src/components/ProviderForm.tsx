import { useState } from "react";
import { BudgetPicker, LimitPicker } from "./PolicyPickers";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type CatalogEntry, type ConfigItem } from "../api";
import { isSecretReference, isStoredReference, secretStorage } from "../lib/secretStorage";
import { Checkbox, Field, FormSection, Input, SecretInput, Select, Textarea, ToggleChip } from "./ui";
import { Form, FormActions, FormHeader, isDirty, metadataSpecs, secretVar, useUnsavedGuard } from "./form";
import { useT } from "../lib/i18n";
import { normalizeRegion, regionLabelKey } from "../lib/regions";
import { RegionNotice, RegionSelect } from "./RegionPicker";
import { publish, writeErrorMessage } from "../lib/publish";

// Add / edit one routing.providers entry. Providers used to be a read-only
// table, so the only way to add one was hand-writing YAML on the Config page —
// which is exactly what a single developer has no appetite for.
//
// The form posts the entry as JSON; the server merges it into the metadata
// draft and leaves every other entry alone. `entry.api_key` is never a
// literal: either the key itself goes to the server's local secret store
// (where one exists — the entry then holds a ${local:…} reference), or the
// field holds a ${ENV_VAR} / secret-manager reference. The GET returns the
// unresolved reference, so editing round-trips it rather than a secret.

const TYPES = ["local", "cloud"] as const;
const PROTOCOLS = [
  "",
  "openai",
  "anthropic",
  "bedrock",
  "bedrock_converse",
  "azure",
  "vertex",
] as const;
// An `azure` provider's Microsoft Entra ID service principal; the server
// refuses them on any other protocol, so leaving `azure` removes them.
// The principal's entry-carried fields; the client secret is staged through
// the body param instead (like api_key), so it is not written from the loop.
const AZURE_ENTRY_FIELDS = [
  "azure_tenant_id",
  "azure_client_id",
  "azure_authority_host",
] as const;
// Everything a protocol exit removes, staged secret included.
const AZURE_FIELDS = [...AZURE_ENTRY_FIELDS, "azure_client_secret"] as const;
// Bedrock SigV4 fields; the server refuses them on any other protocol, so
// leaving `bedrock` / `bedrock_converse` removes them.
const BEDROCK_FIELDS = [
  "aws_region",
  "aws_access_key_id",
  "aws_secret_access_key",
  "aws_session_token",
] as const;

function isBedrockProtocol(protocol: string): boolean {
  return protocol === "bedrock" || protocol === "bedrock_converse";
}

interface ProviderDraft {
  id: string;
  type: string;
  region: string;
  base_url: string;
  // "local": api_key is the plaintext key the server stores (empty keeps the
  // stored one); "reference": api_key is the reference itself.
  credentialMode: "local" | "reference";
  api_key: string;
  // The server-written reference of an already stored key, kept so a form
  // that cannot offer storage still round-trips it instead of dropping it.
  stored_ref: string;
  protocol: string;
  // protocol "anthropic" only: requests carry the caller's own Claude login,
  // so the provider has no key of its own.
  claude_login_passthrough: boolean;
  max_concurrency: string;
  // The provider scope of the conjunction: a rate policy (its rpm counts
  // every request this provider serves) and a budget policy over its spend.
  limit_policy: string;
  budget_policy: string;
  // protocol "azure" only: the resource key (api_key, sent as `api-key`) or
  // an Entra ID service principal. The client secret is staged like the key:
  // in "local" mode the plaintext goes to the server's credential store
  // through the body param and the entry keeps its reference; in "reference"
  // mode the field itself holds the ${ENV_VAR} / secret-manager reference.
  azureAuth: "key" | "entra";
  azure_tenant_id: string;
  azure_client_id: string;
  azureSecretMode: "local" | "reference";
  azure_client_secret: string;
  // The stored secret's server-written reference, kept across an edit that
  // does not paste a new secret (mirrors `stored_ref` for api_key).
  azure_stored_ref: string;
  azure_authority_host: string;
  // protocol "vertex" only: the Google service-account key JSON. The gateway
  // mints the OAuth bearer from it itself, so no API key is sent alongside.
  google_service_account_json: string;
  // The stored service-account key's reference, kept across an edit that does
  // not paste a new key (mirrors `stored_ref` for api_key).
  google_stored_ref: string;
  // protocol "bedrock" / "bedrock_converse" only: AWS SigV4 credentials.
  aws_region: string;
  aws_access_key_id: string;
  aws_secret_access_key: string;
  aws_session_token: string;
}

function draftFrom(item: ConfigItem | null): ProviderDraft {
  const value = (key: string) => {
    const raw = item?.[key];
    return raw == null ? "" : String(raw);
  };
  return {
    id: value("id"),
    type: value("type") || "cloud",
    region: value("region") ? normalizeRegion(value("region")) : "eu",
    base_url: value("base_url"),
    // A stored key is offered for replacement, never shown; a typed reference
    // is shown as such; a new key defaults to server storage (where it
    // exists), since a new env var would need a restart.
    credentialMode: item?.api_key && !isStoredReference(item.api_key) ? "reference" : "local",
    api_key: isStoredReference(item?.api_key) ? "" : value("api_key"),
    stored_ref: isStoredReference(item?.api_key) ? value("api_key") : "",
    protocol: value("protocol"),
    claude_login_passthrough: item?.claude_login_passthrough === true,
    max_concurrency: value("max_concurrency"),
    limit_policy: value("limit_policy"),
    budget_policy: value("budget_policy"),
    azureAuth: item?.azure_tenant_id || item?.azure_client_id ? "entra" : "key",
    azure_tenant_id: value("azure_tenant_id"),
    azure_client_id: value("azure_client_id"),
    // Same rule as the key: a stored secret is offered for replacement, never
    // shown; an operator-typed reference stays visible and editable.
    azureSecretMode:
      item?.azure_client_secret && !isStoredReference(item.azure_client_secret)
        ? "reference"
        : "local",
    azure_client_secret: isStoredReference(item?.azure_client_secret)
      ? ""
      : value("azure_client_secret"),
    azure_stored_ref: isStoredReference(item?.azure_client_secret)
      ? value("azure_client_secret")
      : "",
    azure_authority_host: value("azure_authority_host"),
    google_service_account_json: isStoredReference(item?.google_service_account_json)
      ? ""
      : value("google_service_account_json"),
    google_stored_ref: isStoredReference(item?.google_service_account_json)
      ? value("google_service_account_json")
      : "",
    aws_region: value("aws_region"),
    aws_access_key_id: value("aws_access_key_id"),
    aws_secret_access_key: value("aws_secret_access_key"),
    aws_session_token: value("aws_session_token"),
  };
}

// The fields this form renders. Everything else a provider may carry —
// per-provider timeouts, degraded_after_seconds, cache_ratio, the aws_*
// credentials — is none of the form's business, and the server merges
// rather than replaces so those survive an edit here.
function toEntry(draft: ProviderDraft): {
  entry: ConfigItem;
  remove: string[];
  apiKey?: string;
  googleServiceAccountJson?: string;
  azureClientSecret?: string;
} {
  const entry: ConfigItem = {
    id: draft.id.trim(),
    type: draft.type,
    region: draft.region,
    base_url: draft.base_url.trim(),
  };
  const remove: string[] = [];
  // An emptied optional field is a removal, not an empty string: the schema
  // would reject the blank, and leaving it would silently keep the old value.
  const optional = (field: string, value: string | number | undefined) => {
    if (value === undefined || value === "") remove.push(field);
    else entry[field] = value;
  };
  let apiKey: string | undefined;
  let googleServiceAccountJson: string | undefined;
  let azureClientSecret: string | undefined;
  const entra = draft.protocol === "azure" && draft.azureAuth === "entra";
  const vertex = draft.protocol === "vertex";
  const bedrock = isBedrockProtocol(draft.protocol);
  const claudeLogin = draft.protocol === "anthropic" && draft.claude_login_passthrough;
  if (entra) {
    // The principal replaces the key: the server refuses both at once.
    remove.push("api_key", ...BEDROCK_FIELDS);
    for (const field of AZURE_ENTRY_FIELDS) optional(field, draft[field].trim());
    // Mirrors api_key: the pasted secret goes to the server's credential store
    // through the body param and the entry keeps only its reference; empty on
    // an edit keeps the stored secret. In reference mode the field itself is
    // the ${ENV_VAR} / secret-manager reference the entry carries.
    if (draft.azureSecretMode === "local") {
      if (draft.azure_client_secret.trim()) azureClientSecret = draft.azure_client_secret.trim();
    } else {
      optional(
        "azure_client_secret",
        draft.azure_client_secret.trim() || draft.azure_stored_ref,
      );
    }
  } else if (vertex) {
    // The service-account key replaces api_key: the server refuses api_key
    // on vertex, so a provider switched to vertex drops its old key.
    remove.push("api_key", ...AZURE_FIELDS, ...BEDROCK_FIELDS);
  } else if (bedrock) {
    // Bedrock authenticates via SigV4 with aws_* fields and refuses api_key.
    remove.push("api_key", ...AZURE_FIELDS);
    for (const field of BEDROCK_FIELDS) optional(field, draft[field].trim());
  } else if (claudeLogin) {
    // The caller's login replaces the key: the server refuses both at once.
    remove.push("api_key", ...AZURE_FIELDS, ...BEDROCK_FIELDS);
  } else {
    if (draft.credentialMode === "local") {
      // Empty keeps the stored key; the server writes the new reference.
      if (draft.api_key.trim()) apiKey = draft.api_key.trim();
    } else {
      optional("api_key", draft.api_key.trim() || draft.stored_ref);
    }
    remove.push(...AZURE_FIELDS, ...BEDROCK_FIELDS);
  }
  // The service-account key is a staged secret, never the entry: the pasted
  // JSON goes to the server's credential store through the body param and the
  // entry keeps only its reference (mirrors api_key); on any other protocol,
  // or an emptied edit, it is a removal. Empty on an edit keeps the stored key.
  if (vertex) {
    if (draft.google_service_account_json.trim()) {
      googleServiceAccountJson = draft.google_service_account_json.trim();
    } else if (draft.google_stored_ref) {
      entry.google_service_account_json = draft.google_stored_ref;
    }
  } else {
    remove.push("google_service_account_json");
  }
  optional("protocol", draft.protocol);
  if (claudeLogin) entry.claude_login_passthrough = true;
  else remove.push("claude_login_passthrough");
  const concurrency = Number(draft.max_concurrency);
  optional(
    "max_concurrency",
    draft.max_concurrency.trim() && Number.isFinite(concurrency) && concurrency > 0
      ? concurrency
      : "",
  );
  optional("limit_policy", draft.limit_policy.trim());
  optional("budget_policy", draft.budget_policy.trim());
  return { entry, remove, apiKey, googleServiceAccountJson, azureClientSecret };
}

export function ProviderForm({
  existing,
  revision,
  canReload,
  onClose,
}: {
  existing: ConfigItem | null; // null = add, otherwise edit that entry
  revision: string | undefined; // the version this form was filled from
  canReload: boolean;
  onClose: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const editing = existing !== null;
  const [initial] = useState<ProviderDraft>(() => draftFrom(existing));
  const [draft, setDraft] = useState<ProviderDraft>(initial);
  // The routing tier follows the region (on-prem → local) until the operator
  // picks one: a self-hosted runtime in an EU datacentre is region `eu` and
  // tier `local`, so the two are related but not the same field.
  const [tierTouched, setTierTouched] = useState(editing);
  // Storage is offered only where the server says it has one (a private local
  // store, or encryption under the master key); the check needs reload:write,
  // so without it the form falls back to references.
  const checks = useQuery({
    queryKey: ["setup-checks"],
    queryFn: api.setupChecks,
    enabled: canReload,
    retry: false,
  });
  const storage = secretStorage(checks.data);
  const localAvailable = storage !== null;
  const credentialMode = localAvailable ? draft.credentialMode : "reference";
  // The client secret stages like the key: without a server-side store there
  // is nothing to paste into, so the field is a reference.
  const azureSecretMode = localAvailable ? draft.azureSecretMode : "reference";
  const catalog = useQuery({ queryKey: ["catalog"], queryFn: api.catalog, enabled: !editing });

  const set = (patch: Partial<ProviderDraft>) => setDraft((d) => ({ ...d, ...patch }));
  const leave = useUnsavedGuard(isDirty(initial, draft));

  // Picking a catalog provider fills in everything but the env var name, which
  // is the difference between "one click" and "read three docs pages first".
  const prefill = (entry: CatalogEntry) => {
    setTierTouched(false);
    set({
      id: entry.id,
      type: entry.region === "local" ? "local" : "cloud",
      region: entry.region,
      base_url: entry.base_url,
      api_key:
        entry.region === "local" || credentialMode === "local"
          ? ""
          : `\${${entry.id.replace(/-/g, "_").toUpperCase()}_API_KEY}`,
    });
  };

  const request = () =>
    toEntry({
      ...draft,
      credentialMode,
      azureSecretMode,
    });

  const save = useMutation({
    mutationFn: async () => {
      const { entry, remove, apiKey, googleServiceAccountJson, azureClientSecret } = request();
      if (editing) {
        await api.updateConfigItem("providers", draft.id.trim(), entry, remove, revision, apiKey, googleServiceAccountJson, azureClientSecret);
      } else {
        await api.createConfigItem("providers", entry, revision, apiKey, googleServiceAccountJson, azureClientSecret);
      }
      // Written and applied in one action: a draft that is saved but not
      // published is not what the gateway serves.
      await publish(canReload);
    },
    // Also after a refused publish: the draft (and its revision) changed.
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["providers"] });
      qc.invalidateQueries({ queryKey: ["config-items", "providers"] });
      qc.invalidateQueries({ queryKey: ["config-files"] });
    },
    onSuccess: onClose,
  });

  // The same requests, for "Copy as curl": staged secrets become $VARIABLES.
  const curl = () => {
    const { entry, remove, apiKey, googleServiceAccountJson, azureClientSecret } = request();
    const stem = draft.id.trim() || "provider";
    // A literal typed where a reference belongs never reaches the clipboard
    // either: it is exported as the same $VARIABLE a staged secret gets.
    for (const [field, suffix] of [
      ["api_key", "API_KEY"],
      ["azure_client_secret", "CLIENT_SECRET"],
      ["aws_secret_access_key", "AWS_SECRET_ACCESS_KEY"],
      ["aws_session_token", "AWS_SESSION_TOKEN"],
    ] as const) {
      const value = entry[field];
      if (typeof value === "string" && !isSecretReference(value)) entry[field] = secretVar(`${stem}_${suffix}`);
    }
    const body: Record<string, unknown> = { entry };
    if (editing) body.remove = remove;
    if (apiKey) body.api_key = secretVar(`${stem}_API_KEY`);
    if (googleServiceAccountJson) body.google_service_account_json = secretVar(`${stem}_SA_JSON`);
    if (azureClientSecret) body.azure_client_secret = secretVar(`${stem}_CLIENT_SECRET`);
    return metadataSpecs("providers", editing ? draft.id.trim() : null, body, revision, canReload);
  };

  const entra = draft.protocol === "azure" && draft.azureAuth === "entra";
  const vertex = draft.protocol === "vertex";
  const bedrock = isBedrockProtocol(draft.protocol);
  const claudeLogin = draft.protocol === "anthropic" && draft.claude_login_passthrough;
  // A secret is present either as a freshly pasted one or as the stored one an
  // edit keeps (mirrors the api_key field, which the server never requires the
  // form to resend). Without one, the server refuses the incomplete principal.
  const azureSecretValue = draft.azure_client_secret.trim() || draft.azure_stored_ref;
  const errors = {
    id: draft.id.trim() === "" ? t("providerForm.errId") : null,
    base_url:
      draft.base_url.trim() === ""
        ? t("providerForm.errBaseUrl")
        : !/^https?:\/\//i.test(draft.base_url.trim())
          ? t("providerForm.errUrlScheme")
          : null,
    azure_tenant_id: entra && draft.azure_tenant_id.trim() === "" ? t("form.fieldRequired") : null,
    azure_client_id: entra && draft.azure_client_id.trim() === "" ? t("form.fieldRequired") : null,
    azure_client_secret: entra && azureSecretValue === "" ? t("form.fieldRequired") : null,
    // A vertex provider has no credential but its service-account key: a
    // pasted one, or the stored one an edit keeps.
    google:
      vertex && draft.google_service_account_json.trim() === "" && draft.google_stored_ref === ""
        ? t("providerForm.errSaJson")
        : null,
    aws_region: bedrock && draft.aws_region.trim() === "" ? t("form.fieldRequired") : null,
    aws_access_key_id:
      bedrock && draft.aws_access_key_id.trim() === "" ? t("form.fieldRequired") : null,
    aws_secret_access_key:
      bedrock && draft.aws_secret_access_key.trim() === "" ? t("form.fieldRequired") : null,
  };
  const valid = Object.values(errors).every((e) => e === null);
  const error = save.isError ? writeErrorMessage(save.error, t, "modelForms.saveFailed") : null;
  const limitsSet = [draft.max_concurrency, draft.limit_policy, draft.budget_policy].filter(
    (v) => v.trim() !== "",
  ).length;
  // `openai` is what the default already speaks; it is offered as its own
  // entry only to an entry that already names it, so nothing silently changes.
  const protocols = PROTOCOLS.filter((p) => p !== "openai" || draft.protocol === "openai");

  return (
    <Form
      valid={valid}
      onSubmit={() => save.mutate()}
      className="max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={editing ? t("providerForm.edit", { id: draft.id }) : t("providerForm.add")}
    >
      <FormHeader
        title={editing ? t("providerForm.edit", { id: draft.id }) : t("providerForm.add")}
        onClose={() => leave(onClose)}
        pending={save.isPending}
      />

      {!editing && (catalog.data ?? []).length > 0 && (
        <div className="border-b border-line-soft px-4 py-3">
          <span className="text-xs text-ink-70">{t("providerForm.fromCatalog")}</span>
          <div className="mt-1.5 flex flex-wrap gap-2">
            {(catalog.data ?? []).map((entry) => (
              <ToggleChip
                key={entry.id}
                pressed={draft.id === entry.id && draft.base_url === entry.base_url}
                title={entry.note}
                onToggle={() => prefill(entry)}
              >
                {entry.name} <span className="ml-1 opacity-70">{entry.country}</span>
              </ToggleChip>
            ))}
          </div>
        </div>
      )}

      <FormSection title={t("providerForm.sectionConnection")}>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field
            label={t("providerForm.id")}
            required
            error={errors.id}
            hint={editing ? t("providerForm.idFixed") : t("providerForm.idHint")}
          >
            <Input
              value={draft.id}
              onChange={(e) => set({ id: e.target.value })}
              placeholder={t("providerForm.idPlaceholder")}
              disabled={editing}
            />
          </Field>
          <Field label={t("providerForm.region")} required>
            <RegionSelect
              value={draft.region}
              onChange={(region) =>
                set(
                  tierTouched
                    ? { region }
                    : { region, type: region === "local" ? "local" : "cloud" },
                )
              }
            />
          </Field>
          <Field label={t("providerForm.type")} required hint={t("providerForm.typeHint")}>
            <Select
              value={draft.type}
              onChange={(e) => {
                setTierTouched(true);
                set({ type: e.target.value });
              }}
            >
              {TYPES.map((value) => (
                <option key={value} value={value}>
                  {value === "local" ? t("providerForm.typeLocal") : t("providerForm.typeCloud")}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            className="sm:col-span-2"
            label={t("providerForm.baseUrl")}
            required
            error={errors.base_url}
            hint={
              draft.protocol === "azure"
                ? t("providerForm.azureBaseUrlHint")
                : draft.protocol === "vertex"
                  ? t("providerForm.vertexBaseUrlHint")
                  : undefined
            }
          >
            <Input
              value={draft.base_url}
              inputMode="url"
              spellCheck={false}
              onChange={(e) => set({ base_url: e.target.value })}
              placeholder={
                draft.protocol === "azure"
                  ? "e.g. https://<resource>.openai.azure.com/openai/v1"
                  : draft.protocol === "vertex"
                    ? "e.g. https://<region>-aiplatform.googleapis.com/v1/projects/<project>/locations/<region>"
                    : "e.g. https://api.mistral.ai"
              }
            />
          </Field>
          <Field label={t("providerForm.protocol")}>
            <Select value={draft.protocol} onChange={(e) => set({ protocol: e.target.value })}>
              {protocols.map((value) => (
                <option key={value} value={value}>
                  {value ? (PROTOCOL_LABELS[value] ?? value) : t("providerForm.protocolDefault")}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <RegionNotice region={draft.region} />
      </FormSection>

      <FormSection title={t("providerForm.sectionCredentials")} optional={!entra && !vertex}>
        {draft.protocol === "azure" && (
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={t("providerForm.azureAuth")}>
              <Select
                value={draft.azureAuth}
                onChange={(e) => set({ azureAuth: e.target.value as ProviderDraft["azureAuth"] })}
              >
                <option value="key">{t("providerForm.azureAuthKey")}</option>
                <option value="entra">{t("providerForm.azureAuthEntra")}</option>
              </Select>
            </Field>
          </div>
        )}

        {entra && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label={t("providerForm.azureTenantId")} required error={errors.azure_tenant_id}>
                <Input
                  value={draft.azure_tenant_id}
                  onChange={(e) => set({ azure_tenant_id: e.target.value })}
                  placeholder="00000000-0000-0000-0000-000000000000"
                />
              </Field>
              <Field label={t("providerForm.azureClientId")} required error={errors.azure_client_id}>
                <Input
                  value={draft.azure_client_id}
                  onChange={(e) => set({ azure_client_id: e.target.value })}
                  placeholder="00000000-0000-0000-0000-000000000000"
                />
              </Field>
              {localAvailable && (
                <Field label={t("providerForm.azureSecretMode")}>
                  <Select
                    value={azureSecretMode}
                    onChange={(e) =>
                      set({
                        azureSecretMode: e.target.value as ProviderDraft["azureSecretMode"],
                        azure_client_secret: "",
                      })
                    }
                  >
                    <option value="local">
                      {storage === "encrypted"
                        ? t("guided.encryptedSecret")
                        : t("guided.localSecret")}
                    </option>
                    <option value="reference">{t("guided.reference")}</option>
                  </Select>
                </Field>
              )}
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field
                className="sm:col-span-2"
                label={
                  azureSecretMode === "local"
                    ? t("providerForm.azureClientSecretPlain")
                    : t("providerForm.azureClientSecret")
                }
                required
                error={errors.azure_client_secret}
                hint={
                  azureSecretMode !== "local"
                    ? t("providerForm.azureClientSecretRefHint")
                    : storage === "encrypted"
                      ? t("providerForm.azureSecretEncryptedHint")
                      : t("providerForm.azureSecretLocalHint")
                }
              >
                {azureSecretMode === "local" ? (
                  <SecretInput
                    value={draft.azure_client_secret}
                    onChange={(e) => set({ azure_client_secret: e.target.value })}
                    placeholder={
                      editing && isStoredReference(existing?.azure_client_secret)
                        ? t("providerForm.keepSecret")
                        : ""
                    }
                  />
                ) : (
                  <Input
                    autoComplete="off"
                    value={draft.azure_client_secret}
                    onChange={(e) => set({ azure_client_secret: e.target.value })}
                    placeholder="${AZURE_CLIENT_SECRET}"
                  />
                )}
              </Field>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field
                className="sm:col-span-2"
                label={t("providerForm.azureAuthorityHost")}
                hint={t("providerForm.azureEntraHint")}
              >
                <Input
                  value={draft.azure_authority_host}
                  onChange={(e) => set({ azure_authority_host: e.target.value })}
                  placeholder="e.g. https://login.microsoftonline.com"
                />
              </Field>
            </div>
          </>
        )}

        {vertex && (
          <div className="grid gap-3 sm:grid-cols-3">
            <Field
              className="sm:col-span-2"
              label={t("providerForm.googleServiceAccountJson")}
              required
              error={errors.google}
              hint={t("providerForm.googleServiceAccountJsonHint")}
            >
              <Textarea
                autoComplete="off"
                spellCheck={false}
                rows={6}
                value={draft.google_service_account_json}
                onChange={(e) => set({ google_service_account_json: e.target.value })}
                // The field label names the key type; spelling out
                // "type": "service_account" here makes image secret scanners
                // (Trivy's gcp-service-account rule) flag the bundled SPA.
                placeholder={'{\n  "type": "…",\n  "client_email": "…",\n  "private_key": "…"\n}'}
                className="font-mono text-xs"
              />
            </Field>
          </div>
        )}

        {bedrock && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field
                label={t("providerForm.awsRegion")}
                required
                error={errors.aws_region}
                hint={t("providerForm.awsRegionHint")}
              >
                <Input
                  value={draft.aws_region}
                  onChange={(e) => set({ aws_region: e.target.value })}
                  placeholder="e.g. eu-central-1"
                />
              </Field>
              <Field
                label={t("providerForm.awsAccessKeyId")}
                required
                error={errors.aws_access_key_id}
                hint={t("providerForm.awsSecretRefHint")}
              >
                <Input
                  autoComplete="off"
                  value={draft.aws_access_key_id}
                  onChange={(e) => set({ aws_access_key_id: e.target.value })}
                  placeholder="${AWS_ACCESS_KEY_ID}"
                />
              </Field>
              <Field
                label={t("providerForm.awsSecretAccessKey")}
                required
                error={errors.aws_secret_access_key}
                hint={t("providerForm.awsSecretRefHint")}
              >
                <Input
                  autoComplete="off"
                  value={draft.aws_secret_access_key}
                  onChange={(e) => set({ aws_secret_access_key: e.target.value })}
                  placeholder="${AWS_SECRET_ACCESS_KEY}"
                />
              </Field>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field
                className="sm:col-span-2"
                label={t("providerForm.awsSessionToken")}
                hint={t("providerForm.awsSessionTokenHint")}
              >
                <Input
                  autoComplete="off"
                  value={draft.aws_session_token}
                  onChange={(e) => set({ aws_session_token: e.target.value })}
                  placeholder="${AWS_SESSION_TOKEN}"
                />
              </Field>
            </div>
          </>
        )}

        {draft.protocol === "anthropic" && (
          <Checkbox
            label={t("providerForm.claudeLogin")}
            hint={t("providerForm.claudeLoginHint")}
            checked={draft.claude_login_passthrough}
            onChange={(checked) => set({ claude_login_passthrough: checked })}
          />
        )}

        {!entra && !vertex && !bedrock && !claudeLogin && (
          <div className="grid gap-3 sm:grid-cols-3">
            {localAvailable && (
              <Field label={t("providerForm.credentialMode")}>
                <Select
                  value={credentialMode}
                  onChange={(e) =>
                    set({
                      credentialMode: e.target.value as ProviderDraft["credentialMode"],
                      api_key: "",
                    })
                  }
                >
                  <option value="local">
                    {storage === "encrypted" ? t("guided.encryptedSecret") : t("guided.localSecret")}
                  </option>
                  <option value="reference">{t("guided.reference")}</option>
                </Select>
              </Field>
            )}
            <Field
              className={localAvailable ? "sm:col-span-2" : "sm:col-span-3"}
              label={
                credentialMode === "local" ? t("providerForm.apiKeyPlain") : t("providerForm.apiKey")
              }
              hint={
                credentialMode !== "local"
                  ? t("providerForm.apiKeyHint")
                  : storage === "encrypted"
                    ? t("providerForm.apiKeyEncryptedHint")
                    : t("providerForm.apiKeyLocalHint")
              }
            >
              {credentialMode === "local" ? (
                <SecretInput
                  value={draft.api_key}
                  onChange={(e) => set({ api_key: e.target.value })}
                  placeholder={
                    editing && isStoredReference(existing?.api_key) ? t("providerForm.keepKey") : ""
                  }
                />
              ) : (
                <Input
                  autoComplete="off"
                  value={draft.api_key}
                  onChange={(e) => set({ api_key: e.target.value })}
                  placeholder="e.g. ${MISTRAL_API_KEY}"
                />
              )}
            </Field>
          </div>
        )}
      </FormSection>

      <FormSection
        title={t("providerForm.sectionLimits")}
        optional
        collapsible
        defaultOpen={limitsSet > 0}
        summary={limitsSet > 0 ? t("providerForm.limitsSet", { n: limitsSet }) : t("providerForm.limitsNone")}
      >
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label={t("providerForm.maxConcurrency")} hint={t("providerForm.maxConcurrencyHint")}>
            <Input
              type="number"
              min={1}
              value={draft.max_concurrency}
              onChange={(e) => set({ max_concurrency: e.target.value })}
              placeholder={t("providerForm.unlimited")}
            />
          </Field>
          <LimitPicker
            label={t("modelForms.limitPolicy")}
            noneLabel={t("teams.policyNone")}
            value={draft.limit_policy}
            onChange={(v) => set({ limit_policy: v })}
          />
          <BudgetPicker
            label={t("modelForms.budgetPolicy")}
            noneLabel={t("teams.policyNone")}
            value={draft.budget_policy}
            onChange={(v) => set({ budget_policy: v })}
            lifetimeAllowed={false}
          />
        </div>
      </FormSection>

      <FormActions
        submitLabel={t("providerForm.save")}
        pendingLabel={t("providerForm.saving")}
        pending={save.isPending}
        onCancel={() => leave(onClose)}
        curl={curl}
        error={error}
        status={
          <>
            <span className="flex flex-wrap items-center gap-1.5">
              <strong className="font-mono font-semibold text-slate-900">
                {draft.id.trim() || t("modelForms.unnamed")}
              </strong>
              <span>·</span>
              <span>{t(regionLabelKey(normalizeRegion(draft.region)))}</span>
              <span>·</span>
              <span>{draft.type === "local" ? t("providerForm.typeLocal") : t("providerForm.typeCloud")}</span>
            </span>
            {!canReload && <span className="block">{t("modelForms.savedNoReload")}</span>}
          </>
        }
      />
    </Form>
  );
}

const PROTOCOL_LABELS: Record<string, string> = {
  openai: "OpenAI",
  anthropic: "Anthropic Messages",
  bedrock: "AWS Bedrock (Claude, InvokeModel)",
  bedrock_converse: "AWS Bedrock Converse (all models)",
  azure: "Azure OpenAI",
  vertex: "Google Vertex AI",
};

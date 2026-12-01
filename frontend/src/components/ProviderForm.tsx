import { useState } from "react";
import { BudgetPicker, LimitPicker } from "./PolicyPickers";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type CatalogEntry, type ConfigItem } from "../api";
import { isStoredReference, secretStorage } from "../lib/secretStorage";
import { Button, Card, Field, Input, Select } from "./ui";
import { useT } from "../lib/i18n";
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

const REGIONS = ["local", "eu", "other"] as const;
const TYPES = ["local", "cloud"] as const;
const PROTOCOLS = ["", "openai", "anthropic", "bedrock", "azure", "vertex"] as const;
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

export interface ProviderDraft {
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
}

export function draftFrom(item: ConfigItem | null): ProviderDraft {
  const value = (key: string) => {
    const raw = item?.[key];
    return raw == null ? "" : String(raw);
  };
  return {
    id: value("id"),
    type: value("type") || "cloud",
    region: value("region") || "eu",
    base_url: value("base_url"),
    // A stored key is offered for replacement, never shown; a typed reference
    // is shown as such; a new key defaults to server storage (where it
    // exists), since a new env var would need a restart.
    credentialMode: item?.api_key && !isStoredReference(item.api_key) ? "reference" : "local",
    api_key: isStoredReference(item?.api_key) ? "" : value("api_key"),
    stored_ref: isStoredReference(item?.api_key) ? value("api_key") : "",
    protocol: value("protocol"),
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
  if (entra) {
    // The principal replaces the key: the server refuses both at once.
    remove.push("api_key");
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
    remove.push("api_key", ...AZURE_FIELDS);
  } else {
    if (draft.credentialMode === "local") {
      // Empty keeps the stored key; the server writes the new reference.
      if (draft.api_key.trim()) apiKey = draft.api_key.trim();
    } else {
      optional("api_key", draft.api_key.trim() || draft.stored_ref);
    }
    remove.push(...AZURE_FIELDS);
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
  const [draft, setDraft] = useState<ProviderDraft>(() => draftFrom(existing));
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

  // Picking a catalog provider fills in everything but the env var name, which
  // is the difference between "one click" and "read three docs pages first".
  const prefill = (entry: CatalogEntry) =>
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

  const save = useMutation({
    mutationFn: async () => {
      const { entry, remove, apiKey, googleServiceAccountJson, azureClientSecret } = toEntry({
        ...draft,
        credentialMode,
        azureSecretMode,
      });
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

  const entra = draft.protocol === "azure" && draft.azureAuth === "entra";
  const vertex = draft.protocol === "vertex";
  // A secret is present either as a freshly pasted one or as the stored one an
  // edit keeps (mirrors the api_key field, which the server never requires the
  // form to resend). Without one, the server refuses the incomplete principal.
  const azureSecretValue = draft.azure_client_secret.trim() || draft.azure_stored_ref;
  const valid =
    draft.id.trim() !== "" &&
    draft.base_url.trim() !== "" &&
    (!entra ||
      (draft.azure_tenant_id.trim() !== "" &&
        draft.azure_client_id.trim() !== "" &&
        azureSecretValue !== "")) &&
    // A vertex provider has no credential but its service-account key: a
    // pasted one, or the stored one an edit keeps.
    (!vertex || draft.google_service_account_json.trim() !== "" || draft.google_stored_ref !== "");
  const error = save.isError ? writeErrorMessage(save.error, t, "modelForms.saveFailed") : null;

  return (
    <Card className="border border-slate-200">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold">
          {editing ? t("providerForm.edit", { id: draft.id }) : t("providerForm.add")}
        </h2>
        <button type="button" className="text-sm text-slate-500 hover:underline" onClick={onClose}>
          {t("modelForms.close")}
        </button>
      </div>

      {!editing && (catalog.data ?? []).length > 0 && (
        <div className="mb-4">
          <span className="text-xs text-ink-70">{t("providerForm.fromCatalog")}</span>
          <div className="mt-1 flex flex-wrap gap-2">
            {(catalog.data ?? []).map((entry) => (
              <button
                key={entry.id}
                type="button"
                className="rounded border border-line px-2 py-1 text-xs hover:bg-slate-50"
                title={entry.note}
                onClick={() => prefill(entry)}
              >
                {entry.name} <span className="text-slate-500">{entry.country}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <Field label={t("providerForm.id")}>
          <Input
            value={draft.id}
            onChange={(e) => set({ id: e.target.value })}
            placeholder="mistral"
            disabled={editing}
            title={editing ? t("providerForm.idFixed") : undefined}
          />
        </Field>
        <Field label={t("providerForm.type")}>
          <Select value={draft.type} onChange={(e) => set({ type: e.target.value })}>
            {TYPES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
        </Field>
        <Field label={t("providerForm.region")}>
          <Select value={draft.region} onChange={(e) => set({ region: e.target.value })}>
            {REGIONS.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
        </Field>
      </div>

      <div className="mt-3 grid gap-3 sm:grid-cols-3">
        <div className="sm:col-span-2">
          <Field label={t("providerForm.baseUrl")}>
            <Input
              value={draft.base_url}
              onChange={(e) => set({ base_url: e.target.value })}
              placeholder={
                draft.protocol === "azure"
                  ? "https://<resource>.openai.azure.com/openai/v1"
                  : draft.protocol === "vertex"
                    ? "https://<region>-aiplatform.googleapis.com/v1/projects/<project>/locations/<region>"
                    : "https://api.mistral.ai"
              }
            />
          </Field>
          {draft.protocol === "azure" && (
            <p className="mt-1 text-xs text-ink-70">{t("providerForm.azureBaseUrlHint")}</p>
          )}
          {draft.protocol === "vertex" && (
            <p className="mt-1 text-xs text-ink-70">{t("providerForm.vertexBaseUrlHint")}</p>
          )}
        </div>
        <Field label={t("providerForm.protocol")}>
          <Select value={draft.protocol} onChange={(e) => set({ protocol: e.target.value })}>
            {PROTOCOLS.map((value) => (
              <option key={value} value={value}>
                {value || t("providerForm.protocolDefault")}
              </option>
            ))}
          </Select>
        </Field>
      </div>

      {draft.protocol === "azure" && (
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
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
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <Field label={t("providerForm.azureTenantId")}>
              <Input
                value={draft.azure_tenant_id}
                onChange={(e) => set({ azure_tenant_id: e.target.value })}
                placeholder="00000000-0000-0000-0000-000000000000"
              />
            </Field>
            <Field label={t("providerForm.azureClientId")}>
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
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <Field
                label={
                  azureSecretMode === "local"
                    ? t("providerForm.azureClientSecretPlain")
                    : t("providerForm.azureClientSecret")
                }
              >
                <Input
                  type={azureSecretMode === "local" ? "password" : "text"}
                  autoComplete="off"
                  value={draft.azure_client_secret}
                  onChange={(e) => set({ azure_client_secret: e.target.value })}
                  placeholder={
                    azureSecretMode === "local"
                      ? editing && isStoredReference(existing?.azure_client_secret)
                        ? t("providerForm.keepSecret")
                        : ""
                      : "${AZURE_CLIENT_SECRET}"
                  }
                />
              </Field>
              <p className="mt-1 text-xs text-ink-70">
                {azureSecretMode !== "local"
                  ? t("providerForm.azureClientSecretRefHint")
                  : storage === "encrypted"
                    ? t("providerForm.azureSecretEncryptedHint")
                    : t("providerForm.azureSecretLocalHint")}
              </p>
            </div>
          </div>
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <Field label={t("providerForm.azureAuthorityHost")}>
                <Input
                  value={draft.azure_authority_host}
                  onChange={(e) => set({ azure_authority_host: e.target.value })}
                  placeholder="https://login.microsoftonline.com"
                />
              </Field>
              <p className="mt-1 text-xs text-ink-70">{t("providerForm.azureEntraHint")}</p>
            </div>
          </div>
        </>
      )}

      {draft.protocol === "vertex" && (
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <Field label={t("providerForm.googleServiceAccountJson")}>
              <textarea
                autoComplete="off"
                spellCheck={false}
                rows={6}
                value={draft.google_service_account_json}
                onChange={(e) => set({ google_service_account_json: e.target.value })}
                // The field label names the key type; spelling out
                // "type": "service_account" here makes image secret scanners
                // (Trivy's gcp-service-account rule) flag the bundled SPA.
                placeholder={'{\n  "type": "…",\n  "client_email": "…",\n  "private_key": "…"\n}'}
                className="w-full resize-y rounded-md border border-line bg-white px-3 py-2 font-mono text-xs caret-accent outline-none placeholder:text-ink-65 hover:border-line-strong focus:border-accent"
              />
            </Field>
            <p className="mt-1 text-xs text-ink-70">
              {t("providerForm.googleServiceAccountJsonHint")}
            </p>
          </div>
        </div>
      )}

      {localAvailable && !entra && !vertex && (
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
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
        </div>
      )}

      <div className="mt-3 grid gap-3 sm:grid-cols-3">
        <div className={entra || vertex ? "hidden" : "sm:col-span-2"}>
          <Field
            label={
              credentialMode === "local" ? t("providerForm.apiKeyPlain") : t("providerForm.apiKey")
            }
          >
            <Input
              type={credentialMode === "local" ? "password" : "text"}
              autoComplete="off"
              value={draft.api_key}
              onChange={(e) => set({ api_key: e.target.value })}
              placeholder={
                credentialMode === "local"
                  ? editing && isStoredReference(existing?.api_key)
                    ? t("providerForm.keepKey")
                    : ""
                  : "${MISTRAL_API_KEY}"
              }
            />
          </Field>
          <p className="mt-1 text-xs text-ink-70">
            {credentialMode !== "local"
              ? t("providerForm.apiKeyHint")
              : storage === "encrypted"
                ? t("providerForm.apiKeyEncryptedHint")
                : t("providerForm.apiKeyLocalHint")}
          </p>
        </div>
        <Field label={t("providerForm.maxConcurrency")}>
          <Input
            type="number"
            min={1}
            value={draft.max_concurrency}
            onChange={(e) => set({ max_concurrency: e.target.value })}
            placeholder={t("providerForm.unlimited")}
          />
        </Field>
      </div>

      <div className="mt-3 grid max-w-2xl gap-3 sm:grid-cols-2">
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

      {draft.region === "other" && (
        <p className="mt-3 text-xs text-amber-700">{t("providerForm.nonEuWarning")}</p>
      )}

      <div className="mt-4 flex items-center gap-3">
        <Button
          className="px-3 py-1 text-xs"
          onClick={() => save.mutate()}
          disabled={!valid || save.isPending}
        >
          {save.isPending ? t("providerForm.saving") : t("providerForm.save")}
        </Button>
        {!canReload && <span className="text-xs text-ink-70">{t("modelForms.savedNoReload")}</span>}
        {error && <p className="text-sm text-red-600">{error}</p>}
      </div>
    </Card>
  );
}

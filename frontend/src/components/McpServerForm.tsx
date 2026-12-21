import { useState } from "react";
import { LimitPicker } from "./PolicyPickers";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ConfigItem } from "../api";
import { isSecretReference, isStoredReference, secretStorage } from "../lib/secretStorage";
import {
  argRulesToEntry,
  parseArgRules,
  ruleComplete,
  type ArgRuleDraft,
} from "../lib/argRules";
import { McpArgRulesEditor } from "./McpArgRulesEditor";
import { Field, FormSection, Input, SecretInput, Select } from "./ui";
import { Form, FormActions, FormHeader, isDirty, metadataSpecs, secretVar, useUnsavedGuard } from "./form";
import { useT } from "../lib/i18n";
import { normalizeRegion, regionLabelKey } from "../lib/regions";
import { RegionNotice, RegionSelect } from "./RegionPicker";
import { publish, writeErrorMessage } from "../lib/publish";
import { MCP_TEMPLATES, type McpTemplate } from "../lib/mcpTemplates";
import { McpMonogram } from "./mcpUi";

// Add / edit one upstreams.mcp.servers entry while the gateway runs. The entry
// is written to the metadata draft and published with POST /admin/reload, like
// a provider: no YAML, no restart.
//
// Credentials never come back from the server as plaintext. The static bearer
// is either a plaintext value the server moves into the local secret store
// (offered only where that store exists) or a ${ENV_VAR} / secret-manager
// reference; the OAuth client secret is always a reference (masked on screen
// until it reads as one).

type AuthMode = "none" | "api_key" | "client_credentials" | "authorization_code";

interface McpDraft {
  id: string;
  region: string;
  base_url: string;
  authMode: AuthMode;
  credentialMode: "local" | "reference";
  api_key: string; // the reference, or the plaintext bearer in local mode
  stored_ref: string; // the server-written reference of a stored bearer
  token_url: string;
  client_id: string;
  client_secret: string;
  scope: string;
  authorization_url: string;
  redirect_url: string;
  allowed_tools: string;
  new_tools: "allow" | "pending";
  on_tool_change: "keep" | "pending";
  tool_call_price: string;
  arg_rules: ArgRuleDraft[];
  // The server scope's rate policy: its rpm counts this server's tool calls.
  limit_policy: string;
}

function str(value: unknown): string {
  return value == null ? "" : String(value);
}

function draftFrom(item: ConfigItem | null): McpDraft {
  const auth = (item?.auth ?? null) as Record<string, unknown> | null;
  const authMode: AuthMode = auth
    ? auth.flow === "authorization_code"
      ? "authorization_code"
      : "client_credentials"
    : item?.api_key
      ? "api_key"
      : "none";
  return {
    id: str(item?.id),
    region: str(item?.region) ? normalizeRegion(str(item?.region)) : "eu",
    base_url: str(item?.base_url),
    authMode,
    // An existing reference is shown as such; a new bearer defaults to the
    // local store (where it exists), since an env var would need a restart.
    credentialMode: item?.api_key && !isStoredReference(item.api_key) ? "reference" : "local",
    api_key: isStoredReference(item?.api_key) ? "" : str(item?.api_key),
    stored_ref: isStoredReference(item?.api_key) ? str(item?.api_key) : "",
    token_url: str(auth?.token_url),
    client_id: str(auth?.client_id),
    client_secret: str(auth?.client_secret),
    scope: str(auth?.scope),
    authorization_url: str(auth?.authorization_url),
    redirect_url: str(auth?.redirect_url),
    allowed_tools: Array.isArray(item?.allowed_tools)
      ? (item.allowed_tools as unknown[]).map(String).join(", ")
      : "",
    // The config-schema defaults stay allow/keep (existing deployments keep
    // working); only a *new* server proposes pending/pending.
    new_tools: item ? (item.new_tools === "pending" ? "pending" : "allow") : "pending",
    on_tool_change: item
      ? item.on_tool_change === "pending"
        ? "pending"
        : "keep"
      : "pending",
    tool_call_price: str(item?.tool_call_price),
    arg_rules: parseArgRules(item?.arg_rules),
    limit_policy: str(item?.limit_policy),
  };
}

// The fields this form renders. Others an entry may carry (tool_prices,
// transport) survive an edit: the server merges the entry.
function toEntry(draft: McpDraft): { entry: ConfigItem; remove: string[]; apiKey?: string } {
  const entry: ConfigItem = {
    id: draft.id.trim(),
    region: draft.region,
    base_url: draft.base_url.trim(),
  };
  const remove: string[] = [];
  let apiKey: string | undefined;
  if (draft.authMode === "api_key") {
    remove.push("auth");
    if (draft.credentialMode === "local") {
      // Empty on edit keeps the stored bearer; the server writes the reference.
      if (draft.api_key.trim()) apiKey = draft.api_key.trim();
    } else {
      entry.api_key = draft.api_key.trim() || draft.stored_ref;
    }
  } else if (draft.authMode === "none") {
    remove.push("api_key", "auth");
  } else {
    remove.push("api_key");
    const optional = (value: string) => value.trim() || null;
    // The whole object, nulls included: the server merges nested objects, so
    // a cleared optional field must be sent as null to be cleared.
    entry.auth = {
      flow: draft.authMode,
      token_url: draft.token_url.trim(),
      client_id: draft.client_id.trim(),
      client_secret: draft.client_secret.trim(),
      scope: optional(draft.scope),
      authorization_url:
        draft.authMode === "authorization_code" ? optional(draft.authorization_url) : null,
      redirect_url: draft.authMode === "authorization_code" ? optional(draft.redirect_url) : null,
    };
  }
  const tools = draft.allowed_tools
    .split(/[\s,]+/)
    .map((tool) => tool.trim())
    .filter(Boolean);
  if (tools.length) entry.allowed_tools = tools;
  else remove.push("allowed_tools");
  entry.new_tools = draft.new_tools;
  entry.on_tool_change = draft.on_tool_change;
  const price = Number(draft.tool_call_price);
  if (draft.tool_call_price.trim() && Number.isFinite(price) && price >= 0)
    entry.tool_call_price = price;
  else remove.push("tool_call_price");
  // The list is written as edited: the first match of an action is reported.
  if (draft.arg_rules.length) entry.arg_rules = argRulesToEntry(draft.arg_rules);
  else remove.push("arg_rules");
  if (draft.limit_policy.trim()) entry.limit_policy = draft.limit_policy.trim();
  else remove.push("limit_policy");
  return { entry, remove, apiKey };
}

export function McpServerForm({
  existing,
  initialTemplate = null,
  revision,
  canReload,
  onClose,
}: {
  existing: ConfigItem | null; // null = add, otherwise edit that entry
  initialTemplate?: McpTemplate | null;
  revision: string | undefined;
  canReload: boolean;
  onClose: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const editing = existing !== null;
  // The local store is offered only where the server says it is safe
  // (SQLite metadata with an owner-only secret directory); setup checks need
  // reload:write, so without it the form falls back to references.
  const checks = useQuery({
    queryKey: ["setup-checks"],
    queryFn: api.setupChecks,
    enabled: canReload,
    retry: false,
  });
  const storage = secretStorage(checks.data);
  const localAvailable = storage !== null;
  const [draft, setDraft] = useState<McpDraft>(() => {
    const base = draftFrom(existing);
    if (existing || !initialTemplate) return base;
    return {
      ...base,
      id: initialTemplate.id,
      region: initialTemplate.region,
      base_url: initialTemplate.base_url,
      authMode: initialTemplate.authMode,
    };
  });
  const [initial] = useState(draft);
  const [activeTemplateId, setActiveTemplateId] = useState<string | null>(
    existing ? null : (initialTemplate?.id ?? null),
  );
  const [showAdvanced, setShowAdvanced] = useState<boolean>(
    () =>
      existing !== null &&
      (draft.arg_rules.length > 0 ||
        draft.allowed_tools.trim() !== "" ||
        draft.limit_policy.trim() !== "" ||
        draft.tool_call_price.trim() !== ""),
  );
  const set = (patch: Partial<McpDraft>) => setDraft((d) => ({ ...d, ...patch }));
  const prefill = (tpl: McpTemplate) => {
    setActiveTemplateId(tpl.id);
    set({
      id: tpl.id,
      region: tpl.region,
      base_url: tpl.base_url,
      authMode: tpl.authMode,
      api_key: "",
      stored_ref: "",
      token_url: "",
      client_id: "",
      client_secret: "",
      scope: "",
      authorization_url: "",
      redirect_url: "",
    });
  };
  const credentialMode = localAvailable ? draft.credentialMode : "reference";

  const save = useMutation({
    mutationFn: async () => {
      const { entry, remove, apiKey } = toEntry({ ...draft, credentialMode });
      if (editing) {
        await api.updateConfigItem("mcp_servers", draft.id.trim(), entry, remove, revision, apiKey);
      } else {
        await api.createConfigItem("mcp_servers", entry, revision, apiKey);
      }
      await publish(canReload);
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["mcp-servers"] });
      qc.invalidateQueries({ queryKey: ["config-items", "mcp_servers"] });
      qc.invalidateQueries({ queryKey: ["config-files"] });
      qc.invalidateQueries({ queryKey: ["config-export"] });
    },
    onSuccess: onClose,
  });

  const oauth = draft.authMode === "client_credentials" || draft.authMode === "authorization_code";
  const needsBearer =
    draft.authMode === "api_key" &&
    !draft.api_key.trim() &&
    // Editing a server whose bearer is already stored locally may keep it.
    !(editing && credentialMode === "local" && existing?.api_key);
  const required = (missing: boolean) => (missing ? t("form.fieldRequired") : null);
  const errors = {
    id: required(draft.id.trim() === ""),
    base_url:
      draft.base_url.trim() === ""
        ? t("form.fieldRequired")
        : !/^https?:\/\//i.test(draft.base_url.trim())
          ? t("providerForm.errUrlScheme")
          : null,
    bearer: required(needsBearer),
    token_url: required(oauth && draft.token_url.trim() === ""),
    client_id: required(oauth && draft.client_id.trim() === ""),
    client_secret: required(oauth && draft.client_secret.trim() === ""),
    authorization_url: required(
      draft.authMode === "authorization_code" && draft.authorization_url.trim() === "",
    ),
  };
  const rulesValid = draft.arg_rules.every(ruleComplete);
  const valid = Object.values(errors).every((e) => e === null) && rulesValid;
  const error = save.isError ? writeErrorMessage(save.error, t, "modelForms.saveFailed") : null;
  const pricingSummary = draft.tool_call_price.trim()
    ? `${draft.tool_call_price.trim()}/call`
    : t("mcp.free");
  const leave = useUnsavedGuard(isDirty(initial, draft));
  const curl = () => {
    const { entry, remove, apiKey } = toEntry({ ...draft, credentialMode });
    // The OAuth client secret and a reference-mode bearer are meant to be
    // `${…}` references; a literal pasted into either never reaches the
    // clipboard: it is exported as a $VARIABLE.
    const stem = draft.id.trim() || "mcp";
    const auth = entry.auth as Record<string, unknown> | undefined;
    if (auth && typeof auth.client_secret === "string" && !isSecretReference(auth.client_secret)) {
      auth.client_secret = secretVar(`${stem}_CLIENT_SECRET`);
    }
    if (typeof entry.api_key === "string" && !isSecretReference(entry.api_key)) {
      entry.api_key = secretVar(`${stem}_TOKEN`);
    }
    const body: Record<string, unknown> = { entry };
    if (editing) body.remove = remove;
    if (apiKey) body.api_key = secretVar(`${draft.id.trim() || "mcp"}_TOKEN`);
    return metadataSpecs("mcp_servers", editing ? draft.id.trim() : null, body, revision, canReload);
  };
  const title = editing ? t("mcpForm.edit", { id: draft.id }) : t("mcpForm.add");

  return (
    <Form
      valid={valid}
      // A rule left half-written sits in the folded section: open it so the
      // operator sees what blocks the save, and focus lands on it.
      onInvalid={() => {
        if (!rulesValid) setShowAdvanced(true);
      }}
      onSubmit={() => save.mutate()}
      className="max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={title}
    >
      <FormHeader title={title} onClose={() => leave(onClose)} pending={save.isPending} />

      {!editing && (
        <div className="space-y-2 border-b border-line-soft px-4 py-3">
          <div className="text-xs text-ink-70">{t("mcpForm.fromTemplate")}</div>
          <div className="flex flex-wrap gap-2">
            {MCP_TEMPLATES.map((tpl) => {
              const active = activeTemplateId === tpl.id;
              return (
                <button
                  key={tpl.id}
                  type="button"
                  title={tpl.summary}
                  aria-pressed={active}
                  onClick={() => prefill(tpl)}
                  className={
                    "inline-flex items-center gap-2 rounded-sm border px-2.5 py-1 text-xs font-medium transition " +
                    (active
                      ? "border-accent bg-accent text-on-accent"
                      : "border-line bg-white text-slate-700 hover:border-line-strong hover:bg-hover")
                  }
                >
                  <McpMonogram id={tpl.id} size="sm" />
                  <span>{tpl.name}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      <FormSection title={t("mcpForm.section.connection")}>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field
            label={t("mcpForm.id")}
            required
            error={errors.id}
            hint={editing ? t("mcpForm.idFixed") : t("mcpForm.idHint")}
          >
            <Input
              value={draft.id}
              onChange={(e) => {
                setActiveTemplateId(null);
                set({ id: e.target.value });
              }}
              placeholder="e.g. github"
              disabled={editing}
            />
          </Field>
          <Field label={t("mcpForm.region")} required>
            <RegionSelect value={draft.region} onChange={(region) => set({ region })} />
          </Field>
          <Field label={t("mcpForm.auth")}>
            <Select
              value={draft.authMode}
              onChange={(e) => set({ authMode: e.target.value as AuthMode })}
            >
              <option value="none">{t("mcpForm.authNone")}</option>
              <option value="api_key">{t("mcp.auth.apiKey")}</option>
              <option value="client_credentials">{t("mcp.auth.m2m")}</option>
              <option value="authorization_code">{t("mcp.auth.delegated")}</option>
            </Select>
          </Field>
          <Field className="sm:col-span-3" label={t("mcpForm.baseUrl")} required error={errors.base_url}>
            <Input
              value={draft.base_url}
              inputMode="url"
              spellCheck={false}
              onChange={(e) => set({ base_url: e.target.value })}
              placeholder="e.g. https://mcp.example.com/mcp"
            />
          </Field>
        </div>

        {draft.authMode === "api_key" && (
          <div className="grid gap-3 rounded-md border border-line-soft bg-slate-50 p-3 sm:grid-cols-3">
            {localAvailable && (
              <Field label={t("mcpForm.credentialMode")}>
                <Select
                  value={credentialMode}
                  onChange={(e) =>
                    set({
                      credentialMode: e.target.value as McpDraft["credentialMode"],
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
              label={credentialMode === "local" ? t("mcpForm.bearer") : t("mcpForm.bearerRef")}
              required={!(editing && credentialMode === "local" && existing?.api_key)}
              error={errors.bearer}
              hint={
                credentialMode !== "local"
                  ? t("mcpForm.refHint")
                  : storage === "encrypted"
                    ? t("mcpForm.bearerEncryptedHint")
                    : t("mcpForm.bearerLocalHint")
              }
            >
              {credentialMode === "local" ? (
                <SecretInput
                  value={draft.api_key}
                  onChange={(e) => set({ api_key: e.target.value })}
                  placeholder={
                    editing && isStoredReference(existing?.api_key) ? t("mcpForm.keepBearer") : ""
                  }
                />
              ) : (
                <Input
                  autoComplete="off"
                  value={draft.api_key}
                  onChange={(e) => set({ api_key: e.target.value })}
                  placeholder="e.g. ${MCP_TOKEN}"
                />
              )}
            </Field>
          </div>
        )}

        {oauth && (
          <div className="grid gap-3 rounded-md border border-line-soft bg-slate-50 p-3 sm:grid-cols-3">
            <Field className="sm:col-span-2" label={t("mcpForm.tokenUrl")} required error={errors.token_url}>
              <Input
                value={draft.token_url}
                onChange={(e) => set({ token_url: e.target.value })}
                placeholder="e.g. https://idp.example.com/oauth/token"
              />
            </Field>
            <Field label={t("mcpForm.scope")}>
              <Input value={draft.scope} onChange={(e) => set({ scope: e.target.value })} />
            </Field>
            <Field label={t("mcpForm.clientId")} required error={errors.client_id}>
              <Input value={draft.client_id} onChange={(e) => set({ client_id: e.target.value })} />
            </Field>
            {/* Always a reference (the server stores no OAuth client secret),
                but masked until it reads as one: a pasted literal must not
                sit on screen in clear text. */}
            <Field
              className="sm:col-span-2"
              label={t("mcpForm.clientSecret")}
              required
              error={errors.client_secret}
              hint={t("mcpForm.refHint")}
            >
              <SecretInput
                value={draft.client_secret}
                onChange={(e) => set({ client_secret: e.target.value })}
                placeholder="${MCP_CLIENT_SECRET}"
              />
            </Field>
            {draft.authMode === "authorization_code" && (
              <>
                <Field
                  className="sm:col-span-2"
                  label={t("mcpForm.authorizationUrl")}
                  required
                  error={errors.authorization_url}
                >
                  <Input
                    value={draft.authorization_url}
                    onChange={(e) => set({ authorization_url: e.target.value })}
                    placeholder="e.g. https://github.com/login/oauth/authorize"
                  />
                </Field>
                <Field label={t("mcpForm.redirectUrl")}>
                  <Input
                    value={draft.redirect_url}
                    onChange={(e) => set({ redirect_url: e.target.value })}
                    placeholder={`${window.location.origin}/admin/mcp/${draft.id || "{id}"}/oauth/callback`}
                  />
                </Field>
              </>
            )}
          </div>
        )}

        <RegionNotice region={draft.region} />
      </FormSection>

      <FormSection
        title={t("mcpForm.advanced")}
        optional
        collapsible
        open={showAdvanced}
        onOpenChange={setShowAdvanced}
        summary={t("mcpForm.advancedSummary", {
          newTools: t(`mcpForm.newTools.${draft.new_tools}`),
          pricing: pricingSummary,
          rules: draft.arg_rules.length,
        })}
      >
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t("mcpForm.newTools")}>
              <Select
                value={draft.new_tools}
                onChange={(e) => set({ new_tools: e.target.value as McpDraft["new_tools"] })}
              >
                <option value="allow">{t("mcpForm.newTools.allow")}</option>
                <option value="pending">{t("mcpForm.newTools.pending")}</option>
              </Select>
            </Field>
            <Field label={t("mcpForm.onToolChange")}>
              <Select
                value={draft.on_tool_change}
                onChange={(e) =>
                  set({ on_tool_change: e.target.value as McpDraft["on_tool_change"] })
                }
              >
                <option value="keep">{t("mcpForm.onToolChange.keep")}</option>
                <option value="pending">{t("mcpForm.onToolChange.pending")}</option>
              </Select>
            </Field>
            <Field label={t("mcpForm.price")}>
              <Input
                type="number"
                min={0}
                step="0.001"
                value={draft.tool_call_price}
                onChange={(e) => set({ tool_call_price: e.target.value })}
                placeholder={t("mcp.free")}
              />
            </Field>
            <div>
              <LimitPicker
                label={t("modelForms.limitPolicy")}
                noneLabel={t("teams.policyNone")}
                value={draft.limit_policy}
                onChange={(v) => set({ limit_policy: v })}
              />
              <p className="mt-1 text-xs text-ink-60">{t("mcpForm.limitPolicyHint")}</p>
            </div>
          </div>
          {!editing && <p className="text-xs text-ink-60">{t("mcpForm.catalogHint")}</p>}

          <McpArgRulesEditor
            serverId={editing ? draft.id.trim() : null}
            rules={draft.arg_rules}
            onChange={(arg_rules) => set({ arg_rules })}
            disabled={false}
          />

          <div className="border-t border-line-soft pt-3">
            <Field label={t("mcpForm.allowedTools")} hint={t("mcpForm.allowedToolsHint")}>
              <Input
                value={draft.allowed_tools}
                onChange={(e) => set({ allowed_tools: e.target.value })}
                placeholder={t("mcpForm.allowedToolsPlaceholder")}
              />
            </Field>
          </div>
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
              <span>
                {draft.authMode === "none"
                  ? t("mcpForm.authNone")
                  : draft.authMode === "api_key"
                    ? t("mcp.auth.apiKey")
                    : draft.authMode === "client_credentials"
                      ? t("mcp.auth.m2m")
                      : t("mcp.auth.delegated")}
              </span>
            </span>
            {!canReload && <span className="block">{t("mcpForm.savedNoReload")}</span>}
          </>
        }
      />
    </Form>
  );
}

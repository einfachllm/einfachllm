import { useState } from "react";
import { LimitPicker } from "./PolicyPickers";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ConfigItem } from "../api";
import { isStoredReference, secretStorage } from "../lib/secretStorage";
import {
  argRulesToEntry,
  parseArgRules,
  ruleComplete,
  type ArgRuleDraft,
} from "../lib/argRules";
import { McpArgRulesEditor } from "./McpArgRulesEditor";
import { Button, Card, Field, Input, Select } from "./ui";
import { useT } from "../lib/i18n";
import { normalizeRegion } from "../lib/regions";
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
// reference; the OAuth client secret is always a reference.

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
  // Order is semantics (first match wins): the list is written as edited.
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
  const valid =
    draft.id.trim() !== "" &&
    draft.base_url.trim() !== "" &&
    !needsBearer &&
    (!oauth ||
      (draft.token_url.trim() !== "" &&
        draft.client_id.trim() !== "" &&
        draft.client_secret.trim() !== "")) &&
    (draft.authMode !== "authorization_code" || draft.authorization_url.trim() !== "") &&
    draft.arg_rules.every(ruleComplete);
  const error = save.isError ? writeErrorMessage(save.error, t, "modelForms.saveFailed") : null;
  const pricingSummary = draft.tool_call_price.trim()
    ? `${draft.tool_call_price.trim()}/call`
    : t("mcp.free");

  return (
    <Card className="border border-line">
      <div className="mb-4 flex items-center justify-between gap-3 border-b border-line-soft pb-3">
        <div className="flex items-center gap-2.5">
          {draft.id.trim() && <McpMonogram id={draft.id.trim()} size="sm" />}
          <h2 className="text-base font-semibold">
            {editing ? t("mcpForm.edit", { id: draft.id }) : t("mcpForm.add")}
          </h2>
        </div>
        <button
          type="button"
          className="rounded-sm px-2 py-1 text-xs text-slate-500 hover:bg-hover hover:text-slate-900"
          onClick={onClose}
        >
          {t("modelForms.close")}
        </button>
      </div>

      {!editing && (
        <div className="mb-5 space-y-2">
          <div className="text-xs font-medium text-slate-600">{t("mcpForm.fromTemplate")}</div>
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
                    "inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs font-medium transition " +
                    (active
                      ? "border-accent bg-accent-100/70 text-slate-900"
                      : "border-line bg-slate-50/70 text-slate-700 hover:border-line-strong hover:bg-hover")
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

      <div className="space-y-4">
        <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">
          {t("mcpForm.section.connection")}
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <Field label={t("mcpForm.id")}>
            <Input
              value={draft.id}
              onChange={(e) => {
                setActiveTemplateId(null);
                set({ id: e.target.value });
              }}
              placeholder="github"
              disabled={editing}
              title={editing ? t("mcpForm.idFixed") : undefined}
            />
          </Field>
          <Field label={t("mcpForm.region")}>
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
        </div>
        <p className="-mt-2 text-xs text-ink-70">{t("mcpForm.idHint")}</p>

        <Field label={t("mcpForm.baseUrl")}>
          <Input
            value={draft.base_url}
            onChange={(e) => set({ base_url: e.target.value })}
            placeholder="https://mcp.example.com/mcp"
          />
        </Field>

        {draft.authMode === "api_key" && (
          <div className="rounded-md border border-line-soft bg-slate-50/60 p-3">
            <div className="grid gap-3 sm:grid-cols-3">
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
              <div className={localAvailable ? "sm:col-span-2" : "sm:col-span-3"}>
                <Field
                  label={credentialMode === "local" ? t("mcpForm.bearer") : t("mcpForm.bearerRef")}
                >
                  <Input
                    type={credentialMode === "local" ? "password" : "text"}
                    autoComplete="off"
                    value={draft.api_key}
                    onChange={(e) => set({ api_key: e.target.value })}
                    placeholder={
                      credentialMode === "local"
                        ? editing && isStoredReference(existing?.api_key)
                          ? t("mcpForm.keepBearer")
                          : ""
                        : "${MCP_TOKEN}"
                    }
                  />
                </Field>
                <p className="mt-1 text-xs text-ink-70">
                  {credentialMode !== "local"
                    ? t("mcpForm.refHint")
                    : storage === "encrypted"
                      ? t("mcpForm.bearerEncryptedHint")
                      : t("mcpForm.bearerLocalHint")}
                </p>
              </div>
            </div>
          </div>
        )}

        {oauth && (
          <div className="space-y-3 rounded-md border border-line-soft bg-slate-50/60 p-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <Field label={t("mcpForm.tokenUrl")}>
                  <Input
                    value={draft.token_url}
                    onChange={(e) => set({ token_url: e.target.value })}
                    placeholder="https://idp.example.com/oauth/token"
                  />
                </Field>
              </div>
              <Field label={t("mcpForm.scope")}>
                <Input value={draft.scope} onChange={(e) => set({ scope: e.target.value })} />
              </Field>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t("mcpForm.clientId")}>
                <Input
                  value={draft.client_id}
                  onChange={(e) => set({ client_id: e.target.value })}
                />
              </Field>
              <Field label={t("mcpForm.clientSecret")}>
                <Input
                  value={draft.client_secret}
                  onChange={(e) => set({ client_secret: e.target.value })}
                  placeholder="${MCP_CLIENT_SECRET}"
                />
              </Field>
            </div>
            <p className="text-xs text-ink-70">{t("mcpForm.refHint")}</p>
            {draft.authMode === "authorization_code" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("mcpForm.authorizationUrl")}>
                  <Input
                    value={draft.authorization_url}
                    onChange={(e) => set({ authorization_url: e.target.value })}
                    placeholder="https://github.com/login/oauth/authorize"
                  />
                </Field>
                <Field label={t("mcpForm.redirectUrl")}>
                  <Input
                    value={draft.redirect_url}
                    onChange={(e) => set({ redirect_url: e.target.value })}
                    placeholder={`${window.location.origin}/admin/mcp/${draft.id || "{id}"}/oauth/callback`}
                  />
                </Field>
              </div>
            )}
          </div>
        )}

        <RegionNotice region={draft.region} />
      </div>

      <div className="mt-5 rounded-md border border-line-soft bg-slate-50/40">
        <button
          type="button"
          aria-expanded={showAdvanced}
          onClick={() => setShowAdvanced((v) => !v)}
          className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left hover:bg-hover-soft"
        >
          <span className="text-xs font-semibold text-slate-700">
            {showAdvanced ? "▾" : "▸"} {t("mcpForm.advanced")}
          </span>
          <span className="truncate text-xs text-slate-500">
            {t("mcpForm.advancedSummary", {
              newTools: t(`mcpForm.newTools.${draft.new_tools}`),
              pricing: pricingSummary,
              rules: draft.arg_rules.length,
            })}
          </span>
        </button>

        {showAdvanced && (
          <div className="space-y-4 border-t border-line-soft p-3.5">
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
                <p className="mt-1 text-xs text-ink-70">{t("mcpForm.limitPolicyHint")}</p>
              </div>
            </div>
            {!editing && <p className="text-xs text-ink-70">{t("mcpForm.catalogHint")}</p>}

            <McpArgRulesEditor
              serverId={editing ? draft.id.trim() : null}
              rules={draft.arg_rules}
              onChange={(arg_rules) => set({ arg_rules })}
              disabled={false}
            />

            <div className="border-t border-line-soft pt-3">
              <Field label={t("mcpForm.allowedTools")}>
                <Input
                  value={draft.allowed_tools}
                  onChange={(e) => set({ allowed_tools: e.target.value })}
                  placeholder={t("mcpForm.allowedToolsPlaceholder")}
                />
              </Field>
              <p className="mt-1 text-xs text-ink-70">{t("mcpForm.allowedToolsHint")}</p>
            </div>
          </div>
        )}
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-line-soft pt-4">
        <Button onClick={() => save.mutate()} disabled={!valid || save.isPending}>
          {save.isPending ? t("providerForm.saving") : t("providerForm.save")}
        </Button>
        <button
          type="button"
          className="rounded-md border border-line px-3 py-2 text-sm text-slate-600 hover:bg-hover"
          onClick={onClose}
        >
          {t("mcpForm.cancel")}
        </button>
        {!canReload && <span className="text-xs text-ink-70">{t("mcpForm.savedNoReload")}</span>}
        {error && <p className="text-sm text-red-600">{error}</p>}
      </div>
    </Card>
  );
}

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ConfigValue } from "../api";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { IntegrationMap } from "../components/IntegrationMap";
import { Button, Card, Empty, Field, Input, Select } from "../components/ui";
import { UsageSets } from "../components/UsageSets";
import { RegionChecklist } from "../components/RegionPicker";
import { useT } from "../lib/i18n";
import { ADMIN_PAGES, LOCKED_PAGES, type PageId } from "../lib/pages";
import { publish, writeErrorMessage } from "../lib/publish";
import type { MessageKey } from "../locales/en";
import { useConfirm } from "../components/confirm";

// The handful of settings a single user plausibly changes, as a form instead of
// database records. Deliberately not all ~50 fields of SettingsConfig: SSO, SCIM, custom
// roles, guardrails, exporters and limit policies stay on the Config page, where
// a GitOps deployment expects them.
//
// Labels and help text are hand-written per field. The schema documents its
// fields in source comments, which are not introspectable, and every string
// needs an English *and* a German key or tsc fails the build — so a generated
// form could not carry either. The server keeps the authoritative list; a test
// asserts each path exists in the config layout, so the two cannot drift apart.

type Kind = "text" | "number" | "bool" | "select" | "regions" | "pages" | "addresses" | "adminEvents";

interface FieldSpec {
  path: string;
  kind: Kind;
  label: MessageKey;
  help: MessageKey;
  options?: string[];
}

const FIELDS: FieldSpec[] = [
  {
    path: "runtime.currency",
    kind: "text",
    label: "settings.currency",
    help: "settings.currencyHelp",
  },
  {
    path: "routing.upstream_model_check",
    kind: "select",
    options: ["warn", "off"],
    label: "settings.upstreamModelCheck",
    help: "settings.upstreamModelCheckHelp",
  },
  {
    path: "routing.resilience.first_byte_timeout_seconds",
    kind: "number",
    label: "settings.firstByteTimeout",
    help: "settings.firstByteTimeoutHelp",
  },
  {
    path: "routing.resilience.request_deadline_seconds",
    kind: "number",
    label: "settings.requestDeadline",
    help: "settings.requestDeadlineHelp",
  },
  {
    path: "routing.resilience.retries.per_target",
    kind: "number",
    label: "settings.retriesPerTarget",
    help: "settings.retriesPerTargetHelp",
  },
  {
    path: "routing.resilience.circuit_breaker.failures",
    kind: "number",
    label: "settings.breakerFailures",
    help: "settings.breakerFailuresHelp",
  },
  {
    path: "routing.resilience.circuit_breaker.cooldown_seconds",
    kind: "number",
    label: "settings.breakerCooldown",
    help: "settings.breakerCooldownHelp",
  },
  {
    path: "access.login.session_cookie_secure",
    kind: "bool",
    label: "settings.sessionCookieSecure",
    help: "settings.sessionCookieSecureHelp",
  },
  {
    path: "access.login.model_catalog",
    kind: "bool",
    label: "settings.loginModelCatalog",
    help: "settings.loginModelCatalogHelp",
  },
  {
    path: "access.login.show_providers",
    kind: "bool",
    label: "settings.loginShowProviders",
    help: "settings.loginShowProvidersHelp",
  },
  {
    path: "governance.open_regions",
    kind: "regions",
    label: "settings.openRegions",
    help: "settings.openRegionsHelp",
  },
  {
    path: "access.max_key_lifetime_days",
    kind: "number",
    label: "settings.maxKeyLifetime",
    help: "settings.maxKeyLifetimeHelp",
  },
  {
    path: "access.admin_allowed_ips",
    kind: "addresses",
    label: "settings.adminAddresses",
    help: "settings.adminAddressesHelp",
  },
  {
    path: "observability.alerts.admin_events",
    kind: "adminEvents",
    label: "settings.adminEvents",
    help: "settings.adminEventsHelp",
  },
  {
    path: "access.admin_ui.hidden_pages",
    kind: "pages",
    label: "settings.navigation",
    help: "settings.navigationHelp",
  },
];

/** The navigation checklist: a ticked page shows, an unticked one is in
 * `hidden_pages`. Locked pages stay ticked and cannot be changed (the server
 * refuses them too). The value is the hidden list, sorted as the server
 * stores it so an untouched form is not dirty. */
function PageChecklist({
  label,
  hidden,
  onChange,
  disabled,
}: {
  label: string;
  hidden: readonly string[];
  onChange: (hidden: string[]) => void;
  disabled?: boolean;
}) {
  const t = useT();
  const hiddenSet = new Set(hidden);
  return (
    <fieldset className="space-y-1" disabled={disabled}>
      <legend className="text-xs text-ink-70">{label}</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1">
        {ADMIN_PAGES.map((page: PageId) => {
          const locked = LOCKED_PAGES.includes(page);
          return (
            <label key={page} className="flex items-center gap-1.5 text-sm" data-page={page}>
              <input
                type="checkbox"
                className="accent-accent"
                checked={locked || !hiddenSet.has(page)}
                disabled={locked}
                title={locked ? t("settings.navigationLocked") : undefined}
                onChange={(e) => {
                  const next = new Set(hiddenSet);
                  if (e.target.checked) next.delete(page);
                  else next.add(page);
                  onChange([...next].sort());
                }}
              />
              {t(`nav.${page}` as MessageKey)}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

// What the alert channel can be told about, in the order the server stores it.
const ADMIN_EVENTS = [
  "address_changed",
  "admin_address_list",
  "key_created",
  "master_key_attempts",
] as const;

function AdminEventChecklist({
  label,
  value,
  onChange,
  disabled,
}: {
  label: string;
  value: readonly string[];
  onChange: (events: string[]) => void;
  disabled?: boolean;
}) {
  const t = useT();
  return (
    <fieldset className="space-y-1" disabled={disabled}>
      <legend className="text-xs text-ink-70">{label}</legend>
      <div className="flex flex-col gap-y-1 pt-1">
        {ADMIN_EVENTS.map((event) => (
          <label key={event} className="flex items-center gap-1.5 text-sm">
            <input
              type="checkbox"
              className="accent-accent"
              checked={value.includes(event)}
              onChange={(e) =>
                onChange(ADMIN_EVENTS.filter((known) => (known === event ? e.target.checked : value.includes(known))))
              }
            />
            {t(`settings.adminEvent.${event}` as MessageKey)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/** Form state is text; the API wants the typed value. An emptied field is not a
 * value at all — it goes in `reset`, which deletes the key so the schema default
 * applies. Writing null instead is a value for the nullable settings and a
 * validation error for the rest, so the "default" placeholder would have lied
 * for exactly the fields most likely to be cleared. */
function parse(kind: Kind, raw: string): unknown {
  if (kind === "bool") return raw === "true";
  // A region or page list travels as "local,eu" in the form state.
  if (kind === "regions" || kind === "pages") return raw.split(",").filter(Boolean);
  if (kind === "adminEvents") return raw.split(",").filter(Boolean);
  // Typed by hand: commas, spaces or both between the entries.
  if (kind === "addresses") return raw.split(/[\s,]+/).filter(Boolean);
  if (kind === "number") {
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : raw; // a non-number: let the server reject it
  }
  return raw;
}

function show(value: unknown): string {
  return value == null ? "" : String(value);
}

// Key order is not meaning: compare two metadata documents by content.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.keys(value as Record<string, unknown>)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`)
      .join(",")}}`;
  return JSON.stringify(value);
}

// Re-reads every secret reference (Vault, cloud secret managers, the local
// store) by publishing through POST /admin/reload, which every pod follows.
// That reload also publishes the draft, so pending draft edits are named
// first and need a confirmation. Environment variables are fixed for the
// process's lifetime; no button can re-read them.
// The active document, read with the same permission that opens this page
// (config:write). The map is a view: it decorates the page and never stands
// in the way of the form, so a failed read shows a line, not an error page.
function Integrations() {
  const t = useT();
  const active = useQuery({ queryKey: ["config-export", "active"], queryFn: () => api.exportConfig() });
  let doc: unknown = null;
  try {
    doc = active.data ? JSON.parse(active.data.content) : null;
  } catch {
    doc = null;
  }
  return (
    <Card>
      {active.isError || (active.data && doc == null) ? (
        <p className="text-sm text-slate-500">{t("settings.map.loadFailed")}</p>
      ) : !active.data ? (
        <p className="text-sm text-slate-500">{t("common.loading")}</p>
      ) : (
        <IntegrationMap doc={doc} />
      )}
    </Card>
  );
}

function SecretsReload() {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const reload = useMutation({
    mutationFn: async () => {
      const [active, draft] = await Promise.all([api.exportConfig(), api.exportConfig(true)]);
      const pending =
        canonical(JSON.parse(active.content)) !== canonical(JSON.parse(draft.content));
      if (pending && !(await confirm({ title: t("settings.reloadSecretsPending"), confirmLabel: t("confirm.continue"), danger: false }))) return null;
      return api.reload();
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["config-values"] });
      qc.invalidateQueries({ queryKey: ["config-files"] });
      qc.invalidateQueries({ queryKey: ["config-export"] });
      qc.invalidateQueries({ queryKey: ["providers"] });
      qc.invalidateQueries({ queryKey: ["mcp-servers"] });
    },
  });
  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold">{t("settings.reloadSecretsTitle")}</h2>
      <p className="mb-3 text-xs text-slate-500">{t("settings.reloadSecretsHelp")}</p>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          size="sm"
          onClick={() => reload.mutate()}
          disabled={reload.isPending}
        >
          {reload.isPending ? t("config.applying") : t("settings.reloadSecrets")}
        </Button>
        {reload.isError && (
          <p role="alert" className="text-sm text-danger">
            {reload.error instanceof Error ? reload.error.message : t("config.reloadFailed")}
          </p>
        )}
        {reload.isSuccess && reload.data && (
          <span className="text-sm text-green-700">{t("settings.reloadSecretsDone")}</span>
        )}
      </div>
    </Card>
  );
}

export function Settings() {
  const t = useT();
  const qc = useQueryClient();
  const values = useQuery({ queryKey: ["config-values"], queryFn: api.configValues });
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  // config:write opens this page; POST /admin/reload needs reload:write on top.
  // Reloading unconditionally would 403 after the write already landed, and the
  // page would report failure for a change that is on disk.
  const canReload = "reload:write" in (session.data?.permissions ?? {});
  const [draft, setDraft] = useState<Record<string, string>>({});

  const byPath = new Map((values.data?.values ?? []).map((v: ConfigValue) => [v.path, v]));
  useEffect(() => {
    if (values.data) {
      setDraft(Object.fromEntries(values.data.values.map((v) => [v.path, show(v.value)])));
    }
  }, [values.data]);

  const save = useMutation({
    mutationFn: async () => {
      // Only what actually changed, so an untouched default is not written into
      // the file just because the page was opened.
      const changed: Record<string, unknown> = {};
      const reset: string[] = [];
      for (const spec of FIELDS) {
        const current = show(byPath.get(spec.path)?.value);
        const next = draft[spec.path];
        if (next === undefined || next === current) continue;
        // No region open is a value (every org without its own list is
        // closed), not a reset to the default.
        if (next.trim() === "" && spec.kind !== "regions") reset.push(spec.path);
        else changed[spec.path] = parse(spec.kind, next);
      }
      if (Object.keys(changed).length === 0 && reset.length === 0) return null;
      await api.saveConfigValues(changed, reset, values.data?.revision);
      // Written and applied together: a draft that is saved but not
      // published is not what the gateway serves.
      return publish(canReload);
    },
    // Also after a refused publish: the draft (and its revision) changed.
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["config-values"] });
      qc.invalidateQueries({ queryKey: ["config-files"] });
      qc.invalidateQueries({ queryKey: ["config-export"] });
      qc.invalidateQueries({ queryKey: ["meta"] });
      // The sidebar reads the hidden pages from the session.
      qc.invalidateQueries({ queryKey: ["session"] });
    },
  });

  if (values.isError) {
    return <Empty title={t("settings.loadFailed")} />;
  }

  const readOnly = values.data?.writable === false;
  const dirty = FIELDS.some(
    (spec) =>
      draft[spec.path] !== undefined && draft[spec.path] !== show(byPath.get(spec.path)?.value),
  );

  return (
    <div className="space-y-6">
      <Integrations />
      <Card>
        <h2 className="mb-1 text-sm font-semibold">{t("settings.title")}</h2>
        <p className="mb-4 text-xs text-slate-500">{t("settings.intro")}</p>
        {readOnly && (
          <div className="mb-3">
            <ConfigWriteNotice reason={values.data?.reason} />
          </div>
        )}

        <div className="grid gap-5 md:grid-cols-2">
          {FIELDS.map((spec) => {
            const meta = byPath.get(spec.path);
            const value = draft[spec.path] ?? "";
            return (
              <div key={spec.path} className={spec.kind === "pages" ? "md:col-span-2" : undefined}>
                {spec.kind === "pages" ? (
                  <div className="space-y-3">
                    <p className="text-xs text-ink-70">{t("usageSet.title")}</p>
                    <UsageSets
                      hidden={draft[spec.path] === undefined ? null : value.split(",").filter(Boolean)}
                      disabled={readOnly}
                      onChoose={(pages) => setDraft((d) => ({ ...d, [spec.path]: pages.join(",") }))}
                    />
                    <PageChecklist
                      label={t(spec.label)}
                      hidden={value.split(",").filter(Boolean)}
                      disabled={readOnly}
                      onChange={(pages) => setDraft((d) => ({ ...d, [spec.path]: pages.join(",") }))}
                    />
                  </div>
                ) : spec.kind === "regions" ? (
                  <RegionChecklist
                    label={t(spec.label)}
                    value={value.split(",").filter(Boolean)}
                    disabled={readOnly}
                    onChange={(regions) => setDraft((d) => ({ ...d, [spec.path]: regions.join(",") }))}
                  />
                ) : spec.kind === "adminEvents" ? (
                  <AdminEventChecklist
                    label={t(spec.label)}
                    value={value.split(",").filter(Boolean)}
                    disabled={readOnly}
                    onChange={(events) => setDraft((d) => ({ ...d, [spec.path]: events.join(",") }))}
                  />
                ) : (
                <Field label={t(spec.label)}>
                  {spec.kind === "bool" ? (
                    <Select
                      value={value === "true" ? "true" : "false"}
                      disabled={readOnly}
                      onChange={(e) => setDraft((d) => ({ ...d, [spec.path]: e.target.value }))}
                    >
                      <option value="false">{t("settings.off")}</option>
                      <option value="true">{t("settings.on")}</option>
                    </Select>
                  ) : spec.kind === "select" ? (
                    <Select
                      value={value}
                      disabled={readOnly}
                      onChange={(e) => setDraft((d) => ({ ...d, [spec.path]: e.target.value }))}
                    >
                      {(spec.options ?? []).map((option) => (
                        <option key={option} value={option}>
                          {option}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Input
                      type={spec.kind === "number" ? "number" : "text"}
                      value={value}
                      disabled={readOnly}
                      placeholder={t(spec.kind === "addresses" ? "settings.adminAddressesAny" : "settings.default")}
                      onChange={(e) => setDraft((d) => ({ ...d, [spec.path]: e.target.value }))}
                    />
                  )}
                </Field>
                )}
                <p className="mt-1 text-xs text-ink-70">{t(spec.help)}</p>
                {spec.kind === "addresses" && values.data?.client_ip && (
                  <p className="mt-1 text-xs text-ink-70">
                    {t("settings.adminAddressesYours", { address: values.data.client_ip })}
                  </p>
                )}
                {spec.kind === "addresses" && values.data?.admin_allowed_ips_overridden && (
                  <p className="mt-1 text-xs text-danger">{t("settings.adminAddressesOverridden")}</p>
                )}
                <p className="mt-0.5 text-xs text-slate-400">
                  <code>{spec.path}</code>
                  {meta?.set_in_file === false && ` · ${t("settings.usingDefault")}`}
                  {meta?.protected && ` · ${t("settings.protected")}`}
                </p>
              </div>
            );
          })}
        </div>

        <div className="mt-5 flex items-center gap-3">
          <Button
            size="sm"
            onClick={() => save.mutate()}
            disabled={readOnly || !dirty || save.isPending}
          >
            {save.isPending ? t("settings.saving") : t("settings.save")}
          </Button>
          {save.isError && (
            <p className="text-sm text-danger">
              {writeErrorMessage(save.error, t, "settings.saveFailed")}
            </p>
          )}
          {save.isSuccess && !dirty && (
            <span className="text-sm text-green-700">
              {canReload ? t("settings.applied") : t("modelForms.savedNoReload")}
            </span>
          )}
        </div>
      </Card>

      {canReload && <SecretsReload />}

      <Card>
        <p className="text-xs text-slate-500">{t("settings.everythingElse")}</p>
      </Card>
    </div>
  );
}

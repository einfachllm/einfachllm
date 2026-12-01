import { useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ConfigItem } from "../api";
import { Button, Card, Field, Input, Select, Tag } from "./ui";
import { useT } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { applySelectAll, filterModelIds, selectableIds, visibleSlice } from "../lib/chooseModels";

// Bulk "Choose models" picker: fetch the provider's own model list and add the
// checked ids as model entries in one draft revision. Mirrors the single-entry
// discover flow (ModelForms) but for many models at once.
//
// Hundreds of ids are expected (OpenRouter-style catalogs). The list is
// therefore search-filtered and only a capped slice is rendered; "select all"
// still applies to the FULL filtered set so a large catalog can be taken in
// one go without rendering every row. Already-configured names are shown but
// not selectable, and the backend skips them again on submit (idempotent).
export function ChooseModels({
  providerIds,
  existingNames,
  revision,
  canReload,
  onClose,
}: {
  providerIds: string[];
  existingNames: string[];
  revision: string | undefined;
  canReload: boolean;
  onClose: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [provider, setProvider] = useState(providerIds[0] ?? "");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  // A whole subscription provider's models can be marked flat-rate in one go:
  // prices 0 + the subscription badge, instead of editing each model later.
  const [asSubscription, setAsSubscription] = useState(false);
  const selectAllRef = useRef<HTMLInputElement>(null);

  const discovered = useQuery({
    queryKey: ["provider-models", provider],
    queryFn: () => api.providerModels(provider),
    enabled: provider !== "",
  });

  const existing = useMemo(() => new Set(existingNames), [existingNames]);
  const models = discovered.data?.models ?? [];
  const filtered = filterModelIds(models, search);
  const selectable = selectableIds(filtered, existing);
  const { shown, hidden } = visibleSlice(filtered);
  const allSelected = selectable.length > 0 && selectable.every((id) => selected.has(id));
  const someSelected = selectable.some((id) => selected.has(id));
  if (selectAllRef.current) selectAllRef.current.indeterminate = someSelected && !allSelected;

  const changeProvider = (id: string) => {
    setProvider(id);
    setSelected(new Set());
    setSearch("");
  };

  const save = useMutation({
    mutationFn: async () => {
      const entries: ConfigItem[] = [...selected].map((id) => ({
        name: id,
        provider,
        upstream_model: id,
        ...(asSubscription
          ? { subscription: true, input_price: 0, output_price: 0 }
          : {}),
      }));
      await api.bulkCreateConfigItems("models", entries, revision);
      await publish(canReload);
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["model-catalog"] });
      qc.invalidateQueries({ queryKey: ["config-items"] });
      qc.invalidateQueries({ queryKey: ["providers"] });
    },
    onSuccess: onClose,
  });

  const status = discovered.data?.status;
  const listReady = discovered.data !== undefined && status === "ok";

  return (
    <Card className="border border-slate-200">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold">{t("chooseModels.title")}</h2>
        <button type="button" className="text-sm text-slate-500 hover:underline" onClick={onClose}>
          {t("modelForms.close")}
        </button>
      </div>
      <p className="mb-3 text-xs text-slate-500">{t("chooseModels.subtitle")}</p>

      {providerIds.length === 0 ? (
        <p className="text-sm text-slate-500">{t("chooseModels.noProviders")}</p>
      ) : (
        <>
          <div className="mb-3 grid gap-3 sm:grid-cols-2">
            <Field label={t("modelForms.providerId")}>
              <Select value={provider} onChange={(e) => changeProvider(e.target.value)}>
                {providerIds.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label={t("chooseModels.search")}>
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("chooseModels.search")}
              />
            </Field>
          </div>

          {discovered.isPending ? (
            <p className="text-sm text-slate-500">{t("modelForms.discovering")}</p>
          ) : discovered.isError || (discovered.data && status !== "ok") ? (
            <p role="alert" className="text-sm text-accent2">
              {discovered.error instanceof Error
                ? discovered.error.message
                : t("modelForms.discoverFailed", { status: status ?? "error" })}
            </p>
          ) : (
            <>
              <label className="mb-2 flex items-center gap-1.5 text-sm">
                <input
                  ref={selectAllRef}
                  type="checkbox"
                  checked={allSelected}
                  disabled={selectable.length === 0}
                  onChange={(e) => setSelected(applySelectAll(selected, selectable, e.target.checked))}
                />
                {t("chooseModels.selectAll")}
                <span className="text-xs text-slate-500">
                  {t("chooseModels.selected", { n: selected.size })}
                </span>
              </label>
              <div className="max-h-72 space-y-1 overflow-y-auto rounded-md border border-line-soft p-2">
                {shown.length === 0 ? (
                  <p className="text-sm text-slate-500">{t("chooseModels.empty")}</p>
                ) : (
                  shown.map((id) => {
                    const already = existing.has(id);
                    return (
                      <label
                        key={id}
                        className="flex items-center gap-1.5 text-sm"
                        title={already ? t("chooseModels.alreadyAdded") : undefined}
                      >
                        <input
                          type="checkbox"
                          disabled={already}
                          checked={selected.has(id)}
                          onChange={(e) => {
                            const next = new Set(selected);
                            if (e.target.checked) next.add(id);
                            else next.delete(id);
                            setSelected(next);
                          }}
                        />
                        <span className={already ? "text-slate-400" : ""}>{id}</span>
                        {already && <Tag color="neutral">{t("chooseModels.alreadyAdded")}</Tag>}
                      </label>
                    );
                  })
                )}
              </div>
              {hidden > 0 && (
                <p className="mt-1 text-xs text-slate-500">
                  {t("chooseModels.capNote", { shown: shown.length, total: filtered.length })}
                </p>
              )}
            </>
          )}

          {save.isError && (
            <p role="alert" className="mt-2 text-sm text-red-600">
              {writeErrorMessage(save.error, t, "chooseModels.failed")}
            </p>
          )}

          <label className="mt-2 flex items-center gap-1.5 text-sm">
            <input
              type="checkbox"
              checked={asSubscription}
              onChange={(e) => setAsSubscription(e.target.checked)}
            />
            {t("chooseModels.asSubscription")}
          </label>
          <p className="mt-1 text-xs text-slate-500">
            {asSubscription ? t("chooseModels.subscriptionNote") : t("chooseModels.unpricedHint")}
          </p>
          <div className="mt-3 flex items-center justify-end gap-2">
            <Button className="bg-transparent text-slate-600 hover:bg-hover" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={selected.size === 0 || save.isPending || !listReady}
              onClick={() => save.mutate()}
            >
              {save.isPending ? t("chooseModels.adding") : t("chooseModels.update")}
            </Button>
          </div>
        </>
      )}
    </Card>
  );
}

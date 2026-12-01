import { useMutation, useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { Button, Card, CopyButton } from "../components/ui";
import { useT } from "../lib/i18n";

// Read-only JSON view of the database metadata. The UI never writes the
// document: entities are edited on their own pages (models, providers,
// policies, settings), and the raw document changes only through the
// config API or the YAML seed. Secret references stay unresolved.

export function ConfigEditor() {
  const t = useT();
  const files = useQuery({ queryKey: ["config-files"], queryFn: api.configFiles });
  // Active file lives in the URL (?file=…) so refresh and deep links keep it.
  const [params, setParams] = useSearchParams();
  const active = params.get("file");
  const setActive = (name: string) => setParams({ file: name });

  const data = files.data;
  const names = (data?.files ?? []).map((f) => f.name);
  const current = active != null && names.includes(active) ? active : (names[0] ?? null);
  const content = data?.files.find((f) => f.name === current)?.content ?? "";

  // Download a first-start seed (routing + orgs/teams + SSO mappings + limit
  // policies). Saved as einfachllm.yaml so it can drop straight into a fresh
  // deployment's config dir; JSON is valid YAML. Not a backup: no keys/spend.
  const exportConfig = useMutation({
    mutationFn: () => api.exportConfig(false, true),
    onSuccess: ({ content }) => {
      const url = URL.createObjectURL(new Blob([content], { type: "application/yaml" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = "einfachllm.yaml";
      a.click();
      URL.revokeObjectURL(url);
    },
  });

  const download = () => {
    if (!current) return;
    const blob = new Blob([content], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = current;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!data) {
    return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-500">{t("config.viewIntro")}</p>
        <Button
          onClick={() => exportConfig.mutate()}
          disabled={exportConfig.isPending}
          title={t("config.exportSeedNote")}
        >
          {t("config.exportSeed")}
        </Button>
      </div>

      {exportConfig.error && <p role="alert" className="text-sm text-red-600">{exportConfig.error.message}</p>}

      <div className="flex gap-1 rounded-lg border border-slate-200 p-1">
        {names.map((n) => (
          <button
            key={n}
            type="button"
            onClick={() => setActive(n)}
            className={
              "flex-1 rounded-md px-3 py-1.5 text-sm transition " +
              (n === current ? "bg-slate-900 text-white" : "text-slate-500 hover:bg-slate-100")
            }
          >
            {n}
          </button>
        ))}
      </div>

      <Card>
        <div className="mb-2 flex items-center justify-end gap-2">
          <CopyButton text={content} label={t("common.copy")} />
          <Button className="px-3 py-1 text-xs" onClick={download}>
            {t("config.download")}
          </Button>
        </div>
        <textarea
          className="h-[28rem] w-full resize-y rounded-md border border-slate-300 bg-slate-50 p-3 font-mono text-xs outline-none"
          spellCheck={false}
          value={content}
          readOnly
          aria-label={current ?? undefined}
        />
      </Card>
    </div>
  );
}

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SkillRow } from "../api";
import { Button, Card, Input, Select, Th, THead, rowCls } from "./ui";
import { useConfirm } from "./confirm";
import { useT } from "../lib/i18n";

const STATUS_CHIP: Record<SkillRow["status"], string> = {
  pending: "bg-amber-100 text-amber-700",
  approved: "bg-green-100 text-green-700",
  blocked: "bg-red-100 text-red-700",
};

function parseCsv(raw: string): string[] | null {
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : null;
}

export function SkillsPanel() {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [id, setId] = useState("");
  const [kind, setKind] = useState<"agent_skill" | "a2a_skill">("agent_skill");
  const [version, setVersion] = useState("1");
  const [hash, setHash] = useState("");
  const [allowedServers, setAllowedServers] = useState("");
  const [allowedTools, setAllowedTools] = useState("");
  const [allowedLlmTools, setAllowedLlmTools] = useState("");
  const [note, setNote] = useState("");

  const skills = useQuery({
    queryKey: ["skills"],
    queryFn: api.skills,
  });
  const invalidate = () => qc.invalidateQueries({ queryKey: ["skills"] });

  const upsert = useMutation({
    mutationFn: () =>
      api.upsertSkill(id.trim(), {
        kind,
        version: version.trim() || "1",
        content_hash: hash.trim(),
        allowed_servers: parseCsv(allowedServers),
        allowed_tools: parseCsv(allowedTools),
        allowed_llm_tools: parseCsv(allowedLlmTools),
        note: note.trim() || null,
      }),
    onSuccess: () => {
      setAdding(false);
      setId("");
      setVersion("1");
      setHash("");
      setAllowedServers("");
      setAllowedTools("");
      setAllowedLlmTools("");
      setNote("");
      invalidate();
    },
  });

  const decide = useMutation({
    mutationFn: ({
      skillId,
      status,
      expectedHash,
    }: {
      skillId: string;
      status: SkillRow["status"];
      expectedHash?: string;
    }) => api.decideSkill(skillId, status, undefined, expectedHash),
    onSuccess: invalidate,
    onError: invalidate,
  });

  const remove = useMutation({
    mutationFn: (skillId: string) => api.deleteSkill(skillId),
    onSuccess: invalidate,
  });

  const rows = skills.data?.skills ?? [];
  const canSave = id.trim().length > 0 && hash.trim().length > 0 && !upsert.isPending;
  const err = upsert.error || decide.error || remove.error;

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold">{t("skills.title")}</h2>
          <p className="text-xs text-slate-500">{t("skills.subtitle")}</p>
        </div>
        <Button
          type="button"
          size="sm"
          variant={adding ? "secondary" : "primary"}
          onClick={() => setAdding((v) => !v)}
        >
          {adding ? t("skills.cancel") : t("skills.register")}
        </Button>
      </div>

      {adding && (
        <div className="mb-4 rounded border border-line bg-slate-50/70 p-3 space-y-2">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <label className="text-xs text-slate-600">
              {t("skills.id")}
              <Input
                value={id}
                onChange={(e) => setId(e.target.value)}
                placeholder="code-review"
                className="mt-1 font-mono text-xs"
              />
            </label>
            <label className="text-xs text-slate-600">
              {t("skills.kind")}
              <Select
                value={kind}
                onChange={(e) => setKind(e.target.value as "agent_skill" | "a2a_skill")}
                className="mt-1 text-xs"
              >
                <option value="agent_skill">agent_skill</option>
                <option value="a2a_skill">a2a_skill</option>
              </Select>
            </label>
            <label className="text-xs text-slate-600">
              {t("skills.version")}
              <Input
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                placeholder="1.0"
                className="mt-1 font-mono text-xs"
              />
            </label>
            <label className="text-xs text-slate-600">
              {t("skills.hash")}
              <Input
                value={hash}
                onChange={(e) => setHash(e.target.value)}
                placeholder="sha256:..."
                className="mt-1 font-mono text-xs"
              />
            </label>
          </div>
          <div className="grid gap-2 sm:grid-cols-3">
            <label className="text-xs text-slate-600">
              {t("skills.allowedServers")}
              <Input
                value={allowedServers}
                onChange={(e) => setAllowedServers(e.target.value)}
                placeholder="github, jira"
                className="mt-1 font-mono text-xs"
              />
            </label>
            <label className="text-xs text-slate-600">
              {t("skills.allowedTools")}
              <Input
                value={allowedTools}
                onChange={(e) => setAllowedTools(e.target.value)}
                placeholder="github__read_*"
                className="mt-1 font-mono text-xs"
              />
            </label>
            <label className="text-xs text-slate-600">
              {t("skills.allowedLlmTools")}
              <Input
                value={allowedLlmTools}
                onChange={(e) => setAllowedLlmTools(e.target.value)}
                placeholder="@file_read, grep"
                className="mt-1 font-mono text-xs"
              />
            </label>
          </div>
          <div className="flex flex-wrap items-end justify-between gap-2">
            <label className="flex-1 min-w-[200px] text-xs text-slate-600">
              {t("skills.note")}
              <Input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                className="mt-1 text-xs"
              />
            </label>
            <Button type="button" size="sm" disabled={!canSave} onClick={() => upsert.mutate()}>
              {t("skills.save")}
            </Button>
          </div>
        </div>
      )}

      {err && (
        <p className="mb-2 text-xs text-red-700">
          {err instanceof Error ? err.message : String(err)}
        </p>
      )}

      {skills.isLoading ? (
        <p className="text-xs text-slate-500">{t("common.loading")}</p>
      ) : skills.isError ? (
        <div className="flex items-center gap-2 text-xs text-red-700">
          <span>{skills.error instanceof Error ? skills.error.message : String(skills.error)}</span>
          <Button type="button" size="sm" variant="secondary" onClick={() => skills.refetch()}>
            {t("skills.retry")}
          </Button>
        </div>
      ) : rows.length === 0 ? (
        <p className="text-xs text-slate-500">{t("skills.empty")}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <THead>
              <Th>{t("skills.id")}</Th>
              <Th>{t("skills.kind")}</Th>
              <Th>{t("skills.version")}</Th>
              <Th>{t("skills.status")}</Th>
              <Th>{t("skills.hash")}</Th>
              <Th>{t("skills.bounds")}</Th>
              <Th className="text-right">{t("skills.actions")}</Th>
            </THead>
            <tbody>
              {rows.map((row) => {
                const bounds: string[] = [];
                if (row.allowed_servers) bounds.push(`servers: ${row.allowed_servers.join(", ")}`);
                if (row.allowed_tools) bounds.push(`mcp: ${row.allowed_tools.join(", ")}`);
                if (row.allowed_llm_tools) bounds.push(`llm: ${row.allowed_llm_tools.join(", ")}`);
                return (
                  <tr key={row.id} className={rowCls}>
                    <td className="py-2 pr-3 font-mono font-medium">{row.id}</td>
                    <td className="py-2 pr-3 font-mono text-slate-600">{row.kind}</td>
                    <td className="py-2 pr-3 font-mono">{row.version}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_CHIP[row.status]}`}
                      >
                        {t(`skills.status.${row.status}`)}
                      </span>
                      {row.changed && (
                        <span className="ml-1 rounded bg-amber-50 px-1.5 py-0.5 text-[11px] text-amber-800">
                          {t("skills.changed")}
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-500 max-w-[180px] truncate" title={row.content_hash}>
                      {row.content_hash}
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-600">
                      {bounds.length > 0 ? bounds.join(" · ") : "—"}
                    </td>
                    <td className="py-2 text-right whitespace-nowrap space-x-2">
                      {row.status !== "approved" && (
                        <button
                          type="button"
                          className="text-xs text-green-700 hover:underline"
                          disabled={decide.isPending}
                          onClick={() =>
                            decide.mutate({
                              skillId: row.id,
                              status: "approved",
                              expectedHash: row.content_hash,
                            })
                          }
                        >
                          {t("skills.approve")}
                        </button>
                      )}
                      {row.status !== "blocked" && (
                        <button
                          type="button"
                          className="text-xs text-amber-700 hover:underline"
                          disabled={decide.isPending}
                          onClick={() => decide.mutate({ skillId: row.id, status: "blocked" })}
                        >
                          {t("skills.block")}
                        </button>
                      )}
                      {row.status !== "pending" && (
                        <button
                          type="button"
                          className="text-xs text-slate-600 hover:underline"
                          disabled={decide.isPending}
                          onClick={() => decide.mutate({ skillId: row.id, status: "pending" })}
                        >
                          {t("skills.resetPending")}
                        </button>
                      )}
                      <button
                        type="button"
                        className="text-xs text-danger hover:underline"
                        disabled={remove.isPending}
                        onClick={async () => {
                          if (
                            await confirm({
                              title: t("skills.confirmDelete", { id: row.id }),
                              confirmLabel: t("confirm.remove"),
                              danger: true,
                            })
                          ) {
                            remove.mutate(row.id);
                          }
                        }}
                      >
                        {t("skills.delete")}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

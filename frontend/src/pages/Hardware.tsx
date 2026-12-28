// The on-prem hardware overview: servers, which GPUs each local provider
// occupies, the models routed to it and how busy it is. The inventory is
// documentation an admin maintains (config:write); it never changes routing.
import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  ApiError,
  type HardwareDeployment,
  type HardwareReconcile,
  type HardwareServer,
} from "../api";
import { QueryStatus } from "../components/QueryStatus";
import { RefreshAll } from "../components/RefreshAll";
import { Button, Card, Empty, Field, Input, Kpi, rowCls, Select, Th, THead } from "../components/ui";
import { Form, FormActions, FormHeader, isDirty, RevealOnSubmit, useUnsavedGuard } from "../components/form";
import { ms, num } from "../lib/format";
import { useT } from "../lib/i18n";
import { tokenCount } from "../lib/tokens";
import { useConfirm } from "../components/confirm";

/** In-flight requests at or above this share of `max_concurrency` read as "at the limit". */
const NEAR_LIMIT = 0.9;

type Mismatch = { notLoaded: string[]; notConfigured: string[] } | null;

/** What the reconcile found for one provider: null while unknown or unprobeable. */
function mismatchOf(reconcile: HardwareReconcile | undefined, providerId: string): Mismatch {
  const entry = reconcile?.[providerId];
  if (!entry || entry.status !== "ok") return null;
  return {
    notLoaded: entry.configured_not_loaded ?? [],
    notConfigured: entry.loaded_not_configured ?? [],
  };
}

function hasMismatch(m: Mismatch): boolean {
  return !!m && (m.notLoaded.length > 0 || m.notConfigured.length > 0);
}

function nearLimit(d: HardwareDeployment): boolean {
  return d.max_concurrency != null && d.max_concurrency > 0 && d.inflight / d.max_concurrency >= NEAR_LIMIT;
}

function errorText(error: unknown): string {
  return error instanceof ApiError ? error.message : String(error);
}

/** A cell of the server's GPU strip: a run of GPUs one deployment holds alone,
 * or a single GPU (free, or shared by several deployments). */
type GpuCell = { gpus: number[]; deployments: HardwareDeployment[] };

function gpuCells(server: HardwareServer): GpuCell[] {
  const holders = (gpu: number) => server.deployments.filter((d) => d.gpus.includes(gpu));
  const cells: GpuCell[] = [];
  let gpu = 0;
  while (gpu < server.gpu_count) {
    const here = holders(gpu);
    if (here.length === 1) {
      const d = here[0];
      // Extend over the following GPUs this deployment holds alone.
      const run = [gpu];
      while (
        gpu + run.length < server.gpu_count &&
        d.gpus.includes(gpu + run.length) &&
        holders(gpu + run.length).length === 1
      ) {
        run.push(gpu + run.length);
      }
      cells.push({ gpus: run, deployments: here });
      gpu += run.length;
    } else {
      cells.push({ gpus: [gpu], deployments: here });
      gpu += 1;
    }
  }
  return cells;
}

function gpuLabel(gpus: number[]): string {
  return gpus.length === 1 ? `GPU ${gpus[0]}` : `GPU ${gpus[0]}–${gpus[gpus.length - 1]}`;
}

function Bar({ share, tone }: { share: number; tone: "ok" | "warn" | "full" }) {
  const color = { ok: "bg-accent", warn: "bg-amber-500", full: "bg-red-500" }[tone];
  return (
    <div className="h-1.5 w-24 rounded bg-slate-200">
      <div className={"h-1.5 rounded " + color} style={{ width: `${Math.min(100, Math.round(share * 100))}%` }} />
    </div>
  );
}

export function Hardware() {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canEdit = "config:write" in (session.data?.permissions ?? {});
  const overview = useQuery({ queryKey: ["hardware"], queryFn: api.hardware, refetchInterval: 15_000 });
  const reconcile = useQuery({ queryKey: ["hardware-reconcile"], queryFn: api.hardwareReconcile });
  // null = closed; "" = a new server; an id = editing that server.
  const [serverForm, setServerForm] = useState<string | null>(null);
  // null = closed; "" = a new placement; a provider id = editing it.
  const [deploymentForm, setDeploymentForm] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["hardware"] });

  const removeServer = useMutation({ mutationFn: api.deleteHardwareServer, onSettled: refresh });
  const removeDeployment = useMutation({ mutationFn: api.deleteHardwareDeployment, onSettled: refresh });

  const data = overview.data;
  const servers = data?.servers ?? [];
  const deployments = servers.flatMap((s) => s.deployments);
  const mismatches = deployments.filter((d) => hasMismatch(mismatchOf(reconcile.data, d.provider_id))).length;
  const atLimit = deployments.filter(nearLimit);
  const totals = data?.totals;
  const share = (used: number, total: number) => (total > 0 ? used / total : 0);
  const editingServer = servers.find((s) => s.id === serverForm);
  const editingDeployment = deployments.find((d) => d.provider_id === deploymentForm);
  const freeGpus = servers
    .map((s) => ({ server: s, free: s.gpu_count - new Set(s.deployments.flatMap((d) => d.gpus)).size }))
    .filter((x) => x.free > 0);

  const noServers = !!data && servers.length === 0;
  const addServer = (
    <Button size="sm" onClick={() => setServerForm("")}>
      {t("hardware.addServer")}
    </Button>
  );
  const addDeployment = (
    <Button size="sm" onClick={() => setDeploymentForm("")}>
      {t("hardware.addDeployment")}
    </Button>
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-sm text-slate-500">{t("hardware.intro")}</p>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-500" role="status">
            {reconcile.isFetching
              ? t("hardware.reconciling")
              : reconcile.dataUpdatedAt > 0
                ? t("hardware.reconciledAt", { time: new Date(reconcile.dataUpdatedAt).toLocaleTimeString() })
                : ""}
          </span>
          <button
            type="button"
            className="rounded-md border border-line px-3 py-1 text-xs hover:bg-hover"
            onClick={() => reconcile.refetch()}
            disabled={reconcile.isFetching}
          >
            {t("hardware.reconcile")}
          </button>
          <RefreshAll />
          {canEdit && (
            <>
              {!noServers && addServer}
              {deployments.length > 0 && addDeployment}
            </>
          )}
        </div>
      </div>

      <QueryStatus query={overview} quiet />

      {canEdit && serverForm !== null && (
        <ServerForm
          key={serverForm}
          existing={editingServer}
          onClose={() => setServerForm(null)}
          onSaved={refresh}
        />
      )}
      {canEdit && deploymentForm !== null && data && (
        <DeploymentForm
          key={deploymentForm}
          servers={servers}
          providers={
            editingDeployment ? [editingDeployment.provider_id] : data.unplaced_providers
          }
          existing={editingDeployment}
          onClose={() => setDeploymentForm(null)}
          onSaved={refresh}
        />
      )}

      {totals && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Kpi label={t("hardware.kpi.servers")} value={num.format(totals.servers)} />
          <Kpi
            label={t("hardware.kpi.gpus")}
            value={`${num.format(totals.gpus_used)} / ${num.format(totals.gpus)}`}
            delta={<Bar share={share(totals.gpus_used, totals.gpus)} tone="ok" />}
          />
          <Kpi
            label={t("hardware.kpi.memory")}
            value={`${num.format(totals.memory_gb_used)} / ${num.format(totals.memory_gb)} GB`}
            delta={<Bar share={share(totals.memory_gb_used, totals.memory_gb)} tone="ok" />}
          />
          <Kpi
            label={t("hardware.kpi.deployments")}
            value={num.format(totals.deployments)}
            delta={
              <span className="space-x-2">
                {mismatches > 0 && (
                  <span className="text-amber-700">{t("hardware.kpi.mismatches", { count: mismatches })}</span>
                )}
                {atLimit.length > 0 && (
                  <span className="text-danger">{t("hardware.kpi.atLimit", { count: atLimit.length })}</span>
                )}
              </span>
            }
          />
        </div>
      )}

      {(removeServer.isError || removeDeployment.isError) && (
        <p className="text-sm text-danger">{errorText(removeServer.error ?? removeDeployment.error)}</p>
      )}

      <section>
        <h2 className="mb-2 text-sm font-semibold">{t("hardware.serversTitle")}</h2>
        {data && servers.length === 0 && (
          <Card>
            <Empty
              title={t("hardware.noServers")}
              hint={canEdit ? t("hardware.noServersHint") : undefined}
              action={canEdit && serverForm === null && addServer}
            />
          </Card>
        )}
        <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {servers.map((server) => {
            const deviating = server.deployments.some((d) => hasMismatch(mismatchOf(reconcile.data, d.provider_id)));
            return (
              <Card key={server.id} className={deviating ? "border-amber-500" : ""}>
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <div className="font-medium">
                    {server.id}
                    {deviating && (
                      <span className="ml-2 rounded-sm bg-amber-100 px-1.5 py-0.5 text-[11px] text-amber-700">
                        {t("hardware.deviation")}
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-slate-500">{server.location}</div>
                </div>
                <div className="mb-3 text-xs text-slate-500">
                  {server.gpu_count}× {server.gpu_model} · {server.gpu_memory_gb} GB
                </div>
                <div className="grid grid-cols-4 gap-2">
                  {gpuCells(server).map((cell) => (
                    <GpuTile key={cell.gpus[0]} cell={cell} server={server} reconcile={reconcile.data} />
                  ))}
                </div>
                {server.notes && <p className="mt-3 text-xs text-slate-500">{server.notes}</p>}
                {canEdit && (
                  <div className="mt-3 flex gap-3 text-xs">
                    <button type="button" className="text-accent hover:underline" onClick={() => setServerForm(server.id)}>
                      {t("hardware.edit")}
                    </button>
                    <button
                      type="button"
                      className="text-danger hover:underline"
                      disabled={removeServer.isPending}
                      onClick={async () => {
                        if ((await confirm({ title: t("hardware.confirmDeleteServer", { id: server.id }), confirmLabel: t("confirm.delete"), danger: true }))) {
                          removeServer.mutate(server.id);
                        }
                      }}
                    >
                      {t("hardware.delete")}
                    </button>
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      </section>

      {servers.length > 0 && (
        <Card>
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">{t("hardware.deploymentsTitle")}</h2>
            <span className="text-xs text-slate-500">
              {data?.usage_visible ? t("hardware.usageNote") : t("hardware.usageHidden")}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <THead>
                <Th>{t("hardware.th.provider")}</Th>
                <Th>{t("hardware.th.placement")}</Th>
                <Th>{t("hardware.th.models")}</Th>
                <Th>{t("hardware.th.inflight")}</Th>
                <Th right>{t("hardware.th.tokensPerDay")}</Th>
                <Th right>{t("hardware.th.teams")}</Th>
                <Th right>{t("hardware.th.ttft")}</Th>
                {canEdit && <Th />}
              </THead>
              <tbody>
                {deployments.map((d) => (
                  <tr key={d.provider_id} className={rowCls}>
                    <td className="py-2">
                      <div className="font-medium">{d.provider_id}</div>
                      <ReconcileLine deployment={d} reconcile={reconcile.data} />
                    </td>
                    <td className="py-2 text-xs text-slate-600 whitespace-nowrap">
                      {d.server_id} · {gpuLabel(d.gpus)}
                      {d.engine ? ` · ${d.engine}` : ""}
                    </td>
                    <td className="py-2 text-xs text-slate-600">
                      {d.models.map((m) => m.name).join(", ") || "—"}
                      {d.aliases.length > 0 && (
                        <div className="text-slate-500">{t("hardware.aliases", { names: d.aliases.join(", ") })}</div>
                      )}
                    </td>
                    <td className="py-2">
                      {d.max_concurrency != null ? (
                        <div className="flex items-center gap-2">
                          <Bar
                            share={share(d.inflight, d.max_concurrency)}
                            tone={nearLimit(d) ? "full" : share(d.inflight, d.max_concurrency) >= 0.7 ? "warn" : "ok"}
                          />
                          <span className={"text-xs tabular-nums " + (nearLimit(d) ? "text-danger" : "text-slate-600")}>
                            {d.inflight} / {d.max_concurrency}
                          </span>
                        </div>
                      ) : (
                        <span className="text-xs text-slate-600">{t("hardware.noCap", { count: d.inflight })}</span>
                      )}
                    </td>
                    <td className="py-2 text-right text-xs tabular-nums">
                      {d.usage ? tokenCount(d.usage.tokens_per_day) : "—"}
                    </td>
                    <td className="py-2 text-right text-xs tabular-nums">{d.usage ? d.usage.teams : "—"}</td>
                    <td className="py-2 text-right text-xs tabular-nums">{ms(d.usage?.avg_ttft_ms)}</td>
                    {canEdit && (
                      <td className="py-2 text-right text-xs whitespace-nowrap">
                        <button type="button" className="text-accent hover:underline" onClick={() => setDeploymentForm(d.provider_id)}>
                          {t("hardware.edit")}
                        </button>
                        <button
                          type="button"
                          className="ml-3 text-danger hover:underline"
                          disabled={removeDeployment.isPending}
                          onClick={async () => {
                            if ((await confirm({ title: t("hardware.confirmDeleteDeployment", { id: d.provider_id }), confirmLabel: t("confirm.remove"), danger: true }))) {
                              removeDeployment.mutate(d.provider_id);
                            }
                          }}
                        >
                          {t("hardware.remove")}
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            {deployments.length === 0 && (
              <Empty
                title={t("hardware.noDeployments")}
                hint={t("hardware.noDeploymentsHint")}
                action={canEdit && deploymentForm === null && addDeployment}
              />
            )}
          </div>
          {atLimit.length > 0 && (
            <div className="mt-3 rounded-sm bg-red-100 px-3 py-2.5 text-xs text-red-700">
              {t("hardware.limitHint", { names: atLimit.map((d) => d.provider_id).join(", ") })}
              {freeGpus.length > 0 &&
                " " +
                  t("hardware.freeGpus", {
                    list: freeGpus.map((x) => `${x.server.id} (${x.free}× ${x.server.gpu_memory_gb} GB)`).join(", "),
                  })}
            </div>
          )}
        </Card>
      )}

      {data && data.unplaced_providers.length > 0 && (
        <Card>
          <h2 className="mb-1 text-sm font-semibold">{t("hardware.unplacedTitle")}</h2>
          <p className="text-xs text-slate-500">{t("hardware.unplacedNote")}</p>
          <p className="mt-2 text-sm">{data.unplaced_providers.join(", ")}</p>
        </Card>
      )}
    </div>
  );
}

function GpuTile({
  cell,
  server,
  reconcile,
}: {
  cell: GpuCell;
  server: HardwareServer;
  reconcile: HardwareReconcile | undefined;
}) {
  const t = useT();
  const span = ["col-span-1", "col-span-1", "col-span-2", "col-span-3", "col-span-4"][Math.min(cell.gpus.length, 4)];
  if (cell.deployments.length === 0) {
    return (
      <div className={span + " flex flex-col items-center justify-center rounded-md border-2 border-dashed border-line p-2 text-slate-500"}>
        <div className="text-[10px]">{gpuLabel(cell.gpus)}</div>
        <div className="text-xs">{t("hardware.free")}</div>
        <div className="text-[10px]">{server.gpu_memory_gb} GB</div>
      </div>
    );
  }
  return (
    <div className={span + " space-y-1.5"}>
      {cell.deployments.map((d) => {
        const mismatch = mismatchOf(reconcile, d.provider_id);
        const deviating = hasMismatch(mismatch) || !d.provider_configured;
        const capacity = d.gpus.length * server.gpu_memory_gb;
        const hue = server.deployments.indexOf(d) % 6;
        return (
          <div
            key={d.provider_id}
            data-hue={hue}
            className={
              "rounded-md p-2 " +
              (deviating ? "border-2 border-dashed border-amber-500 bg-amber-50 text-amber-800" : "bg-accent-100 text-accent-800")
            }
          >
            <div className="text-[10px]">
              {gpuLabel(cell.gpus)}
              {d.gpus.length > 1 && cell.gpus.length === 1 ? ` · ${gpuLabel(d.gpus)}` : ""}
            </div>
            <div className="truncate text-xs font-medium" title={d.provider_id}>
              {d.models.map((m) => m.name).join(", ") || d.provider_id}
            </div>
            <div className="text-[10px] opacity-80">
              {d.memory_gb != null ? `${d.memory_gb}/${capacity} GB` : `${capacity} GB`}
            </div>
            {!d.provider_configured && <div className="text-[10px]">{t("hardware.providerGone")}</div>}
            {mismatch && mismatch.notConfigured.length > 0 && (
              <div className="text-[10px]">
                {t("hardware.loadedNotConfigured", { names: mismatch.notConfigured.join(", ") })}
              </div>
            )}
            {mismatch && mismatch.notLoaded.length > 0 && (
              <div className="text-[10px]">
                {t("hardware.configuredNotLoaded", { names: mismatch.notLoaded.join(", ") })}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

function ReconcileLine({
  deployment,
  reconcile,
}: {
  deployment: HardwareDeployment;
  reconcile: HardwareReconcile | undefined;
}) {
  const t = useT();
  if (!deployment.provider_configured) {
    return <div className="text-xs text-amber-700">{t("hardware.providerGone")}</div>;
  }
  const entry = reconcile?.[deployment.provider_id];
  if (!entry) return <div className="text-xs text-slate-400">…</div>;
  if (entry.status !== "ok") {
    return <div className="text-xs text-danger">● {t("hardware.engine", { status: entry.status })}</div>;
  }
  const mismatch = mismatchOf(reconcile, deployment.provider_id);
  if (!hasMismatch(mismatch)) {
    return <div className="text-xs text-green-700">● {t("hardware.asConfigured")}</div>;
  }
  return <div className="text-xs text-amber-700">● {t("hardware.deviation")}</div>;
}

function FormCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold">{title}</h2>
      {children}
    </Card>
  );
}

function ServerForm({
  existing,
  onClose,
  onSaved,
}: {
  existing: HardwareServer | undefined;
  onClose: () => void;
  onSaved: () => void;
}) {
  const t = useT();
  const [id, setId] = useState(existing?.id ?? "");
  const [location, setLocation] = useState(existing?.location ?? "");
  const [gpuModel, setGpuModel] = useState(existing?.gpu_model ?? "");
  const [gpuCount, setGpuCount] = useState(String(existing?.gpu_count ?? 1));
  const [gpuMemory, setGpuMemory] = useState(String(existing?.gpu_memory_gb ?? 80));
  const [notes, setNotes] = useState(existing?.notes ?? "");
  const [initial] = useState(() => ({
    id: existing?.id ?? "",
    location: existing?.location ?? "",
    gpuModel: existing?.gpu_model ?? "",
    gpuCount: String(existing?.gpu_count ?? 1),
    gpuMemory: String(existing?.gpu_memory_gb ?? 80),
    notes: existing?.notes ?? "",
  }));
  const leave = useUnsavedGuard(isDirty(initial, { id, location, gpuModel, gpuCount, gpuMemory, notes }));
  const countNum = Number(gpuCount);
  const memNum = Number(gpuMemory);
  const errors = {
    id: !existing && !id.trim() ? t("form.fieldRequired") : null,
    gpuModel: !gpuModel.trim() ? t("form.fieldRequired") : null,
    gpuCount:
      !gpuCount.trim() || !Number.isInteger(countNum) || countNum < 1 || countNum > 64
        ? t("form.errPositiveRange", { min: 1, max: 64 })
        : null,
    gpuMemory:
      !gpuMemory.trim() || !Number.isInteger(memNum) || memNum < 1 || memNum > 4096
        ? t("form.errPositiveRange", { min: 1, max: 4096 })
        : null,
  };
  const valid = Object.values(errors).every((e) => e === null);
  const save = useMutation({
    mutationFn: () => {
      const input = {
        location: location || null,
        gpu_model: gpuModel,
        gpu_count: countNum,
        gpu_memory_gb: memNum,
        notes: notes || null,
      };
      return existing ? api.replaceHardwareServer(existing.id, input) : api.createHardwareServer(id, input);
    },
    onSuccess: () => {
      onSaved();
      onClose();
    },
  });
  const title = existing ? t("hardware.editServer", { id: existing.id }) : t("hardware.addServer");
  return (
    <Form
      valid={valid}
      onSubmit={() => save.mutate()}
      className="max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={title}
    >
      <FormHeader title={title} onClose={() => leave(onClose)} pending={save.isPending} />
      <div className="grid gap-3 p-4 md:grid-cols-3">
        <Field label={t("hardware.f.id")} required={!existing} error={errors.id}>
          <Input value={id} onChange={(e) => setId(e.target.value)} disabled={!!existing} placeholder="gpu-fra-01" />
        </Field>
        <Field label={t("hardware.f.location")}>
          <Input value={location} onChange={(e) => setLocation(e.target.value)} placeholder="RZ Frankfurt · Rack B4" />
        </Field>
        <Field label={t("hardware.f.gpuModel")} required error={errors.gpuModel}>
          <Input value={gpuModel} onChange={(e) => setGpuModel(e.target.value)} placeholder="NVIDIA H100" />
        </Field>
        <Field label={t("hardware.f.gpuCount")} required error={errors.gpuCount}>
          <Input type="number" min={1} max={64} value={gpuCount} onChange={(e) => setGpuCount(e.target.value)} />
        </Field>
        <Field label={t("hardware.f.gpuMemory")} required error={errors.gpuMemory}>
          <Input type="number" min={1} max={4096} unit={t("unit.gb")} value={gpuMemory} onChange={(e) => setGpuMemory(e.target.value)} />
        </Field>
        <Field label={t("hardware.f.notes")}>
          <Input value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
      </div>
      <FormActions
        submitLabel={t("hardware.save")}
        pending={save.isPending}
        onCancel={() => leave(onClose)}
        error={save.isError ? errorText(save.error) : null}
      />
    </Form>
  );
}

function DeploymentForm({
  servers,
  providers,
  existing,
  onClose,
  onSaved,
}: {
  servers: HardwareServer[];
  providers: string[];
  existing: HardwareDeployment | undefined;
  onClose: () => void;
  onSaved: () => void;
}) {
  const t = useT();
  const [provider, setProvider] = useState(existing?.provider_id ?? providers[0] ?? "");
  const [serverId, setServerId] = useState(existing?.server_id ?? servers[0]?.id ?? "");
  const [gpus, setGpus] = useState<number[]>(existing?.gpus ?? []);
  const [memory, setMemory] = useState(existing?.memory_gb != null ? String(existing.memory_gb) : "");
  const [memoryBadInput, setMemoryBadInput] = useState(false);
  const [engine, setEngine] = useState(existing?.engine ?? "");
  const [notes, setNotes] = useState(existing?.notes ?? "");
  const [revealed, setRevealed] = useState(false);
  const [initial] = useState(() => ({
    provider: existing?.provider_id ?? providers[0] ?? "",
    serverId: existing?.server_id ?? servers[0]?.id ?? "",
    gpus: existing?.gpus ?? [],
    memory: existing?.memory_gb != null ? String(existing.memory_gb) : "",
    engine: existing?.engine ?? "",
    notes: existing?.notes ?? "",
  }));
  const leave = useUnsavedGuard(
    memoryBadInput || isDirty(initial, { provider, serverId, gpus, memory, engine, notes }),
  );
  const server = servers.find((s) => s.id === serverId);
  const maxMemory = gpus.length * (server?.gpu_memory_gb ?? 0);
  const memoryTrimmed = memory.trim();
  const memoryValue = memoryTrimmed === "" ? null : Number(memoryTrimmed);
  const errors = {
    provider: !provider ? t("form.fieldRequired") : null,
    gpus: gpus.length === 0 ? t("form.fieldRequired") : null,
    memory:
      memoryBadInput ||
      (memoryValue !== null && (!Number.isInteger(memoryValue) || memoryValue < 0 || memoryValue > maxMemory))
        ? t("form.errPositiveRange", { min: 0, max: maxMemory })
        : null,
  };
  const valid = !errors.provider && !errors.gpus && !errors.memory;
  const save = useMutation({
    mutationFn: () =>
      api.putHardwareDeployment(provider, {
        server_id: serverId,
        gpus,
        memory_gb: memoryValue,
        engine: engine || null,
        notes: notes || null,
      }),
    onSuccess: () => {
      onSaved();
      onClose();
    },
  });
  if (!existing && providers.length === 0) {
    return (
      <FormCard title={t("hardware.addDeployment")}>
        <p className="text-sm text-slate-500">{t("hardware.noUnplaced")}</p>
        <Button variant="secondary" size="sm" className="mt-2" onClick={onClose}>
          {t("common.cancel")}
        </Button>
      </FormCard>
    );
  }
  const title = existing ? t("hardware.editDeployment", { id: existing.provider_id }) : t("hardware.addDeployment");
  return (
    <Form
      valid={valid}
      onSubmit={() => save.mutate()}
      className="max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={title}
    >
      <FormHeader title={title} onClose={() => leave(onClose)} pending={save.isPending} />
      <RevealOnSubmit onReveal={() => setRevealed(true)} />
      <div className="grid gap-3 p-4 md:grid-cols-3">
        <Field label={t("hardware.f.provider")} required error={errors.provider}>
          <Select value={provider} onChange={(e) => setProvider(e.target.value)} disabled={!!existing}>
            {providers.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </Select>
        </Field>
        <Field label={t("hardware.f.server")} required>
          <Select
            value={serverId}
            onChange={(e) => {
              setServerId(e.target.value);
              setGpus([]);
            }}
          >
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id} ({s.gpu_count}× {s.gpu_model})
              </option>
            ))}
          </Select>
        </Field>
        <Field label={t("hardware.f.engine")}>
          <Input value={engine} onChange={(e) => setEngine(e.target.value)} placeholder="vLLM" />
        </Field>
        <fieldset
          className="space-y-1 md:col-span-3"
          data-invalid={errors.gpus ? "" : undefined}
          aria-invalid={revealed && !!errors.gpus ? true : undefined}
          aria-describedby={revealed && errors.gpus ? "hardware-gpus-error" : undefined}
        >
          <legend className="text-xs text-ink-70 required-mark">{t("hardware.f.gpus")}</legend>
          <div className="flex flex-wrap gap-3">
            {Array.from({ length: server?.gpu_count ?? 0 }, (_, gpu) => {
              const taken = server?.deployments.filter((d) => d.provider_id !== provider && d.gpus.includes(gpu)) ?? [];
              return (
                <label key={gpu} className="flex items-center gap-1.5 text-sm">
                  <input
                    type="checkbox"
                    className="accent-accent"
                    checked={gpus.includes(gpu)}
                    aria-invalid={revealed && !!errors.gpus ? true : undefined}
                    aria-describedby={revealed && errors.gpus ? "hardware-gpus-error" : undefined}
                    onChange={(e) =>
                      setGpus((current) =>
                        e.target.checked ? [...current, gpu].sort((a, b) => a - b) : current.filter((g) => g !== gpu),
                      )
                    }
                  />
                  GPU {gpu}
                  {taken.length > 0 && (
                    <span className="text-xs text-slate-500">({taken.map((d) => d.provider_id).join(", ")})</span>
                  )}
                </label>
              );
            })}
          </div>
          {revealed && errors.gpus && (
            <p id="hardware-gpus-error" className="text-xs text-danger">
              {errors.gpus}
            </p>
          )}
        </fieldset>
        <Field label={t("hardware.f.memory")} error={errors.memory}>
          <Input
            type="number"
            min={0}
            max={maxMemory}
            unit={t("unit.gb")}
            value={memory}
            onChange={(e) => {
              setMemory(e.target.value);
              setMemoryBadInput(e.target.validity.badInput);
            }}
          />
        </Field>
        <Field label={t("hardware.f.notes")}>
          <Input value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
      </div>
      <FormActions
        submitLabel={t("hardware.save")}
        pending={save.isPending}
        onCancel={() => leave(onClose)}
        error={save.isError ? errorText(save.error) : null}
      />
    </Form>
  );
}

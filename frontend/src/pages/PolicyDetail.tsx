import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import {
  api,
  type BudgetPolicy,
  type BudgetWindow,
  type CacheBody,
  type CachePolicy,
  type LimitPolicy,
  type LimitPolicyBody,
  type PolicyAttachment,
  type PolicyImpact,
  type ToolAccessBody,
  type ToolAccessPolicy,
} from "../api";
import {
  attachmentHref,
  formatTs,
  ImpactPanel,
  StatusBadge,
} from "../components/VersionedPolicyPanel";
import { Card, Empty, rowStaticCls, Th, THead } from "../components/ui";
import { PolicyDims } from "./Policies";
import { useCacheSummary } from "../components/CachePolicySelect";
import { useT, type MessageKey } from "../lib/i18n";

// One policy, whole: its definition, its versions, where it is attached and
// what those attachments are doing right now.
//
// The list on the Policies page answers "which policies exist"; this page
// answers "where is this policy in effect and who is it hurting". It is the
// target of every attachment badge, so the answer to "attached to" is one
// click away instead of a dead label.
//
// Everything here reads endpoints that already exist: the list payload (which
// carries each policy's attachments, and — for all-scope readers — the
// version records), the per-policy read (the full history) and the impact
// preview. No new backend route.
type Kind = "limit" | "budget" | "tool_access" | "cache";

function AttachmentRow({ a }: { a: PolicyAttachment }) {
  const t = useT();
  const href = attachmentHref(a.scope, a.id);
  return (
    <tr className={rowStaticCls}>
      <td className="py-1.5 pr-3 text-slate-500">{t(`policies.scope.${a.scope}` as MessageKey)}</td>
      <td className="py-1.5 pr-3 font-mono text-xs">
        {href ? (
          <Link to={href} className="hover:underline">
            {a.id}
          </Link>
        ) : (
          a.id
        )}
      </td>
    </tr>
  );
}

function BudgetWindows({ windows }: { windows: BudgetWindow[] }) {
  const t = useT();
  return (
    <span>
      {windows
        .map((w) => `${w.amount} / ${t(`policies.period.${w.period}` as MessageKey)}`)
        .join(" · ")}
    </span>
  );
}

function ToolAccessBodyView({ body }: { body: ToolAccessBody }) {
  const t = useT();
  const section = (name: string, s: { allow: string[]; deny: string[] } | null | undefined) => {
    if (s == null) return null;
    const list = (patterns: string[]) => (patterns.length ? patterns.join(", ") : t("policies.toolEmptyList"));
    return (
      <li key={name}>
        <span className="font-medium">{name}</span>:{" "}
        {t("toolEditor.allow")}: {list(s.allow)} · {t("toolEditor.deny")}: {list(s.deny)}
      </li>
    );
  };
  return (
    <ul className="list-inside list-disc text-xs">
      {section(t("toolEditor.serversTitle"), body.servers)}
      {section(t("toolEditor.toolsTitle"), body.tools)}
      {section(t("toolEditor.llmToolsTitle"), body.llm_tools)}
      {section(t("toolEditor.skillsTitle"), body.skills)}
      {body.llm_tool_mode && (
        <li key="llm_tool_mode">
          <span className="font-medium">{t("toolEditor.llmToolModeLabel")}</span>: {body.llm_tool_mode}
        </li>
      )}
      {(body.arg_rules?.length ?? 0) > 0 && (
        <li key="arg_rules">
          <span className="font-medium">{t("toolEditor.argRulesTitle")}</span>:{" "}
          {body.arg_rules!
            .map((r) => `[${r.scope ?? "any"}] ${r.tool}.${r.argument} ~ ${r.pattern} → ${r.action}`)
            .join("; ")}
        </li>
      )}
    </ul>
  );
}

export function PolicyDetail() {
  const { id = "" } = useParams();
  // React Router reuses this component across `/policies/:id` changes. The
  // impact preview and its error belong to one policy, so key the view on the
  // id: navigating to another policy starts with no preview from the old one.
  return <PolicyDetailView key={id} id={id} />;
}

function PolicyDetailView({ id }: { id: string }) {
  const t = useT();
  const list = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  // The per-policy read is all-scope only. The list says whether this reader
  // has it — version records come with a row for all-scope readers only — so
  // a team-scoped reader never sends a read that can only be refused, and
  // keeps the definition + attachments from the list above.
  const listed = list.data
    ? [
        ...list.data.limit_policies,
        ...list.data.budget_policies,
        ...list.data.tool_access_policies,
        ...(list.data.cache_policies ?? []),
      ].find((p) => p.id === id)
    : undefined;
  const detail = useQuery({
    queryKey: ["policy", id],
    queryFn: () => api.policy(id),
    enabled: !!id && listed?.active !== undefined,
    retry: false,
  });
  const [impact, setImpact] = useState<PolicyImpact | null>(null);
  const [impactError, setImpactError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const cacheSummary = useCacheSummary();

  if (list.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  if (list.isError)
    return <p className="text-sm text-danger">{(list.error as Error).message}</p>;

  const data = list.data;
  const limit = data?.limit_policies.find((p) => p.id === id);
  const budget = data?.budget_policies.find((p) => p.id === id);
  const tool = data?.tool_access_policies.find((p) => p.id === id);
  const cache = data?.cache_policies?.find((p) => p.id === id);
  const policy = (limit ?? budget ?? tool ?? cache) as
    | LimitPolicy
    | BudgetPolicy
    | ToolAccessPolicy
    | CachePolicy
    | undefined;
  if (!policy) {
    return (
      <div className="space-y-4">
        <BackLink />
        <Card>
          <Empty title={t("policyDetail.notFound")} hint={t("policyDetail.notFoundHint")} />
        </Card>
      </div>
    );
  }
  const kind: Kind = limit ? "limit" : budget ? "budget" : tool ? "tool_access" : "cache";
  const kindLabel: MessageKey =
    kind === "limit"
      ? "policyDetail.kind.limit"
      : kind === "budget"
        ? "policyDetail.kind.budget"
        : kind === "cache"
          ? "policyDetail.kind.cache"
          : "policyDetail.kind.toolAccess";
  // `active` is absent (undefined) for a narrow reader, null for an
  // inactive policy: the two must read differently. Only the version
  // records are withheld from a narrow reader; the definition is not.
  const canSeeVersions = policy.active !== undefined;
  const active = policy.active ?? null;
  const draft = policy.draft ?? null;
  // The row-level values are the active version's for every reader, so they
  // are what the definition renders from; null throughout means no active
  // version, i.e. the policy enforces nothing.
  const definition =
    kind === "limit" ? (
      [limit?.rpm, limit?.tpm, limit?.successful_rpm].some((v) => v != null) ? (
        <PolicyDims p={limit as LimitPolicy} />
      ) : null
    ) : kind === "budget" ? (
      budget?.windows ? <BudgetWindows windows={budget.windows} /> : null
    ) : kind === "cache" ? (
      cache?.body ? <span>{cacheSummary(cache.body)}</span> : null
    ) : tool?.body ? (
      <ToolAccessBodyView body={tool.body} />
    ) : null;
  const draftDefinition = !draft
    ? null
    : kind === "limit" ? (
        <PolicyDims p={draft.body as LimitPolicyBody} />
      ) : kind === "budget" ? (
        <BudgetWindows windows={budget?.draft_windows ?? []} />
      ) : kind === "cache" ? (
        <span>{cacheSummary(draft.body as CacheBody)}</span>
      ) : (
        <ToolAccessBodyView body={draft.body as ToolAccessBody} />
      );
  const versions = detail.data?.versions ?? [];

  const loadImpact = async () => {
    setBusy(true);
    setImpactError(null);
    try {
      setImpact(await api.policyImpact(policy.id));
    } catch (err) {
      setImpactError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <BackLink />
      <Card>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <h2 className="text-lg font-semibold">{policy.name}</h2>
          <span className="rounded bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600">
            {t(kindLabel)}
          </span>
          {canSeeVersions ? (
            <>
              {active ? <StatusBadge status="active" /> : <StatusBadge status="inactive" />}
              {draft ? <StatusBadge status="draft" /> : null}
            </>
          ) : null}
        </div>
        {policy.description && <p className="mb-3 text-sm text-slate-600">{policy.description}</p>}

        <h3 className="mb-1 text-xs font-semibold uppercase tracking-[0.08em] text-ink-60">
          {t("policyDetail.definition")}
        </h3>
        {definition ? (
          <div className="text-sm" data-testid="policy-definition">
            {definition}
            {active && (
              <p className="mt-1 text-xs text-slate-400">
                {t("policyDetail.versionActive", { n: active.version })}
              </p>
            )}
          </div>
        ) : policy.attachments.length > 0 ? (
          <p className="text-sm text-amber-700">{t("policies.inertWarning")}</p>
        ) : (
          <p className="text-sm text-slate-500">{t("policies.enforcesNothing")}</p>
        )}
        {draftDefinition && draft && (
          <div className="mt-2 text-sm text-amber-700" data-testid="policy-draft">
            {t("policies.draftValues")} {draftDefinition}
            <p className="mt-1 text-xs text-slate-400">v{draft.version}</p>
          </div>
        )}
      </Card>

      <Card>
        <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-[0.08em] text-ink-60">
            {t("policies.th.attachedTo")} · {policy.attachments.length}
          </h3>
          <button
            type="button"
            className="text-xs text-slate-600 underline disabled:text-slate-400"
            disabled={busy || !canSeeVersions}
            title={canSeeVersions ? undefined : t("policyDetail.versionsRestricted")}
            onClick={() => void loadImpact()}
          >
            {t("policies.impact")}
          </button>
        </div>
        {policy.attachments.length === 0 ? (
          <p className="text-sm text-slate-500">{t("policies.unused")}</p>
        ) : (
          <table className="w-full text-sm">
            <THead>
              <Th>{t("policies.attachScope")}</Th>
              <Th>{t("policies.attachId")}</Th>
            </THead>
            <tbody>
              {policy.attachments.map((a) => (
                <AttachmentRow key={`${a.scope}:${a.id}`} a={a} />
              ))}
            </tbody>
          </table>
        )}
        {impactError && <p className="mt-2 text-sm text-danger">{impactError}</p>}
        {impact && <ImpactPanel impact={impact} />}
      </Card>

      <Card>
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.08em] text-ink-60">
          {t("policies.versions")}
        </h3>
        {!canSeeVersions ? (
          <p className="text-sm text-slate-500">{t("policyDetail.versionsRestricted")}</p>
        ) : detail.isError ? (
          <p className="text-sm text-danger">{(detail.error as Error).message}</p>
        ) : versions.length === 0 ? (
          <p className="text-sm text-slate-500">{t("policyDetail.noVersions")}</p>
        ) : (
          <table className="w-full text-sm">
            <THead>
              <Th>{t("policyDetail.th.version")}</Th>
              <Th>{t("policies.th.status")}</Th>
              <Th>{t("policyDetail.th.created")}</Th>
              <Th>{t("policyDetail.th.activated")}</Th>
            </THead>
            <tbody>
              {[...versions].reverse().map((v) => (
                <tr key={v.version} className={rowStaticCls}>
                  <td className="py-1.5 pr-3 tabular-nums">v{v.version}</td>
                  <td className="py-1.5 pr-3">
                    <StatusBadge status={v.status} />
                  </td>
                  <td className="py-1.5 pr-3 text-xs text-slate-500">{formatTs(v.created_at)}</td>
                  <td className="py-1.5 text-xs text-slate-500">
                    {v.activated_at ? formatTs(v.activated_at) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

function BackLink() {
  const t = useT();
  return (
    <Link to="/policies" className="text-sm text-slate-500 hover:underline">
      {t("policyDetail.back")}
    </Link>
  );
}

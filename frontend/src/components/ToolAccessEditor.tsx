import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  api,
  type ArgRuleScope,
  type LlmToolMode,
  type ToolAccessBody,
  type ToolAccessSection,
  type ToolArgRule,
} from "../api";
import { useT } from "../lib/i18n";
import { Button, Input, Select } from "./ui";

// The tool_access body editor: two pattern sections (servers, tools), each
// with an allow and a deny column. A section that is ABSENT does not
// restrict that dimension; a section PRESENT with an empty allow permits
// nothing — the checkbox is the difference, and the hint says so. Patterns
// are fnmatch over the server id / the namespaced server__tool; the picker
// offers the known catalog entries, and free patterns stay possible.
//
// The catalog picker needs config:write (the Tools tab's permission); a
// policies:write holder without it edits free patterns and server names.

const EMPTY_SECTION: ToolAccessSection = { allow: [], deny: [] };
const LLM_TOOL_GROUPS = ["@shell", "@file_write", "@file_read", "@web", "@git"];

function ArgRulesEditor({
  rules,
  onChange,
  disabled,
}: {
  rules: ToolArgRule[];
  onChange: (next: ToolArgRule[]) => void;
  disabled: boolean;
}) {
  const t = useT();
  const [scope, setScope] = useState<ArgRuleScope>("any");
  const [tool, setTool] = useState("");
  const [argument, setArgument] = useState("");
  const [pattern, setPattern] = useState("");
  const [action, setAction] = useState<"block" | "log">("block");

  const canAdd = tool.trim().length > 0 && argument.trim().length > 0 && pattern.trim().length > 0;
  const addRule = () => {
    if (!canAdd) return;
    onChange([
      ...rules,
      {
        scope,
        tool: tool.trim(),
        argument: argument.trim(),
        pattern: pattern.trim(),
        action,
      },
    ]);
    setTool("");
    setArgument("");
    setPattern("");
  };

  return (
    <div className="rounded border border-line p-3 space-y-2">
      <div>
        <p className="text-xs font-medium">{t("toolEditor.argRulesTitle")}</p>
        <p className="mt-0.5 text-xs text-slate-500">{t("toolEditor.argRulesHint")}</p>
      </div>
      {rules.length === 0 ? (
        <p className="text-xs text-slate-400">{t("toolEditor.argRuleEmpty")}</p>
      ) : (
        <div className="space-y-1">
          {rules.map((r, idx) => (
            <div
              key={`${r.scope ?? "any"}-${r.tool}-${r.argument}-${r.pattern}-${idx}`}
              className="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-50 px-2 py-1 font-mono text-xs"
            >
              <span>
                <span className="text-slate-500">[{r.scope ?? "any"}]</span> {r.tool}.{r.argument} ~{" "}
                {r.pattern} →{" "}
                <span className={r.action === "block" ? "text-red-700 font-semibold" : "text-amber-700"}>
                  {r.action}
                </span>
              </span>
              {!disabled && (
                <button
                  type="button"
                  className="text-slate-400 hover:text-danger"
                  onClick={() => onChange(rules.filter((_, i) => i !== idx))}
                >
                  ×
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      {!disabled && (
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <Select
            value={scope}
            onChange={(e) => setScope(e.target.value as ArgRuleScope)}
            className="w-28 text-xs"
            aria-label={t("toolEditor.argRuleScope")}
          >
            <option value="any">{t("toolEditor.argRuleScopeAny")}</option>
            <option value="llm_tool">{t("toolEditor.argRuleScopeLlm")}</option>
            <option value="mcp_tool">{t("toolEditor.argRuleScopeMcp")}</option>
          </Select>
          <Input
            value={tool}
            onChange={(e) => setTool(e.target.value)}
            placeholder={t("toolEditor.argRuleTool")}
            className="w-32 font-mono text-xs"
          />
          <Input
            value={argument}
            onChange={(e) => setArgument(e.target.value)}
            placeholder={t("toolEditor.argRuleArg")}
            className="w-28 font-mono text-xs"
          />
          <Input
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            placeholder={t("toolEditor.argRulePattern")}
            className="w-36 font-mono text-xs"
          />
          <Select
            value={action}
            onChange={(e) => setAction(e.target.value as "block" | "log")}
            className="w-28 text-xs"
            aria-label={t("toolEditor.argRuleAction")}
          >
            <option value="block">{t("toolEditor.argRuleBlock")}</option>
            <option value="log">{t("toolEditor.argRuleLog")}</option>
          </Select>
          <Button type="button" variant="secondary" size="sm" disabled={!canAdd} onClick={addRule}>
            {t("toolEditor.argRuleAdd")}
          </Button>
        </div>
      )}
    </div>
  );
}

function PatternColumn({
  patterns,
  onChange,
  disabled,
  picker,
  placeholder,
}: {
  patterns: string[];
  onChange: (next: string[]) => void;
  disabled: boolean;
  picker: string[];
  placeholder: string;
}) {
  const t = useT();
  const [draft, setDraft] = useState("");
  const add = (pattern: string) => {
    const p = pattern.trim();
    if (!p || patterns.includes(p)) return;
    onChange([...patterns, p]);
    setDraft("");
  };
  const addable = picker.filter((p) => !patterns.includes(p));
  return (
    <div className="min-w-0 flex-1 space-y-1.5">
      <div className="flex flex-wrap gap-1">
        {patterns.length === 0 && (
          <span className="text-xs text-slate-400">{t("toolEditor.emptyAllow")}</span>
        )}
        {patterns.map((p) => (
          <span
            key={p}
            className="inline-flex items-center gap-1 rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs"
          >
            {p}
            {!disabled && (
              <button
                type="button"
                aria-label={t("toolEditor.remove", { pattern: p })}
                className="text-slate-400 hover:text-danger"
                onClick={() => onChange(patterns.filter((x) => x !== p))}
              >
                ×
              </button>
            )}
          </span>
        ))}
      </div>
      {!disabled && (
        <div className="flex gap-1.5">
          <Input
            value={draft}
            placeholder={placeholder}
            className="w-44 font-mono text-xs"
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add(draft);
              }
            }}
          />
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={!draft.trim()}
            onClick={() => add(draft)}
          >
            {t("toolEditor.add")}
          </Button>
          {addable.length > 0 && (
            <Select
              value=""
              className="w-44 text-xs"
              onChange={(e) => e.target.value && add(e.target.value)}
            >
              <option value="">{t("toolEditor.pick")}</option>
              {addable.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </Select>
          )}
        </div>
      )}
    </div>
  );
}

function SectionEditor({
  title,
  hint,
  section,
  onChange,
  disabled,
  picker,
  placeholder,
}: {
  title: string;
  hint: string;
  section: ToolAccessSection | null | undefined;
  onChange: (next: ToolAccessSection | null) => void;
  disabled: boolean;
  picker: string[];
  placeholder: string;
}) {
  const t = useT();
  const present = section != null;
  const value = section ?? EMPTY_SECTION;
  return (
    <div className="rounded border border-line p-3">
      <label className="flex items-center gap-2 text-xs font-medium">
        <input
          type="checkbox"
          className="accent-accent"
          checked={present}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked ? { ...EMPTY_SECTION } : null)}
        />
        {title}
      </label>
      <p className="mt-1 text-xs text-slate-500">{hint}</p>
      {present && (
        <div className="mt-2 flex flex-col gap-3 sm:flex-row">
          <div className="min-w-0 flex-1">
            <p className="mb-1 text-[11px] uppercase tracking-wide text-accent-700">
              {t("toolEditor.allow")}
            </p>
            <PatternColumn
              patterns={value.allow}
              onChange={(allow) => onChange({ ...value, allow })}
              disabled={disabled}
              picker={picker}
              placeholder={placeholder}
            />
          </div>
          <div className="min-w-0 flex-1">
            <p className="mb-1 text-[11px] uppercase tracking-wide text-red-700">
              {t("toolEditor.deny")}
            </p>
            <PatternColumn
              patterns={value.deny}
              onChange={(deny) => onChange({ ...value, deny })}
              disabled={disabled}
              picker={picker}
              placeholder={placeholder}
            />
          </div>
        </div>
      )}
    </div>
  );
}

export function ToolAccessEditor({
  body,
  onChange,
  disabled,
}: {
  body: ToolAccessBody;
  onChange: (body: ToolAccessBody) => void;
  disabled: boolean;
}) {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canConfig = "config:write" in (session.data?.permissions ?? {});
  const servers = useQuery({
    queryKey: ["mcp-servers"],
    queryFn: () => api.mcpServers(),
    retry: false,
  });
  // The catalog tools per server, for the picker. config:write only — the
  // query stays off for everyone else, and free patterns still work.
  const serverIds = (servers.data ?? []).map((s) => s.id);
  const tools = useQuery({
    queryKey: ["mcp-tools-picker", serverIds],
    queryFn: async () => {
      const views = await Promise.all(
        serverIds.map((id) => api.mcpTools(id).catch(() => null)),
      );
      const names: string[] = [];
      views.forEach((view, i) => {
        for (const tool of view?.tools ?? []) names.push(`${serverIds[i]}__${tool.name}`);
      });
      return names.sort();
    },
    enabled: canConfig && serverIds.length > 0,
    retry: false,
  });
  const skillsQuery = useQuery({
    queryKey: ["skills"],
    queryFn: () => api.skills(),
    enabled: canConfig,
    retry: false,
  });
  const serverPicker = serverIds.slice().sort();
  const toolPicker = tools.data ?? [];
  const skillPicker = (skillsQuery.data?.skills ?? []).map((s) => s.id).sort();
  return (
    <div className="space-y-3">
      <SectionEditor
        title={t("toolEditor.serversTitle")}
        hint={t("toolEditor.serversHint")}
        section={body.servers}
        onChange={(servers) => onChange({ ...body, servers })}
        disabled={disabled}
        picker={serverPicker}
        placeholder="github"
      />
      <SectionEditor
        title={t("toolEditor.toolsTitle")}
        hint={t("toolEditor.toolsHint")}
        section={body.tools}
        onChange={(tools) => onChange({ ...body, tools })}
        disabled={disabled}
        picker={toolPicker}
        placeholder="github__read_*"
      />
      <SectionEditor
        title={t("toolEditor.llmToolsTitle")}
        hint={t("toolEditor.llmToolsHint")}
        section={body.llm_tools}
        onChange={(llm_tools) => onChange({ ...body, llm_tools })}
        disabled={disabled}
        picker={LLM_TOOL_GROUPS}
        placeholder="@shell"
      />
      {body.llm_tools != null && (
        <label className="block text-xs text-slate-600">
          {t("toolEditor.llmToolModeLabel")}
          <Select
            value={body.llm_tool_mode ?? "filter"}
            disabled={disabled}
            onChange={(e) => onChange({ ...body, llm_tool_mode: e.target.value as LlmToolMode })}
            className="mt-1 max-w-md text-xs"
          >
            <option value="filter">{t("toolEditor.llmToolModeFilter")}</option>
            <option value="reject">{t("toolEditor.llmToolModeReject")}</option>
          </Select>
        </label>
      )}
      <SectionEditor
        title={t("toolEditor.skillsTitle")}
        hint={t("toolEditor.skillsHint")}
        section={body.skills}
        onChange={(skills) => onChange({ ...body, skills })}
        disabled={disabled}
        picker={skillPicker}
        placeholder="code-review*"
      />
      <ArgRulesEditor
        rules={body.arg_rules ?? []}
        onChange={(arg_rules) => onChange({ ...body, arg_rules })}
        disabled={disabled}
      />
      <p className="text-xs text-slate-500">{t("toolEditor.denyWins")}</p>
    </div>
  );
}

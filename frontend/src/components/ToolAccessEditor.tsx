import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ToolAccessBody, type ToolAccessSection } from "../api";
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
  const serverPicker = serverIds.slice().sort();
  const toolPicker = tools.data ?? [];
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
      <p className="text-xs text-slate-500">{t("toolEditor.denyWins")}</p>
    </div>
  );
}

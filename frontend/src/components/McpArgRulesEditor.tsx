import { useContext, useId, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, type McpArgRulesTestResult } from "../api";
import {
  argRulesToEntry,
  emptyRule,
  moveRule,
  pathsForTool,
  ruleComplete,
  type ArgRuleDraft,
} from "../lib/argRules";
import { Button, FormContext, Input, Select } from "./ui";
import { useT } from "../lib/i18n";
import { writeErrorMessage } from "../lib/publish";

// The Argument rules section of the MCP server form: an ORDERED list of
// draft rules (tool pattern, argument path, regex, action). A
// matching block rule wins wherever it sits; among rules of one action the
// first match is the one reported, so rows drag
// to reorder (and move by arrow buttons, for keyboard users). The tool
// field offers the catalog's names and the argument field the property
// paths of that tool's live inputSchema (both from the Tools tab's
// endpoint); free text stays possible for patterns and nested paths.
//
// The test panel sends the DRAFT list plus a sample {tool, arguments} to
// the server, which runs the enforcement matcher itself — the browser's
// RegExp flavour differs from the server's fancy-regex, so only the server
// can answer truthfully. The sample is never stored or logged server-side.

export function McpArgRulesEditor({
  serverId,
  rules,
  onChange,
  disabled,
}: {
  serverId: string | null; // null = a new server, not saved yet
  rules: ArgRuleDraft[];
  onChange: (next: ArgRuleDraft[]) => void;
  disabled: boolean;
}) {
  const t = useT();
  const form = useContext(FormContext);
  const uid = useId();
  const toolListId = `${uid}-tools`;
  // The same query key the Tools tab uses: one fetch, shared cache.
  const tools = useQuery({
    queryKey: ["mcp-tools", serverId],
    queryFn: () => api.mcpTools(serverId!),
    enabled: serverId !== null,
    retry: false,
  });
  const toolRows = tools.data?.tools ?? [];
  const toolNames = toolRows.map((row) => row.name);

  const [dragFrom, setDragFrom] = useState<number | null>(null);
  const [dragOver, setDragOver] = useState<number | null>(null);
  const [matchedIndex, setMatchedIndex] = useState<number | null>(null);
  // Stable row identity across reorders: an id moves with its rule, so the
  // DOM node (and any focus inside it) follows the row, not the position.
  // This editor is the only mutator of the form's draft list, so the id
  // list stays parallel to `rules` by construction.
  const nextRowId = useRef(0);
  const [rowIds, setRowIds] = useState<number[]>(() => rules.map(() => nextRowId.current++));

  const [testTool, setTestTool] = useState("");
  const [testArgs, setTestArgs] = useState("{}");
  const [jsonError, setJsonError] = useState<string | null>(null);
  // The last verdict/error are held here (not read from the mutation) so a
  // late in-flight answer cannot resurrect them after an edit invalidated
  // the test: reset() does not cancel the pending request.
  const [verdict, setVerdict] = useState<McpArgRulesTestResult | null>(null);
  const [testError, setTestError] = useState<unknown>(null);
  const testGeneration = useRef(0);
  const test = useMutation({
    mutationFn: (args: unknown) =>
      api.mcpArgRulesTest(serverId!, argRulesToEntry(rules), testTool, args),
  });

  // Any edit — of the rules or of the sample call — invalidates the last
  // test answer: the highlight and the verdict describe the draft as it was
  // tested, not as it is now.
  const invalidateTest = () => {
    testGeneration.current += 1;
    setMatchedIndex(null);
    setVerdict(null);
    setTestError(null);
    test.reset();
  };
  const update = (next: ArgRuleDraft[], ids: number[] = rowIds) => {
    invalidateTest();
    setRowIds(ids);
    onChange(next);
  };
  const setRow = (index: number, patch: Partial<ArgRuleDraft>) =>
    update(rules.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  const move = (from: number, to: number) =>
    update(moveRule(rules, from, to), moveRule(rowIds, from, to));

  const runTest = () => {
    setJsonError(null);
    let args: unknown;
    try {
      args = JSON.parse(testArgs);
    } catch {
      setJsonError(t("mcp.argRules.badJson"));
      return;
    }
    const generation = testGeneration.current;
    test.mutate(args, {
      onSuccess: (result) => {
        if (generation !== testGeneration.current) return;
        setVerdict(result);
        setMatchedIndex(result.matched ? result.rule_index : null);
      },
      onError: (error) => {
        if (generation === testGeneration.current) setTestError(error);
      },
    });
  };

  const endDrag = () => {
    setDragFrom(null);
    setDragOver(null);
  };

  return (
    <div className="rounded border border-line p-3">
      <p className="text-xs font-medium">{t("mcp.argRules.title")}</p>
      <p className="mt-1 text-xs text-slate-500">{t("mcp.argRules.hint")}</p>

      {rules.length === 0 ? (
        <p className="mt-2 text-xs text-slate-400">{t("mcp.argRules.empty")}</p>
      ) : (
        <>
          <div className="mt-2 hidden gap-2 sm:flex" aria-hidden="true">
            <span className="w-5" />
            <div className="grid flex-1 gap-2 text-[11px] uppercase tracking-wide text-slate-500 sm:grid-cols-4">
              <span>{t("mcp.argRules.tool")}</span>
              <span>{t("mcp.argRules.argument")}</span>
              <span>{t("mcp.argRules.pattern")}</span>
              <span>{t("mcp.argRules.action")}</span>
            </div>
            <span className="w-[4.5rem]" />
          </div>
          <ol className="mt-1 space-y-1.5">
            {rules.map((rule, index) => {
              const argListId = `${uid}-arg-${index}`;
              const paths = pathsForTool(toolRows, rule.tool);
              const matched = matchedIndex === index;
              // After a refused save, an incomplete row is marked, and the
              // form's focus-the-first-error lands on it.
              const invalid = !!form?.revealed && !ruleComplete(rule);
              return (
                <li
                  key={rowIds[index]}
                  data-invalid={invalid ? "" : undefined}
                  draggable={!disabled}
                  onDragStart={(e) => {
                    setDragFrom(index);
                    e.dataTransfer.effectAllowed = "move";
                  }}
                  onDragOver={(e) => {
                    if (disabled || dragFrom === null) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                    setDragOver(index);
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    if (!disabled && dragFrom !== null) move(dragFrom, index);
                    endDrag();
                  }}
                  onDragEnd={endDrag}
                  className={
                    "rounded border p-1.5 " +
                    (matched
                      ? "border-accent bg-accent-100/40"
                      : dragOver === index && dragFrom !== index
                        ? "border-accent border-dashed"
                        : "border-line-soft")
                  }
                  title={matched ? t("mcp.argRules.matchedRow") : undefined}
                >
                  <div className="flex items-start gap-2">
                    <span
                      className="w-5 cursor-grab select-none pt-2 text-center text-slate-400"
                      title={t("mcp.argRules.drag", { index: index + 1 })}
                      aria-hidden="true"
                    >
                      ⠿
                    </span>
                    <div className="grid flex-1 gap-2 sm:grid-cols-4">
                      <Input
                        list={toolListId}
                        value={rule.tool}
                        disabled={disabled}
                        className="px-2 py-1 font-mono text-xs"
                        placeholder={t("mcp.argRules.toolPlaceholder")}
                        aria-label={t("mcp.argRules.tool")}
                        aria-invalid={invalid && rule.tool.trim() === "" ? true : undefined}
                        onChange={(e) => setRow(index, { tool: e.target.value })}
                      />
                      <Input
                        list={argListId}
                        value={rule.argument}
                        disabled={disabled}
                        className="px-2 py-1 font-mono text-xs"
                        placeholder={t("mcp.argRules.argumentPlaceholder")}
                        aria-label={t("mcp.argRules.argument")}
                        aria-invalid={invalid && rule.argument.trim() === "" ? true : undefined}
                        onChange={(e) => setRow(index, { argument: e.target.value })}
                      />
                      <Input
                        value={rule.pattern}
                        disabled={disabled}
                        className="px-2 py-1 font-mono text-xs"
                        placeholder={t("mcp.argRules.patternPlaceholder")}
                        aria-label={t("mcp.argRules.pattern")}
                        onChange={(e) => setRow(index, { pattern: e.target.value })}
                      />
                      <Select
                        value={rule.action}
                        disabled={disabled}
                        className="px-2 py-1 text-xs"
                        aria-label={t("mcp.argRules.action")}
                        onChange={(e) =>
                          setRow(index, { action: e.target.value as ArgRuleDraft["action"] })
                        }
                      >
                        <option value="block">{t("mcp.argRules.action.block")}</option>
                        <option value="log">{t("mcp.argRules.action.log")}</option>
                      </Select>
                    </div>
                    <datalist id={argListId}>
                      {paths.map((path) => (
                        <option key={path} value={path} />
                      ))}
                    </datalist>
                    {!disabled && (
                      <span className="inline-flex w-[4.5rem] items-center justify-end gap-1 pt-1">
                        <button
                          type="button"
                          className="px-0.5 text-slate-500 hover:text-accent disabled:opacity-40"
                          disabled={index === 0}
                          aria-label={t("mcp.argRules.up", { index: index + 1 })}
                          onClick={() => move(index, index - 1)}
                        >
                          ↑
                        </button>
                        <button
                          type="button"
                          className="px-0.5 text-slate-500 hover:text-accent disabled:opacity-40"
                          disabled={index === rules.length - 1}
                          aria-label={t("mcp.argRules.down", { index: index + 1 })}
                          onClick={() => move(index, index + 1)}
                        >
                          ↓
                        </button>
                        <button
                          type="button"
                          className="px-0.5 text-slate-400 hover:text-danger"
                          aria-label={t("mcp.argRules.remove", { index: index + 1 })}
                          onClick={() =>
                            update(
                              rules.filter((_, i) => i !== index),
                              rowIds.filter((_, i) => i !== index),
                            )
                          }
                        >
                          ×
                        </button>
                      </span>
                    )}
                  </div>
                </li>
              );
            })}
          </ol>
        </>
      )}
      <datalist id={toolListId}>
        {toolNames.map((name) => (
          <option key={name} value={name} />
        ))}
      </datalist>
      {!disabled && (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          className="mt-2"
          onClick={() => update([...rules, emptyRule()], [...rowIds, nextRowId.current++])}
        >
          {t("mcp.argRules.add")}
        </Button>
      )}

      <div className="mt-3 border-t border-line-soft pt-3">
        <p className="text-xs font-medium">{t("mcp.argRules.testTitle")}</p>
        <p className="mt-1 text-xs text-slate-500">{t("mcp.argRules.testHint")}</p>
        {serverId === null ? (
          <p className="mt-2 text-xs text-amber-700">{t("mcp.argRules.testNeedsSaved")}</p>
        ) : (
          <div className="mt-2 space-y-2">
            <div className="grid gap-2 sm:grid-cols-[1fr_2fr]">
              <Input
                list={toolListId}
                value={testTool}
                className="px-2 py-1 font-mono text-xs"
                placeholder={t("mcp.argRules.testToolPlaceholder")}
                aria-label={t("mcp.argRules.testTool")}
                onChange={(e) => {
                  setTestTool(e.target.value);
                  invalidateTest();
                }}
              />
              <textarea
                value={testArgs}
                rows={3}
                spellCheck={false}
                className="w-full rounded-md border border-line bg-white px-2 py-1 font-mono text-xs caret-accent outline-none placeholder:text-ink-65 hover:border-line-strong focus:border-accent"
                placeholder='{"command": "rm -rf /"}'
                aria-label={t("mcp.argRules.testArguments")}
                onChange={(e) => {
                  setTestArgs(e.target.value);
                  invalidateTest();
                }}
              />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={test.isPending || testTool.trim() === ""}
                onClick={runTest}
              >
                {test.isPending ? t("mcp.argRules.testing") : t("mcp.argRules.testRun")}
              </Button>
              {jsonError && <p className="text-xs text-danger">{jsonError}</p>}
              {testError != null && (
                <p className="text-xs text-danger">
                  {writeErrorMessage(testError, t, "mcp.argRules.testFailed")}
                </p>
              )}
              {verdict && !jsonError && (
                <p
                  className={
                    "text-xs " +
                    (verdict.matched ? "font-medium text-accent-800" : "text-slate-500")
                  }
                >
                  {verdict.matched
                    ? t("mcp.argRules.matched", {
                        index: (verdict.rule_index ?? 0) + 1,
                        action: verdict.action ?? "",
                      })
                    : t("mcp.argRules.noMatch")}
                </p>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

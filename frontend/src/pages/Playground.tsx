import {
  Children,
  isValidElement,
  memo,
  useCallback,
  useDeferredValue,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { api, currencySymbol } from "../api";
import { Button, Card, CopyButton, Field, Input, Seg, Select } from "../components/ui";
import { loadPlaygroundKey, rememberPlaygroundKey } from "../lib/playgroundKey";
import { streamCompletion, type CompletionResult } from "../lib/playgroundStream";
import {
  callMcpTool,
  isDestructiveTool,
  listMcpTools,
  toChatTools,
  type McpTool,
  type ToolCall,
} from "../lib/playgroundMcp";
import {
  readConversations,
  saveConversation,
  deleteConversation,
  type Conversation,
  type StoredLane,
  type StoredMessage,
  type StoredToolStep,
  type ModelSettings,
} from "../lib/playgroundStorage";
import { ms, num } from "../lib/format";
import { computeCost } from "../lib/computeCost";
import { useT } from "../lib/i18n";
import { shellQuote } from "../lib/safeExport";
import { randomId } from "../lib/uid";
import { useConfirm } from "../components/confirm";

type Params = ModelSettings["params"];

// The OpenAI `reasoning_effort` levels; "none" turns thinking off where a
// model supports that.
const REASONING_EFFORTS = ["none", "minimal", "low", "medium", "high"] as const;

const DEFAULT_PARAMS: Params = {
  temperature: "",
  maxTokens: "",
  topP: "",
  stop: "",
  jsonMode: false,
};

// Only the fields the user actually set — an untouched playground still sends
// exactly what it always sent, and provider-specific defaults aren't overridden.
function extraFields(p: Params): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (p.temperature.trim() !== "") {
    const v = parseFloat(p.temperature);
    if (!Number.isNaN(v)) out.temperature = v;
  }
  if (p.topP.trim() !== "") {
    const v = parseFloat(p.topP);
    if (!Number.isNaN(v)) out.top_p = v;
  }
  if (p.maxTokens.trim() !== "") {
    const v = parseInt(p.maxTokens, 10);
    if (!Number.isNaN(v)) out.max_tokens = v;
  }
  const stop = p.stop
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (stop.length) out.stop = stop;
  if (p.jsonMode) out.response_format = { type: "json_object" };
  // Passed through to OpenAI-compatible upstreams as is; a model or provider
  // without reasoning controls may reject or ignore it.
  if (p.reasoningEffort) out.reasoning_effort = p.reasoningEffort;
  return out;
}

// Tool rounds per answer before the playground gives up on a model that keeps
// calling tools instead of answering.
const MAX_TOOL_ROUNDS = 8;

function buildBody(opts: {
  model: string;
  system: string;
  stream: boolean;
  params: Params;
  messages: Record<string, unknown>[];
  tools?: Record<string, unknown>[];
}): Record<string, unknown> {
  return {
    model: opts.model,
    stream: opts.stream,
    ...(opts.stream ? { stream_options: { include_usage: true } } : {}),
    messages: [
      ...(opts.system.trim() ? [{ role: "system", content: opts.system.trim() }] : []),
      ...opts.messages,
    ],
    ...(opts.tools?.length ? { tools: opts.tools } : {}),
    ...extraFields(opts.params),
  };
}

type SnippetLang = "curl" | "python" | "javascript";

// Valid Python literal for an arbitrary JSON-shaped value (JSON's true/false/
// null aren't Python syntax, so this can't just reuse JSON.stringify).
function toPython(value: unknown, indent: number): string {
  const pad = "    ".repeat(indent);
  const pad1 = "    ".repeat(indent + 1);
  if (value === null) return "None";
  if (typeof value === "boolean") return value ? "True" : "False";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const items = value.map((v) => pad1 + toPython(v, indent + 1)).join(",\n");
    return `[\n${items},\n${pad}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) return "{}";
  const items = entries
    .map(([k, v]) => `${pad1}${JSON.stringify(k)}: ${toPython(v, indent + 1)}`)
    .join(",\n");
  return `{\n${items},\n${pad}}`;
}

function snippetFor(lang: SnippetLang, body: Record<string, unknown>): string {
  const url = `${window.location.origin}/v1/chat/completions`;
  const baseUrl = `${window.location.origin}/v1`;
  const stream = Boolean(body.stream);
  if (lang === "curl") {
    return (
      `curl ${shellQuote(url)} \\\n` +
      `  -H "Authorization: Bearer $EINFACHLLM_API_KEY" \\\n` +
      `  -H 'content-type: application/json' \\\n` +
      `  -d ${shellQuote(JSON.stringify(body))}`
    );
  }
  if (lang === "python") {
    return (
      `from openai import OpenAI\n\n` +
      `client = OpenAI(base_url=${JSON.stringify(baseUrl)}, api_key="EINFACHLLM_API_KEY")\n\n` +
      `resp = client.chat.completions.create(**${toPython(body, 0)})\n` +
      (stream
        ? `for chunk in resp:\n    print(chunk.choices[0].delta.content or "", end="")\n`
        : `print(resp.choices[0].message.content)\n`)
    );
  }
  return (
    `import OpenAI from "openai";\n\n` +
    `const client = new OpenAI({ baseURL: ${JSON.stringify(baseUrl)}, apiKey: "EINFACHLLM_API_KEY" });\n\n` +
    `const resp = await client.chat.completions.create(${JSON.stringify(body, null, 2)});\n` +
    (stream
      ? `for await (const chunk of resp) {\n  process.stdout.write(chunk.choices[0]?.delta?.content ?? "");\n}\n`
      : `console.log(resp.choices[0].message.content);\n`)
  );
}

function formatCost(n: number | null, symbol: string): string {
  if (n == null) return "—";
  if (n === 0) return `${symbol}0`;
  return n < 0.01 ? `${symbol}${n.toFixed(4)}` : `${symbol}${n.toFixed(2)}`;
}

// Raw HTML and remote images are deliberately not rendered. Markdown replies
// must not execute markup or make network requests just by becoming visible.
function MarkdownCode({ children }: { children?: ReactNode }) {
  const child = Children.toArray(children)[0];
  const props = isValidElement<{ children?: ReactNode; className?: string }>(child)
    ? child.props
    : undefined;
  const code = typeof props?.children === "string" ? props.children : "";
  return (
    <div className="overflow-hidden rounded-md border border-line">
      <div className="flex items-center justify-between bg-hover px-3 py-1 text-xs text-ink-65">
        <span>{props?.className?.replace("language-", "")}</span>
        <CopyButton text={code} />
      </div>
      <pre className="overflow-x-auto bg-hover-soft p-3">{children}</pre>
    </div>
  );
}
const MARKDOWN_PLUGINS = [remarkGfm];
const MARKDOWN_COMPONENTS = {
  img: ({ alt }: { alt?: string }) => <span>{alt}</span>,
  a: ({ children, href }: { children?: ReactNode; href?: string }) => (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  ),
  pre: MarkdownCode,
  table: ({ children }: { children?: ReactNode }) => (
    <div className="overflow-x-auto">
      <table>{children}</table>
    </div>
  ),
};
const MessageContent = memo(function MessageContent({ content }: { content: string }) {
  const deferredContent = useDeferredValue(content);
  return (
    <div className="playground-markdown min-w-0 text-sm leading-relaxed">
      <ReactMarkdown
        remarkPlugins={MARKDOWN_PLUGINS}
        skipHtml
        components={MARKDOWN_COMPONENTS}
      >
        {deferredContent}
      </ReactMarkdown>
    </div>
  );
});

// `highRisk` is display data from the gateway's result _meta; storage keeps
// only the StoredToolStep fields, so the badge is per-session.
type ToolStep = StoredToolStep & { highRisk?: boolean };
type Message = Omit<StoredMessage, "status" | "tools"> & {
  status?: StoredMessage["status"] | "running";
  tools?: ToolStep[];
};

function ToolStepView({
  step,
  running,
  awaiting,
}: {
  step: ToolStep;
  running: boolean;
  awaiting?: boolean;
}) {
  const t = useT();
  return (
    <details className="rounded-md border border-line p-2 text-xs" open={awaiting || undefined}>
      <summary className="cursor-pointer font-medium text-ink-65">
        {t("playground.mcpToolCall", { name: step.name })}
        {step.highRisk && (
          <span className="ml-1 rounded-full border border-danger px-1.5 text-[10px] font-medium text-danger">
            {t("playground.mcpHighRisk")}
          </span>
        )}
        {step.result === undefined
          ? awaiting
            ? ` · ${t("playground.mcpAwaitingConfirm")}`
            : running
              ? ` · ${t("playground.mcpRunning")}`
              : ` · ${t("playground.mcpNotRun")}`
          : step.isError
            ? ` · ${t("playground.mcpToolError")}`
            : ""}
      </summary>
      <p className="mt-2 font-medium text-ink-65">{t("playground.mcpArguments")}</p>
      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded bg-hover-soft p-2">
        {step.arguments || "{}"}
      </pre>
      {step.result !== undefined && (
        <>
          <p className="mt-2 font-medium text-ink-65">{t("playground.mcpResult")}</p>
          <pre
            className={`mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-hover-soft p-2 ${step.isError ? "text-danger" : ""}`}
          >
            {step.result}
          </pre>
        </>
      )}
    </details>
  );
}
type Lane = Omit<StoredLane, "messages"> & { messages: Message[] };

// The pending destructive-tool confirmation of one lane: the call waits for
// an explicit Run/Decline here; nothing executes while it is shown.
type LaneConfirm = {
  call: ToolCall;
  tool: McpTool;
  resolve: (accepted: boolean) => void;
};

const MessageView = memo(function MessageView({
  message: m,
  currency,
  confirm,
  onConfirm,
}: {
  message: Message;
  currency: string;
  confirm?: LaneConfirm;
  onConfirm?: (accepted: boolean) => void;
}) {
  const t = useT();
  return (
    <article
      className={`min-w-0 rounded-md border-l-2 px-3 py-3 ${m.role === "user" ? "border-line" : "border-accent bg-hover-soft"}`}
    >
      <div className="mb-2 flex items-center justify-between gap-2 text-xs font-semibold text-ink-65">
        <span>
          {m.sourceModel
            ? t("playground.contextFrom", { model: m.sourceModel })
            : t(m.role === "user" ? "playground.you" : "playground.assistant")}
        </span>
        {m.content && <CopyButton text={m.content} />}
      </div>
      {m.reasoning && (
        <details className="mb-3 rounded-md border border-line p-2">
          <summary className="cursor-pointer text-xs font-medium text-ink-65">
            {t("playground.reasoning")}
          </summary>
          <div className="mt-2">
            <MessageContent content={m.reasoning} />
          </div>
        </details>
      )}
      {m.tools && m.tools.length > 0 && (
        <div className="mb-3 space-y-2">
          {m.tools.map((step, i) => (
            <ToolStepView
              key={i}
              step={step}
              running={m.status === "running"}
              awaiting={confirm?.call.name === step.name && step.result === undefined}
            />
          ))}
        </div>
      )}
      {confirm && onConfirm && (
        <div
          role="alertdialog"
          aria-label={t("playground.mcpConfirmTitle")}
          className="mb-3 rounded-md border border-danger bg-hover-soft p-3 text-sm"
        >
          <p className="font-medium text-danger">{t("playground.mcpConfirmTitle")}</p>
          <p className="mt-1 text-xs text-ink-65">
            {t("playground.mcpConfirmText", { name: confirm.call.name })}
          </p>
          <pre className="mt-2 max-h-32 overflow-auto whitespace-pre-wrap break-words rounded bg-white p-2 text-xs">
            {confirm.call.arguments || "{}"}
          </pre>
          <div className="mt-2 flex gap-2">
            <Button size="sm" onClick={() => onConfirm(true)}>
              {t("playground.mcpConfirmRun")}
            </Button>
            <Button size="sm" onClick={() => onConfirm(false)}>
              {t("playground.mcpConfirmDecline")}
            </Button>
          </div>
        </div>
      )}
      {m.content && <MessageContent content={m.content} />}
      {m.status === "running" && (
        <p role="status" className="mt-2 text-xs text-accent">
          {t(m.reasoning && !m.content ? "playground.thinking" : "playground.generating")}
        </p>
      )}
      {m.status === "stopped" && (
        <p className="mt-2 text-xs text-ink-65">{t("playground.stopped")}</p>
      )}
      {m.error && (
        <p role="alert" className="mt-2 break-words text-sm text-danger">
          {m.error}
        </p>
      )}
      {m.meta && (
        <div className="mt-3 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-ink-65">
          <span title={t("playground.metaLatency")}>{ms(m.meta.latencyMs)}</span>
          {m.meta.ttftMs != null && (
            <span title={t("playground.metaTtft")}>TTFT {ms(m.meta.ttftMs)}</span>
          )}
          {(m.meta.tokensIn != null || m.meta.tokensOut != null) && (
            <span title={t("playground.metaTokens")}>
              {num.format(m.meta.tokensIn ?? 0)} → {num.format(m.meta.tokensOut ?? 0)} tok
              {m.meta.cachedTokens != null && m.meta.cachedTokens > 0 && (
                <span title={t("playground.metaCached")}>
                  {" · "}
                  {t("playground.cachedTokens", { n: num.format(m.meta.cachedTokens) })}
                </span>
              )}
            </span>
          )}
          <span title={t("playground.estimatedCost")}>
            ≈ {formatCost(m.meta.cost ?? null, currency)}
          </span>
          {m.meta.servedModel && (
            <span className="break-all">
              {t("playground.served", { model: m.meta.servedModel })}
            </span>
          )}
          {m.meta.requestId && (
            <span className="break-all" title={t("playground.metaRequestId")}>
              {t("playground.req", { id: m.meta.requestId })}
            </span>
          )}
        </div>
      )}
    </article>
  );
});

const ModelSettingsEditor = memo(function ModelSettingsEditor({
  lane,
  onChange,
}: {
  lane: Lane;
  onChange: (id: string, settings: ModelSettings) => void;
}) {
  const t = useT();
  const { settings } = lane;
  const disabled = lane.messages.at(-1)?.status === "running";
  return (
    <details className="rounded-md border border-line p-3">
      <summary className="cursor-pointer break-words text-sm font-medium">
        {t("playground.modelSettings", { model: lane.model || t("playground.noModel") })}
      </summary>
      <fieldset disabled={disabled} className="mt-3 min-w-0 space-y-3">
        <Field label={t("playground.systemPlaceholder")}>
          <textarea
            aria-label={t("playground.systemPlaceholder")}
            className="w-full rounded-md border border-line bg-white p-3 text-sm"
            rows={3}
            value={settings.system}
            onChange={(e) => onChange(lane.id, { ...settings, system: e.target.value })}
          />
        </Field>
        <div className="grid grid-cols-2 gap-2">
          {(["temperature", "topP", "maxTokens"] as const).map((field) => (
            <Field
              key={field}
              label={field === "topP" ? "top_p" : field === "maxTokens" ? "max_tokens" : field}
            >
              <Input
                className="min-w-0"
                type="number"
                aria-label={field}
                step={field === "maxTokens" ? "1" : "0.1"}
                placeholder={t("playground.defaultPlaceholder")}
                value={settings.params[field]}
                onChange={(e) =>
                  onChange(lane.id, {
                    ...settings,
                    params: { ...settings.params, [field]: e.target.value },
                  })
                }
              />
            </Field>
          ))}
        </div>
        <Field label={t("playground.stopSequences")}>
          <Input
            aria-label={t("playground.stopSequences")}
            placeholder={t("playground.stopPlaceholder")}
            value={settings.params.stop}
            onChange={(e) =>
              onChange(lane.id, {
                ...settings,
                params: { ...settings.params, stop: e.target.value },
              })
            }
          />
        </Field>
        <Field label={t("playground.reasoningEffort")}>
          <Select
            aria-label={t("playground.reasoningEffort")}
            value={settings.params.reasoningEffort ?? ""}
            onChange={(e) =>
              onChange(lane.id, {
                ...settings,
                params: { ...settings.params, reasoningEffort: e.target.value },
              })
            }
          >
            <option value="">{t("playground.defaultPlaceholder")}</option>
            {REASONING_EFFORTS.map((effort) => (
              <option key={effort} value={effort}>
                {effort}
              </option>
            ))}
          </Select>
        </Field>
        <p className="-mt-2 text-xs text-ink-65">{t("playground.reasoningEffortHint")}</p>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={settings.params.jsonMode}
            onChange={(e) =>
              onChange(lane.id, {
                ...settings,
                params: { ...settings.params, jsonMode: e.target.checked },
              })
            }
          />
          {t("playground.jsonMode")}
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={settings.stream}
            onChange={(e) => onChange(lane.id, { ...settings, stream: e.target.checked })}
          />
          {t("playground.streamResponse")}
        </label>
      </fieldset>
    </details>
  );
});

const LaneView = memo(function LaneView({
  lane,
  currency,
  onStop,
  onRetry,
  confirm,
  onConfirm,
}: {
  lane: Lane;
  currency: string;
  onStop: (id: string) => void;
  onRetry: (id: string) => void;
  confirm?: LaneConfirm;
  onConfirm: (accepted: boolean) => void;
}) {
  const t = useT();
  const scroller = useRef<HTMLDivElement>(null);
  const content = useRef<HTMLDivElement>(null);
  const following = useRef(true);
  const running = lane.messages.at(-1)?.status === "running";
  useLayoutEffect(() => {
    if (following.current && scroller.current)
      scroller.current.scrollTop = scroller.current.scrollHeight;
  }, [lane.messages]);
  useEffect(() => {
    if (!content.current || !scroller.current) return;
    // Deferred Markdown can resize after the message update. Keep following
    // its actual layout, but preserve the reader's position when they scroll up.
    const observer = new ResizeObserver(() => {
      if (following.current && scroller.current)
        scroller.current.scrollTop = scroller.current.scrollHeight;
    });
    observer.observe(content.current);
    observer.observe(scroller.current);
    return () => observer.disconnect();
  }, []);
  return (
    <section
      className="flex min-w-0 flex-col"
      aria-label={lane.model || t("playground.noModel")}
    >
      {/* The model is named by the picker above; this row only carries the
          lane's own Stop / Regenerate. */}
      {(running || lane.messages.length > 0) && (
      <div className="flex items-center justify-end gap-2 border-b border-line px-3 py-2">
        {running ? (
          <Button className="shrink-0 px-2 py-1 text-xs" onClick={() => onStop(lane.id)}>
            {t("playground.stop")}
          </Button>
        ) : (
          lane.messages.length > 0 && (
            <button
              type="button"
              className="shrink-0 text-xs text-accent disabled:opacity-45"
              onClick={() => onRetry(lane.id)}
            >
              {t("playground.retry")}
            </button>
          )
        )}
      </div>
      )}
      <div
        ref={scroller}
        onScroll={() => {
          const el = scroller.current;
          if (el) following.current = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
        }}
        className="h-[48vh] min-h-64 overflow-y-auto p-3 lg:h-[54vh]"
      >
        <div ref={content} className="space-y-3">
          {lane.messages.length === 0 && (
            <p className="py-8 text-sm text-ink-65">{t("playground.emptyState")}</p>
          )}
          {lane.messages.map((m, i) => (
            <MessageView
              key={i}
              message={m}
              currency={currency}
              confirm={i === lane.messages.length - 1 ? confirm : undefined}
              onConfirm={onConfirm}
            />
          ))}
        </div>
      </div>
    </section>
  );
});

export function Playground() {
  const t = useT();
  const confirm = useConfirm();
  const [searchParams] = useSearchParams();
  const [apiKey, setApiKey] = useState(loadPlaygroundKey);
  // Controlled disclosure: `open={undefined}` would make React drop the
  // attribute and collapse the section the moment a key is typed.
  // The collapsed connection strip (shown once models are loaded).
  const [connectionOpen, setConnectionOpen] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [lanes, setLanes] = useState<Lane[]>(() => [
    {
      id: randomId(),
      model: searchParams.get("model") ?? "",
      messages: [],
      settings: { system: "", stream: true, params: DEFAULT_PARAMS },
    },
  ]);
  const [prompt, setPrompt] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loadingModels, setLoadingModels] = useState(false);
  const [showSnippet, setShowSnippet] = useState(false);
  const [snippetLane, setSnippetLane] = useState(0);
  const [snippetLang, setSnippetLang] = useState<SnippetLang>("curl");
  const [saved, setSaved] = useState<Conversation[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [dirty, setDirty] = useState(false);
  const controllers = useRef(new Map<string, AbortController>());
  const mounted = useRef(true);
  const modelsRequest = useRef<AbortController | null>(null);
  // Optional MCP tools: listed through /mcp with the playground key.
  const [mcpEnabled, setMcpEnabled] = useState(false);
  const [mcpTools, setMcpTools] = useState<McpTool[]>([]);
  const [mcpSelected, setMcpSelected] = useState<Set<string>>(new Set());
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpError, setMcpError] = useState<string | null>(null);
  const mcpRequestRef = useRef<AbortController | null>(null);
  // The live allowlist and catalog: a tool call checks these at execution
  // time, so deselecting a tool mid-run refuses its pending calls too.
  const mcpSelectedRef = useRef(mcpSelected);
  mcpSelectedRef.current = mcpSelected;
  const mcpToolsRef = useRef(mcpTools);
  mcpToolsRef.current = mcpTools;
  // Pending destructive-tool confirmations, one per lane at most.
  const [laneConfirms, setLaneConfirms] = useState<Record<string, LaneConfirm>>({});
  const laneConfirmsRef = useRef(laneConfirms);
  laneConfirmsRef.current = laneConfirms;
  const busy = lanes.some((l) => l.messages.at(-1)?.status === "running");
  const hasMessages = lanes.some((l) => l.messages.length > 0);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const catalog = useQuery({ queryKey: ["model-catalog"], queryFn: api.modelCatalog });
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const currency = currencySymbol(meta.data?.currency ?? "EUR");

  async function loadModels(key: string) {
    modelsRequest.current?.abort();
    const controller = new AbortController();
    modelsRequest.current = controller;
    setLoadingModels(true);
    setError(null);
    try {
      const resp = await fetch("/v1/models", {
        headers: { Authorization: `Bearer ${key}` },
        signal: controller.signal,
      });
      if (!resp.ok) throw new Error(`models: ${resp.status}`);
      const data = await resp.json();
      const names: string[] = (data.data ?? [])
        .map((m: { id: string }) => m.id)
        .filter((id: unknown) => typeof id === "string");
      if (controller.signal.aborted || !mounted.current) return;
      setModels([...new Set(names)]);
      setLanes((previous) =>
        previous.map((lane, i) => ({ ...lane, model: lane.model || names[i] || names[0] || "" })),
      );
      rememberPlaygroundKey(key);
    } catch (e) {
      if (!controller.signal.aborted && mounted.current)
        setError(e instanceof Error ? e.message : t("playground.loadModelsFailed"));
    } finally {
      if (!controller.signal.aborted && mounted.current) setLoadingModels(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readConversations());
    } catch {
      setError(t("playground.storageFailed"));
    }
    if (apiKey) void loadModels(apiKey);
    return () => {
      mounted.current = false;
      modelsRequest.current?.abort();
      mcpRequestRef.current?.abort();
      for (const controller of controllers.current.values()) controller.abort();
      controllers.current.clear();
      for (const pending of Object.values(laneConfirmsRef.current)) pending.resolve(false);
    };
    // Initial key only; edits load explicitly and cancel the previous request.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!dirty) return;
    const guard = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, [dirty]);

  // Each lane sends its own history. Reasoning and incomplete assistant replies
  // are display data, never replayed as ordinary assistant content.
  //
  // With MCP tools on, a reply that asks for tool calls is not the answer yet:
  // the calls run through /mcp, their results go back to the model, and the
  // lane repeats until the model answers without a call (bounded by
  // MAX_TOOL_ROUNDS). Tool traffic is display data too: a later turn replays
  // only the final answer.
  // A destructive/high-risk call pauses here until the user presses Run or
  // Decline in this lane; Stop (abort) resolves it as declined.
  function confirmToolCall(laneId: string, call: ToolCall, tool: McpTool): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      const controller = controllers.current.get(laneId);
      let settled = false;
      const finish = (accepted: boolean) => {
        if (settled) return;
        settled = true;
        controller?.signal.removeEventListener("abort", onAbort);
        setLaneConfirms((previous) => {
          if (previous[laneId]?.call.id !== call.id) return previous;
          const next = { ...previous };
          delete next[laneId];
          return next;
        });
        resolve(accepted);
      };
      const onAbort = () => finish(false);
      if (controller?.signal.aborted) {
        resolve(false);
        return;
      }
      controller?.signal.addEventListener("abort", onAbort, { once: true });
      setLaneConfirms((previous) => ({
        ...previous,
        [laneId]: { call, tool, resolve: finish },
      }));
    });
  }

  async function runLane(lane: Lane, history: Message[]) {
    const controller = new AbortController();
    controllers.current.set(lane.id, controller);
    const tools = mcpEnabled ? mcpTools.filter((tool) => mcpSelected.has(tool.name)) : [];
    const chatTools = tools.length ? toChatTools(tools) : undefined;
    let latest: CompletionResult = { content: "", reasoning: "", latencyMs: 0 };
    // The finished rounds of this answer, summed into the one reply shown.
    const done = { content: "", reasoning: "", latencyMs: 0, tokensIn: 0, tokensOut: 0, cachedTokens: 0, cost: 0 };
    let counted = false; // whether any round reported usage
    let priced = true; // whether every round could be priced
    const steps: ToolStep[] = [];
    let timer: ReturnType<typeof setTimeout> | undefined;
    const roundCost = (result: CompletionResult): number | undefined => {
      const entry = catalog.data?.find((item) => item.name === lane.model);
      // The gateway's own receipt formula (`computeCost` mirrors
      // `compute_cost`): the ≈ only covers the tokens the answer reported,
      // never the arithmetic — cache discounts included.
      // A direct model (it has a cache ratio) priced by any rate: an entry
      // may set only a per-kind rate and leave both sides unpriced.
      return result.tokensIn != null &&
        result.tokensOut != null &&
        entry?.cache_ratio != null &&
        [
          entry.input_price,
          entry.output_price,
          entry.cached_input_price,
          entry.cache_write_price,
          entry.reasoning_output_price,
        ].some((rate) => rate != null)
        ? computeCost({
            inputPrice: entry.input_price,
            outputPrice: entry.output_price,
            cacheRatio: entry.cache_ratio,
            cachedInputPrice: entry.cached_input_price,
            cacheWritePrice: entry.cache_write_price,
            reasoningOutputPrice: entry.reasoning_output_price,
            tokensIn: result.tokensIn,
            tokensOut: result.tokensOut,
            cachedTokens: result.cachedTokens ?? 0,
            cacheWriteTokens: result.cacheWriteTokens ?? 0,
            reasoningTokens: result.reasoningTokens ?? 0,
          })
        : undefined;
    };
    const join = (before: string, after: string) =>
      before && after ? `${before}\n\n${after}` : before || after;
    const publish = (status: Message["status"], failure?: string) => {
      if (!mounted.current) return;
      const cost = roundCost(latest);
      const usage = counted || (latest.tokensIn != null && latest.tokensOut != null);
      const answer: Message = {
        role: "assistant",
        content: join(done.content, latest.content),
        reasoning: join(done.reasoning, latest.reasoning),
        ...(steps.length ? { tools: steps.map((step) => ({ ...step })) } : {}),
        status,
        error: failure,
        meta: {
          latencyMs: done.latencyMs + latest.latencyMs,
          ttftMs: steps.length ? undefined : latest.ttftMs,
          tokensIn: usage ? done.tokensIn + (latest.tokensIn ?? 0) : undefined,
          tokensOut: usage ? done.tokensOut + (latest.tokensOut ?? 0) : undefined,
          cachedTokens: usage ? done.cachedTokens + (latest.cachedTokens ?? 0) : undefined,
          cost:
            priced && cost !== undefined ? done.cost + cost : undefined,
          servedModel: latest.servedModel,
          requestId: latest.requestId,
        },
      };
      setLanes((previous) =>
        previous.map((item) =>
          item.id === lane.id ? { ...item, messages: [...history, answer] } : item,
        ),
      );
    };
    const messages: Record<string, unknown>[] = history
      .filter((m) => m.role === "user" || m.status === "done")
      .map(({ role, content }) => ({ role, content }));
    try {
      for (let round = 0; ; round++) {
        latest = { content: "", reasoning: "", latencyMs: 0 };
        latest = await streamCompletion({
          apiKey,
          signal: controller.signal,
          body: buildBody({
            model: lane.model,
            ...lane.settings,
            messages,
            tools: chatTools,
          }),
          onUpdate: (result) => {
            latest = result;
            // Coalesce token bursts across all three requests without rerendering
            // every prior message or writing storage on the streaming hot path.
            timer ??= setTimeout(() => {
              timer = undefined;
              publish("running");
            }, 50);
          },
        });
        const calls = chatTools ? (latest.toolCalls ?? []).filter((call) => call.name) : [];
        if (!calls.length || controller.signal.aborted) break;
        if (round >= MAX_TOOL_ROUNDS) throw new Error(t("playground.mcpTooManyRounds"));
        // Fold this round into the totals before the next one starts.
        const cost = roundCost(latest);
        if (cost === undefined) priced = false;
        if (latest.tokensIn != null && latest.tokensOut != null) counted = true;
        Object.assign(done, {
          content: join(done.content, latest.content),
          reasoning: join(done.reasoning, latest.reasoning),
          latencyMs: done.latencyMs + latest.latencyMs,
          tokensIn: done.tokensIn + (latest.tokensIn ?? 0),
          tokensOut: done.tokensOut + (latest.tokensOut ?? 0),
          cachedTokens: done.cachedTokens + (latest.cachedTokens ?? 0),
          cost: done.cost + (cost ?? 0),
        });
        const identified = calls.map((call, index) => ({
          ...call,
          id: call.id || `call_${round}_${index}`,
        }));
        messages.push({
          role: "assistant",
          content: latest.content || null,
          tool_calls: identified.map((call) => ({
            id: call.id,
            type: "function",
            function: { name: call.name, arguments: call.arguments || "{}" },
          })),
        });
        latest = { content: "", reasoning: "", latencyMs: 0, servedModel: latest.servedModel, requestId: latest.requestId };
        for (const call of identified) {
          const listed = mcpToolsRef.current.find((tool) => tool.name === call.name);
          const step: ToolStep = {
            name: call.name,
            arguments: call.arguments,
            ...(listed && isDestructiveTool(listed) ? { highRisk: true } : {}),
          };
          steps.push(step);
          publish("running");
          // The allowlist and the destructive-tool confirmation are enforced
          // locally before /mcp is called; a refused call is reported to the
          // model and shown in the transcript instead of executed.
          const outcome = await callMcpTool(
            apiKey,
            call,
            {
              selected: mcpSelectedRef.current,
              tools: mcpToolsRef.current,
              confirm: (pendingCall, tool) =>
                confirmToolCall(lane.id, pendingCall, tool ?? {
                  name: pendingCall.name,
                  inputSchema: { type: "object", properties: {} },
                }),
              messages: {
                notSelected: t("playground.mcpRefusedNotSelected", { name: call.name }),
                notConfirmed: t("playground.mcpRefusedNotConfirmed", { name: call.name }),
              },
            },
            controller.signal,
          );
          step.result = outcome.text;
          if (outcome.isError) step.isError = true;
          if (outcome.highRisk) step.highRisk = true;
          messages.push({ role: "tool", tool_call_id: call.id, content: outcome.text });
        }
        publish("running");
      }
      publish(controller.signal.aborted ? "stopped" : "done");
    } catch (e) {
      publish(
        controller.signal.aborted ? "stopped" : "error",
        controller.signal.aborted
          ? undefined
          : e instanceof Error
            ? e.message
            : t("playground.requestFailed"),
      );
    } finally {
      clearTimeout(timer);
      controllers.current.delete(lane.id);
    }
  }

  async function loadMcpTools(key: string) {
    mcpRequestRef.current?.abort();
    const controller = new AbortController();
    mcpRequestRef.current = controller;
    setMcpLoading(true);
    setMcpError(null);
    try {
      const tools = await listMcpTools(key, controller.signal);
      if (controller.signal.aborted || !mounted.current) return;
      setMcpTools(tools);
      setMcpSelected(new Set(tools.map((tool) => tool.name)));
    } catch (e) {
      if (!controller.signal.aborted && mounted.current) {
        setMcpTools([]);
        setMcpError(e instanceof Error ? e.message : t("playground.mcpLoadFailed"));
      }
    } finally {
      if (!controller.signal.aborted && mounted.current) setMcpLoading(false);
    }
  }

  function send() {
    if (
      controllers.current.size ||
      busy ||
      !apiKey ||
      !prompt.trim() ||
      lanes.some((l) => !l.model)
    )
      return;
    const user: Message = { role: "user", content: prompt.trim() };
    const pending = lanes.map((lane) => ({
      ...lane,
      messages: [
        ...lane.messages,
        user,
        { role: "assistant" as const, content: "", status: "running" as const },
      ],
    }));
    setLanes(pending);
    setPrompt("");
    setDirty(true);
    setError(null);
    // Calling each async function starts its fetch immediately, independently.
    for (const lane of pending) void runLane(lane, lane.messages.slice(0, -1));
  }

  const stopLane = useCallback((id: string) => {
    controllers.current.get(id)?.abort();
  }, []);
  const retryLane = useCallback(
    (id: string) => {
      if (controllers.current.has(id) || !apiKey) return;
      const lane = lanes.find((item) => item.id === id);
      if (!lane) return;
      const lastUser = lane.messages.map((m) => m.role).lastIndexOf("user");
      if (lastUser < 0) return;
      const history = lane.messages.slice(0, lastUser + 1);
      setLanes((previous) =>
        previous.map((item) =>
          item.id === id
            ? {
                ...item,
                messages: [...history, { role: "assistant", content: "", status: "running" }],
              }
            : item,
        ),
      );
      setDirty(true);
      void runLane(lane, history);
      // runLane captures these request settings and prices for this render.
      // eslint-disable-next-line react-hooks/exhaustive-deps
    },
    [lanes, apiKey, catalog.data, mcpEnabled, mcpTools, mcpSelected],
  );

  const updateSettings = useCallback((id: string, settings: ModelSettings) => {
    setLanes((previous) => previous.map((lane) => (lane.id === id ? { ...lane, settings } : lane)));
    setDirty(true);
  }, []);

  function addModel() {
    setLanes((previous) => {
      const model = models.find((name) => !previous.some((lane) => lane.model === name));
      if (!model || previous.length >= 3) return previous;
      const source = previous[0];
      const lastUser = source.messages.map((message) => message.role).lastIndexOf("user");
      // Keep the preceding dialogue, but let the new model answer the latest
      // question itself. Never attribute another model's answers to this one.
      const messages = source.messages
        .slice(0, lastUser + 1)
        .filter((message) => message.role === "user" || message.status === "done")
        .map((message) =>
          message.role === "assistant"
            ? { ...message, sourceModel: message.sourceModel ?? source.model }
            : message,
        );
      return [
        ...previous,
        {
          id: randomId(),
          model,
          messages,
          settings: { ...source.settings, params: { ...source.settings.params } },
        },
      ];
    });
    setDirty(true);
  }

  async function removeModel(id: string) {
    const lane = lanes.find((item) => item.id === id);
    if (!lane || lanes.length <= 1) return;
    if (lane.messages.length && !(await confirm({ title: t("playground.confirmRemoveModel"), confirmLabel: t("confirm.remove"), danger: true }))) return;
    controllers.current.get(id)?.abort();
    controllers.current.delete(id);
    setLanes((previous) => previous.filter((item) => item.id !== id));
    setSnippetLane(0);
    setDirty(true);
  }

  function save() {
    if (busy || !hasMessages) return;
    const id = conversationId ?? randomId();
    const conversation: Conversation = {
      id,
      title:
        title.trim() ||
        lanes[0].messages.find((m) => m.role === "user")?.content.slice(0, 80) ||
        t("playground.newConversation"),
      updatedAt: Date.now(),
      ...lanes[0].settings,
      lanes: lanes.map((lane) => ({
        ...lane,
        messages: lane.messages.map((message) => ({
          ...message,
          status: message.status === "running" ? "stopped" : message.status,
        })),
      })),
    };
    try {
      setSaved(saveConversation(conversation));
      setConversationId(id);
      setTitle(conversation.title);
      setDirty(Boolean(prompt.trim()));
      setError(null);
    } catch {
      setError(t("playground.storageFailed"));
    }
  }

  async function openConversation(conversation?: Conversation) {
    if (busy || (dirty && !(await confirm({ title: t("playground.discardChanges"), confirmLabel: t("form.discard"), danger: false })))) return;
    setConversationId(conversation?.id ?? null);
    setTitle(conversation?.title ?? "");
    // Functional: models filled in while the dialog was open must survive.
    if (conversation) setLanes(conversation.lanes);
    else setLanes((current) => current.map((lane) => ({ ...lane, messages: [] })));
    setPrompt("");
    setDirty(false);
    setError(null);
  }

  const selectedSnippet = lanes[snippetLane] ?? lanes[0];
  const snippetMessages = selectedSnippet.messages
    .filter((m) => m.role === "user" || m.status === "done")
    .map(({ role, content }) => ({ role, content }));
  if (prompt.trim() || !snippetMessages.length)
    snippetMessages.push({ role: "user", content: prompt.trim() || "Hello" });
  const snippetBody = buildBody({
    model: selectedSnippet.model || "your-model",
    ...selectedSnippet.settings,
    messages: snippetMessages,
  });

  const connected = models.length > 0;
  const canMintKeys = "keys:read" in (session.data?.permissions ?? {});
  // Enough of the key to tell two apart, never the secret part.
  const maskedKey = apiKey.length > 12 ? `${apiKey.slice(0, 4)}••••${apiKey.slice(-4)}` : "••••";
  const connectionFields = (
          <div className="max-w-xl space-y-3">
            <Field label={t("playground.apiKeyPlaceholder")}>
              <div className="flex gap-2">
                <Input
                  className="min-w-0"
                  type="password"
                  autoComplete="off"
                  aria-label={t("playground.apiKeyPlaceholder")}
                  value={apiKey}
                  disabled={busy}
                  onChange={(e) => {
                    modelsRequest.current?.abort();
                    mcpRequestRef.current?.abort();
                    setLoadingModels(false);
                    setMcpLoading(false);
                    setApiKey(e.target.value);
                    setModels([]);
                    // Tools are listed per key: another key may reach other servers.
                    setMcpTools([]);
                    setMcpSelected(new Set());
                  }}
                />
                <Button
                  disabled={busy || !apiKey || loadingModels}
                  onClick={() => void loadModels(apiKey)}
                >
                  {t(loadingModels ? "common.loading" : "playground.load")}
                </Button>
              </div>
            </Field>
            <div className="space-y-2 border-t border-line pt-3">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={mcpEnabled}
                  disabled={busy}
                  onChange={(e) => {
                    const on = e.target.checked;
                    setMcpEnabled(on);
                    if (on && apiKey && !mcpTools.length && !mcpLoading)
                      void loadMcpTools(apiKey);
                  }}
                />
                {t("playground.mcpEnable")}
              </label>
              <p className="text-xs text-ink-65">{t("playground.mcpHint")}</p>
              {mcpEnabled && (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      disabled={busy || !apiKey || mcpLoading}
                      onClick={() => void loadMcpTools(apiKey)}
                    >
                      {t(mcpLoading ? "common.loading" : "playground.mcpLoad")}
                    </Button>
                    {mcpTools.length > 0 && (
                      <>
                        <span className="text-xs text-ink-65">
                          {t("playground.mcpSelected", {
                            selected: mcpSelected.size,
                            total: mcpTools.length,
                          })}
                        </span>
                        <button
                          type="button"
                          className="text-xs text-accent"
                          disabled={busy}
                          onClick={() =>
                            setMcpSelected(
                              mcpSelected.size === mcpTools.length
                                ? new Set()
                                : new Set(mcpTools.map((tool) => tool.name)),
                            )
                          }
                        >
                          {t(
                            mcpSelected.size === mcpTools.length
                              ? "playground.mcpSelectNone"
                              : "playground.mcpSelectAll",
                          )}
                        </button>
                      </>
                    )}
                  </div>
                  {mcpError && (
                    <p role="alert" className="break-words text-xs text-danger">
                      {mcpError}
                    </p>
                  )}
                  {!mcpLoading && !mcpError && apiKey && mcpTools.length === 0 && (
                    <p className="text-xs text-ink-65">{t("playground.mcpNoTools")}</p>
                  )}
                  {mcpTools.length > 0 && (
                    <ul className="max-h-48 space-y-1 overflow-y-auto rounded-md border border-line p-2">
                      {mcpTools.map((tool) => (
                        <li key={tool.name}>
                          <label className="flex items-start gap-2 text-xs" title={tool.description}>
                            <input
                              type="checkbox"
                              className="mt-0.5"
                              disabled={busy}
                              checked={mcpSelected.has(tool.name)}
                              onChange={(e) => {
                                const next = new Set(mcpSelected);
                                if (e.target.checked) next.add(tool.name);
                                else next.delete(tool.name);
                                setMcpSelected(next);
                              }}
                            />
                            <span className="min-w-0">
                              <span className="font-mono">{tool.name}</span>
                              {isDestructiveTool(tool) && (
                                <span
                                  className="ml-1 rounded-full border border-danger px-1.5 text-[10px] font-medium text-danger"
                                  title={t("playground.mcpHighRiskHint")}
                                >
                                  {t("playground.mcpHighRisk")}
                                </span>
                              )}
                              {tool.description && (
                                <span className="block truncate text-ink-65">
                                  {tool.description}
                                </span>
                              )}
                            </span>
                          </label>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
            {!apiKey && (
              <p className="text-xs text-ink-65">
                {"keys:read" in (session.data?.permissions ?? {}) ? (
                  <Link to="/keys" className="text-accent">
                    {t("playground.mintLink")}
                  </Link>
                ) : (
                  t("playground.hintAskAdmin")
                )}
              </p>
            )}
          </div>
  );
  const stepBadge = (n: number, on: boolean) => (
    <span
      className={
        "grid h-6 w-6 shrink-0 place-items-center rounded-full text-xs font-semibold " +
        (on ? "bg-accent text-white" : "border border-line text-ink-65")
      }
    >
      {n}
    </span>
  );

  return (
    <div className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-65">{t("playground.compareHint")}</p>
        <div className="flex flex-wrap items-center gap-2">
          {connected && (
            <Button
              disabled={
                lanes.length >= 3 ||
                !models.some((model) => !lanes.some((lane) => lane.model === model))
              }
              onClick={addModel}
            >
              {t("playground.addModel")}
            </Button>
          )}
          <Button disabled={busy} onClick={() => openConversation()}>
            {t("playground.newConversation")}
          </Button>
        </div>
      </div>

      {/* Setup reads top to bottom: a key first, then the models it may use.
          Once models are loaded the connection folds into one summary line,
          so the comparison gets the room. */}
      {connected ? (
        <details
          className="rounded-md border border-line bg-white"
          open={connectionOpen}
          onToggle={(event) => setConnectionOpen(event.currentTarget.open)}
        >
          <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-sm [&::-webkit-details-marker]:hidden">
            <span className="h-2 w-2 rounded-full bg-green-500" aria-hidden />
            <span className="font-medium">{t("playground.connected")}</span>
            <span className="font-mono text-xs text-ink-65">{maskedKey}</span>
            <span className="rounded-full border border-line px-2 py-0.5 text-xs text-ink-65">
              {mcpEnabled
                ? t("playground.mcpOn", {
                    count: mcpTools.filter((tool) => mcpSelected.has(tool.name)).length,
                  })
                : t("playground.mcpOff")}
            </span>
            <span className="ml-auto text-xs text-accent">{t("playground.configureConnection")}</span>
          </summary>
          <div className="border-t border-line px-4 py-3">{connectionFields}</div>
        </details>
      ) : (
        <Card>
          <section aria-label={t("playground.stepConnect")} className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {stepBadge(1, true)}
                <h3 className="text-sm font-semibold">{t("playground.stepConnect")}</h3>
                <span className="rounded-full bg-accent-100 px-2 py-0.5 text-[11px] font-medium text-accent">
                  {t("playground.requiredFirst")}
                </span>
              </div>
              {canMintKeys && (
                <Link to="/keys" className="text-xs text-accent hover:underline">
                  {t("playground.manageKeys")}
                </Link>
              )}
            </div>
            {connectionFields}
          </section>
        </Card>
      )}

      {!connected && !hasMessages ? (
        <Card>
          <section aria-label={t("playground.stepModels")} className="space-y-3">
            <div className="flex items-center gap-2">
              {stepBadge(2, false)}
              <h3 className="text-sm font-semibold">{t("playground.stepModels")}</h3>
            </div>
            <div className="rounded-md border border-dashed border-line px-4 py-5">
              <p className="text-sm font-medium">{t("playground.noModelsTitle")}</p>
              <p className="mt-1 text-xs text-ink-65">{t("playground.noModelsHint")}</p>
            </div>
          </section>
        </Card>
      ) : (
        <>
          {hasMessages && lanes.length < 3 && (
            <p className="text-xs text-ink-65">{t("playground.addModelContext")}</p>
          )}
          {/* One column per model: its picker and settings sit on top of its
              own history, so what was sent and what came back read together. */}
          <div
            className={`grid min-w-0 gap-3 ${lanes.length === 3 ? "lg:grid-cols-3" : lanes.length === 2 ? "md:grid-cols-2" : ""}`}
          >
            {lanes.map((lane, index) => (
              <div
                key={`${conversationId ?? "draft"}:${lane.id}`}
                className="flex min-w-0 flex-col rounded-md border border-line bg-white"
              >
                <div className="space-y-2 border-b border-line p-3">
                  <div className="flex items-end gap-2">
                    <div className="min-w-0 flex-1">
                      <Field label={t("playground.modelNumber", { number: index + 1 })}>
                        <Select
                          aria-label={t("playground.modelNumber", { number: index + 1 })}
                          value={lane.model}
                          disabled={lane.messages.at(-1)?.status === "running" || !models.length}
                          onChange={(e) => {
                            const model = e.target.value;
                            setLanes((previous) =>
                              previous.map((item) =>
                                item.id === lane.id
                                  ? {
                                      ...item,
                                      model,
                                      messages: item.messages.map((message) =>
                                        message.role === "assistant"
                                          ? {
                                              ...message,
                                              sourceModel: message.sourceModel ?? item.model,
                                            }
                                          : message,
                                      ),
                                    }
                                  : item,
                              ),
                            );
                            setDirty(true);
                          }}
                        >
                          {!models.includes(lane.model) && (
                            <option value={lane.model}>
                              {lane.model || t("playground.loadModelsOption")}
                            </option>
                          )}
                          {models.map((name) => (
                            <option
                              key={name}
                              value={name}
                              disabled={lanes.some(
                                (other) => other.id !== lane.id && other.model === name,
                              )}
                            >
                              {name}
                            </option>
                          ))}
                        </Select>
                      </Field>
                    </div>
                    <button
                      type="button"
                      className="shrink-0 rounded-md border border-line px-3 py-2 text-sm text-ink-65 hover:bg-hover disabled:opacity-45"
                      aria-label={t("playground.removeNamedModel", { model: lane.model })}
                      title={t("playground.removeNamedModel", { model: lane.model })}
                      disabled={lanes.length <= 1}
                      onClick={() => removeModel(lane.id)}
                    >
                      ×
                    </button>
                  </div>
                  <ModelSettingsEditor lane={lane} onChange={updateSettings} />
                </div>
                <LaneView
                  lane={lane}
                  currency={currency}
                  onStop={stopLane}
                  onRetry={retryLane}
                  confirm={laneConfirms[lane.id]}
                  onConfirm={(accepted) => laneConfirmsRef.current[lane.id]?.resolve(accepted)}
                />
              </div>
            ))}
          </div>
        </>
      )}

      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            send();
          }}
        >
          <textarea
            aria-label={t("playground.messagePlaceholder")}
            placeholder={t(connected ? "playground.messagePlaceholder" : "playground.messagePlaceholderSetup")}
            className="max-h-60 min-h-24 w-full resize-y rounded-md border border-line bg-white p-3 text-sm outline-none focus:border-accent"
            rows={3}
            value={prompt}
            onChange={(e) => {
              setPrompt(e.target.value);
              setDirty(true);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                send();
              }
            }}
          />
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-ink-65">
              {t("playground.keyboardHint")}
              {mcpEnabled &&
                ` · ${t("playground.mcpActive", { count: mcpTools.filter((tool) => mcpSelected.has(tool.name)).length })}`}
            </span>
            <div className="flex items-center gap-3">
              <button
                type="button"
                className="text-xs text-accent"
                onClick={() => setShowSnippet((previous) => !previous)}
              >
                {t(showSnippet ? "playground.hide" : "playground.codeSnippet")}
              </button>
              {busy && (
                <Button
                  type="button"
                  onClick={() => {
                    for (const controller of controllers.current.values()) controller.abort();
                  }}
                >
                  {t("playground.stopAll")}
                </Button>
              )}
              <Button
                type="submit"
                disabled={busy || !apiKey || !prompt.trim() || lanes.some((lane) => !lane.model)}
              >
                {lanes.length > 1
                  ? t("playground.sendAll", { count: lanes.length })
                  : t("playground.send")}
              </Button>
            </div>
          </div>
        </form>
        {showSnippet && (
          <div className="mt-4 space-y-3 border-t border-line pt-3">
            <div className="flex flex-wrap items-center gap-3">
              <Select
                className="w-auto"
                aria-label={t("playground.snippetModel")}
                value={snippetLane}
                onChange={(e) => setSnippetLane(Number(e.target.value))}
              >
                {lanes.map((lane, i) => (
                  <option value={i} key={lane.id}>
                    {lane.model}
                  </option>
                ))}
              </Select>
              <Seg
                options={[
                  { id: "curl", label: "curl" },
                  { id: "python", label: "Python" },
                  { id: "javascript", label: "JS" },
                ]}
                value={snippetLang}
                onChange={setSnippetLang}
              />
              <CopyButton text={snippetFor(snippetLang, snippetBody)} />
            </div>
            <pre className="overflow-x-auto rounded-md border border-line bg-hover-soft p-3 text-xs">
              {snippetFor(snippetLang, snippetBody)}
            </pre>
          </div>
        )}
      </Card>

      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">{t("playground.conversations")}</h3>
          {dirty && <span className="text-xs text-ink-65">{t("playground.unsaved")}</span>}
        </div>
        <p className="my-2 text-xs text-ink-65">{t("playground.localStorageHint")}</p>
        <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto]">
          <Input
            className="min-w-0"
            aria-label={t("playground.conversationTitle")}
            placeholder={t("playground.conversationTitle")}
            value={title}
            disabled={busy}
            onChange={(e) => {
              setTitle(e.target.value);
              setDirty(true);
            }}
          />
          <Button
            className="shrink-0 whitespace-nowrap"
            disabled={busy || !hasMessages}
            onClick={save}
          >
            {t("playground.save")}
          </Button>
        </div>
        {saved.length > 0 && (
          <ul className="mt-3 max-h-56 divide-y divide-line overflow-y-auto">
            {saved.map((conversation) => (
              <li key={conversation.id} className="flex items-center gap-3 py-2">
                <button
                  type="button"
                  disabled={busy}
                  className="min-w-0 flex-1 text-left text-sm text-accent disabled:opacity-45"
                  onClick={() => openConversation(conversation)}
                >
                  <span className="block truncate">{conversation.title}</span>
                  <span className="text-xs text-ink-65">
                    {conversation.lanes.map((lane) => lane.model).join(" · ")}
                  </span>
                </button>
                <button
                  type="button"
                  aria-label={t("playground.deleteConversation", { title: conversation.title })}
                  disabled={busy}
                  className="text-xs text-ink-65"
                  onClick={async () => {
                    if (!(await confirm({ title: t("playground.confirmDelete"), confirmLabel: t("confirm.delete"), danger: true }))) return;
                    try {
                      setSaved(deleteConversation(conversation.id));
                      if (conversationId === conversation.id) {
                        setConversationId(null);
                        setDirty(true);
                      }
                    } catch {
                      setError(t("playground.storageFailed"));
                    }
                  }}
                >
                  {t("playground.delete")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </Card>
      {error && (
        <p role="alert" className="break-words text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  );
}

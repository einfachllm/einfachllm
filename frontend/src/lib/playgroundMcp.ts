// The playground's MCP client: lists and calls tools through the gateway's own
// `/mcp` endpoint with the playground API key, so the key's MCP scoping, rate
// limits, budgets and audit apply exactly as they do for an agent.
//
// The gateway is sessionless toward clients (no initialize handshake needed)
// and answers each request with JSON, or with an event stream when the
// upstream streams (progress notifications before the result).

export interface McpTool {
  name: string; // namespaced: {server}__{tool}
  description?: string;
  inputSchema: Record<string, unknown>;
  // The MCP annotation hints the gateway lists (an admin-marked high-risk
  // tool comes with destructiveHint: true, readOnlyHint: false). Preserved
  // so the playground can ask before running a destructive call.
  annotations?: {
    destructiveHint?: boolean;
    readOnlyHint?: boolean;
  };
}

export interface ToolCall {
  id: string;
  name: string;
  arguments: string; // the model's raw JSON text
}

export interface ToolResult {
  text: string;
  isError: boolean;
  // The gateway marks results of admin-flagged high-risk tools with
  // _meta["einfachllm/risk"] = "high"; kept so the UI can show the risk.
  highRisk?: boolean;
}

/** The local gate every model-emitted tool call must pass before /mcp is
 * called. The model's output is untrusted (indirect prompt injection): only
 * the user's live selection may execute, and a destructive/high-risk call
 * needs an explicit user acceptance — never an auto-run. */
export interface ToolCallPolicy {
  /** The user's selected tool names — the allowlist, checked first. */
  selected: ReadonlySet<string>;
  /** The listed catalog, for the call's annotations. */
  tools: readonly McpTool[];
  /** Explicit user confirmation for a destructive call. Without a callback,
   * or when it resolves false, the call is refused. `tool` is undefined when
   * the selected name is not in the catalog — the call is confirmed anyway. */
  confirm?: (call: ToolCall, tool?: McpTool) => Promise<boolean>;
  /** Localized refusal texts, surfaced to the model and the transcript. */
  messages: { notSelected: string; notConfirmed: string };
}

/** destructiveHint is meaningful only when the tool is not read-only
 * (docs/configuration.md, "High-risk tools"). */
export function isDestructiveTool(tool: McpTool): boolean {
  return (
    tool.annotations?.destructiveHint === true && tool.annotations?.readOnlyHint !== true
  );
}

function isHighRiskResult(result: Record<string, unknown>): boolean {
  const meta = result._meta;
  return (
    !!meta &&
    typeof meta === "object" &&
    (meta as Record<string, unknown>)["einfachllm/risk"] === "high"
  );
}

let nextId = 1;

async function readRpc(response: Response, id: number): Promise<unknown> {
  const type = response.headers.get("content-type") ?? "";
  if (!type.startsWith("text/event-stream")) return response.json();
  // Notifications precede the one response carrying our id.
  const text = await response.text();
  for (const event of text.split(/\r?\n\r?\n/)) {
    const data = event
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).replace(/^ /, ""))
      .join("\n");
    if (!data) continue;
    try {
      const message = JSON.parse(data) as { id?: unknown };
      if (message.id === id) return message;
    } catch {
      // not a JSON-RPC message; keep looking
    }
  }
  throw new Error("MCP: the event stream ended without a response");
}

export async function mcpRequest(
  apiKey: string,
  method: string,
  params: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const id = nextId++;
  const response = await fetch("/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    signal,
  });
  if (!response.ok) {
    let detail = `mcp: ${response.status}`;
    try {
      const data = await response.json();
      if (typeof data?.error?.message === "string") detail = data.error.message;
    } catch {
      signal?.throwIfAborted();
    }
    throw new Error(detail);
  }
  const message = (await readRpc(response, id)) as {
    result?: Record<string, unknown>;
    error?: { message?: string };
  };
  if (message?.error) throw new Error(message.error.message || "MCP request failed");
  if (!message?.result || typeof message.result !== "object")
    throw new Error("MCP: invalid response");
  return message.result;
}

export async function listMcpTools(apiKey: string, signal?: AbortSignal): Promise<McpTool[]> {
  const tools: McpTool[] = [];
  let cursor: string | undefined;
  // Bounded: a misbehaving cursor must not loop forever.
  for (let page = 0; page < 50; page++) {
    const result = await mcpRequest(apiKey, "tools/list", cursor ? { cursor } : {}, signal);
    for (const tool of Array.isArray(result.tools) ? result.tools : []) {
      if (tool && typeof tool.name === "string") {
        const annotations =
          tool.annotations && typeof tool.annotations === "object"
            ? {
                ...(typeof tool.annotations.destructiveHint === "boolean"
                  ? { destructiveHint: tool.annotations.destructiveHint }
                  : {}),
                ...(typeof tool.annotations.readOnlyHint === "boolean"
                  ? { readOnlyHint: tool.annotations.readOnlyHint }
                  : {}),
              }
            : undefined;
        tools.push({
          name: tool.name,
          description: typeof tool.description === "string" ? tool.description : undefined,
          inputSchema:
            tool.inputSchema && typeof tool.inputSchema === "object"
              ? tool.inputSchema
              : { type: "object", properties: {} },
          ...(annotations && Object.keys(annotations).length ? { annotations } : {}),
        });
      }
    }
    if (typeof result.nextCursor !== "string" || !result.nextCursor) break;
    cursor = result.nextCursor;
  }
  return tools;
}

/** A tools/call result as the text a model reads back. */
export function resultText(result: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const item of Array.isArray(result.content) ? result.content : []) {
    if (item?.type === "text" && typeof item.text === "string") parts.push(item.text);
    else parts.push(JSON.stringify(item));
  }
  if (!parts.length && result.structuredContent !== undefined)
    parts.push(JSON.stringify(result.structuredContent));
  return parts.join("\n");
}

export async function callMcpTool(
  apiKey: string,
  call: ToolCall,
  policy: ToolCallPolicy,
  signal?: AbortSignal,
): Promise<ToolResult> {
  // The allowlist comes before anything else — before argument parsing and
  // before any /mcp request. A deselected or unknown name never executes.
  if (!policy.selected.has(call.name))
    return { text: policy.messages.notSelected, isError: true };
  const tool = policy.tools.find((entry) => entry.name === call.name);
  // A selected name missing from the catalog has no annotations to prove it
  // harmless — it is treated as destructive rather than waved through.
  if (tool === undefined || isDestructiveTool(tool)) {
    let accepted = false;
    try {
      accepted = policy.confirm ? await policy.confirm(call, tool) : false;
    } catch {
      accepted = false;
    }
    signal?.throwIfAborted();
    if (!accepted) return { text: policy.messages.notConfirmed, isError: true };
  }
  let args: unknown = {};
  if (call.arguments.trim()) {
    try {
      args = JSON.parse(call.arguments);
    } catch {
      return { text: "The tool arguments are not valid JSON.", isError: true };
    }
  }
  if (!args || typeof args !== "object" || Array.isArray(args))
    return { text: "The tool arguments must be a JSON object.", isError: true };
  try {
    const result = await mcpRequest(
      apiKey,
      "tools/call",
      { name: call.name, arguments: args },
      signal,
    );
    return {
      text: resultText(result),
      isError: result.isError === true,
      ...(isHighRiskResult(result) ? { highRisk: true } : {}),
    };
  } catch (e) {
    signal?.throwIfAborted();
    // A denied or failed call is reported to the model, which may recover.
    return { text: e instanceof Error ? e.message : String(e), isError: true };
  }
}

/** Chat Completions `tools` for the selected MCP tools. */
export function toChatTools(tools: McpTool[]): Record<string, unknown>[] {
  return tools.map((tool) => ({
    type: "function",
    function: {
      name: tool.name,
      ...(tool.description ? { description: tool.description } : {}),
      parameters: tool.inputSchema,
    },
  }));
}

import type { ToolCall } from "./playgroundMcp";

export interface CompletionResult {
  content: string;
  reasoning: string;
  // Function calls the model asked for (the playground's MCP tools).
  toolCalls?: ToolCall[];
  servedModel?: string;
  requestId?: string;
  tokensIn?: number;
  tokensOut?: number;
  // The upstream's `prompt_tokens_details.cached_tokens` — the input side the
  // gateway bills at the cache ratio, so the cost figure can match it.
  cachedTokens?: number;
  // `prompt_tokens_details.cache_write_tokens`, the gateway's own detail on
  // Anthropic and Bedrock answers, billed at the model's cache-write price
  // when it names one.
  cacheWriteTokens?: number;
  // `completion_tokens_details.reasoning_tokens`, billed at the model's
  // reasoning price when it names one.
  reasoningTokens?: number;
  ttftMs?: number;
  latencyMs: number;
}

interface CompletionOptions {
  body: Record<string, unknown>;
  apiKey: string;
  signal: AbortSignal;
  onUpdate: (result: CompletionResult) => void;
}

export async function streamCompletion({
  body,
  apiKey,
  signal,
  onUpdate,
}: CompletionOptions): Promise<CompletionResult> {
  signal.throwIfAborted();
  const start = performance.now();
  const result: CompletionResult = { content: "", reasoning: "", latencyMs: 0 };
  const response = await fetch("/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
    body: JSON.stringify(body),
    signal,
  });
  result.requestId = response.headers.get("x-request-id") ?? undefined;
  if (!response.ok) {
    let detail = `chat: ${response.status}`;
    try {
      const data = await response.json();
      if (typeof data?.error?.message === "string") detail = data.error.message;
      const requestId = data?.error?.request_id ?? result.requestId;
      if (typeof requestId === "string") detail += ` (request id: ${requestId})`;
    } catch {
      signal.throwIfAborted();
    }
    throw new Error(detail);
  }

  let finished = false;
  const update = (data: unknown, streaming: boolean) => {
    if (!data || typeof data !== "object") throw new Error("Invalid completion response");
    const chunk = data as {
      error?: { message?: string } | string;
      model?: unknown;
      usage?: {
        prompt_tokens?: number;
        completion_tokens?: number;
        prompt_tokens_details?: { cached_tokens?: number; cache_write_tokens?: number };
        completion_tokens_details?: { reasoning_tokens?: number };
      };
      choices?: {
        delta?: {
          content?: unknown;
          reasoning_content?: unknown;
          reasoning?: unknown;
          tool_calls?: unknown;
        };
        message?: {
          content?: unknown;
          reasoning_content?: unknown;
          reasoning?: unknown;
          tool_calls?: unknown;
        };
        finish_reason?: unknown;
      }[];
    };
    if (chunk.error) {
      throw new Error(
        typeof chunk.error === "string" ? chunk.error : chunk.error.message || "Completion failed",
      );
    }
    const choice = chunk.choices?.[0];
    if (!streaming && !choice?.message) throw new Error("Invalid completion response");
    const message = streaming ? choice?.delta : choice?.message;
    const content = typeof message?.content === "string" ? message.content : "";
    const reasoning =
      typeof message?.reasoning_content === "string"
        ? message.reasoning_content
        : typeof message?.reasoning === "string"
          ? message.reasoning
          : "";
    if (streaming && result.ttftMs === undefined && (content || reasoning))
      result.ttftMs = performance.now() - start;
    result.content += content;
    result.reasoning += reasoning;
    if (Array.isArray(message?.tool_calls)) {
      // A stream sends each call in fragments keyed by `index`: the id and name
      // once, the arguments as consecutive pieces. A full message lists them.
      const calls = (result.toolCalls ??= []);
      message.tool_calls.forEach((raw: unknown, position: number) => {
        const item = (raw ?? {}) as {
          index?: unknown;
          id?: unknown;
          function?: { name?: unknown; arguments?: unknown };
        };
        const index = streaming && typeof item.index === "number" ? item.index : position;
        const call = (calls[index] ??= { id: "", name: "", arguments: "" });
        if (typeof item.id === "string" && item.id) call.id = item.id;
        if (typeof item.function?.name === "string") call.name += item.function.name;
        if (typeof item.function?.arguments === "string")
          call.arguments += item.function.arguments;
      });
    }
    if (typeof chunk.model === "string") result.servedModel = chunk.model;
    if (typeof chunk.usage?.prompt_tokens === "number") result.tokensIn = chunk.usage.prompt_tokens;
    if (typeof chunk.usage?.completion_tokens === "number")
      result.tokensOut = chunk.usage.completion_tokens;
    if (typeof chunk.usage?.prompt_tokens_details?.cached_tokens === "number")
      result.cachedTokens = chunk.usage.prompt_tokens_details.cached_tokens;
    if (typeof chunk.usage?.prompt_tokens_details?.cache_write_tokens === "number")
      result.cacheWriteTokens = chunk.usage.prompt_tokens_details.cache_write_tokens;
    if (typeof chunk.usage?.completion_tokens_details?.reasoning_tokens === "number")
      result.reasoningTokens = chunk.usage.completion_tokens_details.reasoning_tokens;
    if (choice?.finish_reason != null) finished = true;
    result.latencyMs = performance.now() - start;
    onUpdate({ ...result });
  };

  if (!body.stream) {
    const data: unknown = await response.json();
    signal.throwIfAborted();
    update(data, false);
    return { ...result };
  }
  if (!response.body) throw new Error("Missing completion stream");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let eventData: string[] = [];
  let eventType = "";
  let doneEvent = false;
  const dispatch = () => {
    const payload = eventData.join("\n");
    eventData = [];
    const type = eventType;
    eventType = "";
    if (payload.trim() === "[DONE]") {
      doneEvent = true;
      return;
    }
    if (!payload) {
      if (type === "error") throw new Error("Completion failed");
      return;
    }
    let data: unknown;
    try {
      data = JSON.parse(payload);
    } catch {
      throw new Error(type === "error" ? payload : "Invalid completion stream event");
    }
    if (type === "error") {
      const error = data as { message?: string; error?: { message?: string } };
      throw new Error(error?.error?.message || error?.message || "Completion failed");
    }
    update(data, true);
  };
  const abort = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", abort, { once: true });
  try {
    signal.throwIfAborted();
    while (!doneEvent) {
      const { value, done } = await reader.read();
      signal.throwIfAborted();
      buffer += done ? decoder.decode() : decoder.decode(value, { stream: true });
      // Hold a trailing CR until the next read so CRLF split across reads stays one newline.
      let newline: RegExpExecArray | null;
      while ((newline = /\r\n|\r|\n/.exec(buffer))) {
        if (!done && newline[0] === "\r" && newline.index === buffer.length - 1) break;
        const line = buffer.slice(0, newline.index);
        buffer = buffer.slice(newline.index + newline[0].length);
        if (line === "") dispatch();
        else if (line.startsWith("data:")) eventData.push(line.slice(5).replace(/^ /, ""));
        else if (line.startsWith("event:")) eventType = line.slice(6).trim();
        if (doneEvent) break;
      }
      if (done) {
        if (buffer.startsWith("data:")) eventData.push(buffer.slice(5).replace(/^ /, ""));
        if (!doneEvent) dispatch();
        if (!doneEvent && !finished) throw new Error("Completion stream ended before completion");
        break;
      }
    }
    signal.throwIfAborted();
    result.latencyMs = performance.now() - start;
    onUpdate({ ...result });
    return { ...result };
  } finally {
    signal.removeEventListener("abort", abort);
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

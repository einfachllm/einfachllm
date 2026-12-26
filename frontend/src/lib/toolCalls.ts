// One tool call and its result, cut out of a request's captured content: a JSON
// list in the Chat, Anthropic Messages or Responses format.

type Item = Record<string, unknown>;

const isItem = (value: unknown): value is Item => typeof value === "object" && value !== null && !Array.isArray(value);

/** JSON is indented, also when it sits in a string (`function.arguments`). */
function pretty(value: unknown): string {
  if (typeof value !== "string") return JSON.stringify(value, null, 2) ?? "";
  try {
    const parsed: unknown = JSON.parse(value);
    return typeof parsed === "object" && parsed !== null ? JSON.stringify(parsed, null, 2) : value;
  } catch {
    return value;
  }
}

/** The text of a result: plain, or the text parts of a content list. */
function resultText(content: unknown): string {
  if (Array.isArray(content) && content.every((p) => isItem(p) && typeof p.text === "string"))
    return content.map((p) => (p as Item).text).join("\n");
  return pretty(content);
}

/** Null when the content is unreadable (cut or redacted) or lacks the call. */
export function rawToolCall(prompt: string | null, callId: string | null): { call: string; result: string | null } | null {
  if (!prompt || !callId) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(prompt);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  let call: string | null = null;
  let result: string | null = null;
  const named = (name: unknown, args: unknown) => `${String(name)}\n${pretty(args)}`;
  for (const item of parsed.filter(isItem)) {
    // Chat.
    for (const c of Array.isArray(item.tool_calls) ? item.tool_calls.filter(isItem) : [])
      if (c.id === callId && isItem(c.function)) call = named(c.function.name, c.function.arguments);
    if (item.role === "tool" && item.tool_call_id === callId) result = resultText(item.content);
    // Anthropic Messages.
    for (const b of Array.isArray(item.content) ? item.content.filter(isItem) : []) {
      if (b.type === "tool_use" && b.id === callId) call = named(b.name, b.input);
      if (b.type === "tool_result" && b.tool_use_id === callId) result = resultText(b.content);
    }
    // Responses.
    if (item.call_id === callId) {
      if (item.type === "function_call" || item.type === "custom_tool_call") call = named(item.name, item.arguments ?? item.input);
      else if (item.output !== undefined) result = resultText(item.output);
    }
  }
  return call === null ? null : { call, result };
}

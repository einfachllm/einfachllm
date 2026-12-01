// One MCP tool call the playground ran while answering: display data only,
// never replayed to the model in a later turn.
export type StoredToolStep = {
  name: string;
  arguments: string;
  result?: string;
  isError?: boolean;
};

export type StoredMessage = {
  role: "user" | "assistant";
  content: string;
  reasoning?: string;
  tools?: StoredToolStep[];
  sourceModel?: string;
  status?: "done" | "error" | "stopped";
  error?: string;
  meta?: {
    latencyMs: number;
    ttftMs?: number;
    tokensIn?: number;
    tokensOut?: number;
    cachedTokens?: number;
    cost?: number;
    servedModel?: string;
    requestId?: string;
  };
};

// `reasoningEffort` is optional so conversations saved before it existed still
// load (and round-trip unchanged); "" or absent means "not sent".
export type PlaygroundParams = {
  temperature: string;
  maxTokens: string;
  topP: string;
  stop: string;
  jsonMode: boolean;
  reasoningEffort?: string;
};

export type ModelSettings = {
  system: string;
  stream: boolean;
  params: PlaygroundParams;
};
export type StoredLane = {
  id: string;
  model: string;
  messages: StoredMessage[];
  settings: ModelSettings;
};
export type Conversation = {
  id: string;
  title: string;
  updatedAt: number;
  system: string;
  stream: boolean;
  params: PlaygroundParams;
  lanes: StoredLane[];
};

const STORAGE_KEY = "einfachllm.playground.conversations.v1";
const MAX_BYTES = 4 * 1024 * 1024;

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Invalid saved conversation data");
  return value as Record<string, unknown>;
}

function string(value: unknown): string {
  if (typeof value !== "string") throw new Error("Invalid saved conversation text");
  return value;
}

function number(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0)
    throw new Error("Invalid saved conversation number");
  return value;
}

function boolean(value: unknown): boolean {
  if (typeof value !== "boolean") throw new Error("Invalid saved conversation setting");
  return value;
}

function modelSettings(value: unknown): ModelSettings {
  const item = record(value);
  const params = record(item.params);
  return {
    system: string(item.system),
    stream: boolean(item.stream),
    params: {
      temperature: string(params.temperature),
      maxTokens: string(params.maxTokens),
      topP: string(params.topP),
      stop: string(params.stop),
      jsonMode: boolean(params.jsonMode),
      ...(params.reasoningEffort !== undefined
        ? { reasoningEffort: string(params.reasoningEffort) }
        : {}),
    },
  };
}

// Rebuild every object explicitly so credentials or other runtime properties
// attached to a conversation cannot leak into persistent storage.
function conversation(value: unknown): Conversation {
  const item = record(value);
  const settings = modelSettings(item);
  if (!Array.isArray(item.lanes) || item.lanes.length < 1 || item.lanes.length > 3)
    throw new Error("Invalid saved conversation lanes");
  const lanes = item.lanes.map((value) => {
    const lane = record(value);
    if (!Array.isArray(lane.messages)) throw new Error("Invalid saved conversation messages");
    const messages = lane.messages.map((value) => {
      const msg = record(value);
      if (msg.role !== "user" && msg.role !== "assistant")
        throw new Error("Invalid saved message role");
      if (
        msg.status !== undefined &&
        msg.status !== "done" &&
        msg.status !== "error" &&
        msg.status !== "stopped"
      )
        throw new Error("Invalid saved message status");
      const result: StoredMessage = { role: msg.role, content: string(msg.content) };
      if (msg.reasoning !== undefined) result.reasoning = string(msg.reasoning);
      if (msg.tools !== undefined) {
        if (!Array.isArray(msg.tools)) throw new Error("Invalid saved tool calls");
        result.tools = msg.tools.map((value) => {
          const step = record(value);
          const tool: StoredToolStep = {
            name: string(step.name),
            arguments: string(step.arguments),
          };
          if (step.result !== undefined) tool.result = string(step.result);
          if (step.isError !== undefined) tool.isError = boolean(step.isError);
          return tool;
        });
      }
      if (msg.sourceModel !== undefined) result.sourceModel = string(msg.sourceModel);
      if (msg.error !== undefined) result.error = string(msg.error);
      if (msg.status !== undefined) result.status = msg.status;
      if (msg.meta !== undefined) {
        const meta = record(msg.meta);
        result.meta = { latencyMs: number(meta.latencyMs) };
        for (const key of ["ttftMs", "tokensIn", "tokensOut", "cachedTokens", "cost"] as const) {
          if (meta[key] !== undefined) result.meta[key] = number(meta[key]);
        }
        for (const key of ["servedModel", "requestId"] as const) {
          if (meta[key] !== undefined) result.meta[key] = string(meta[key]);
        }
      }
      return result;
    });
    return {
      id: string(lane.id),
      model: string(lane.model),
      messages,
      settings: modelSettings(lane.settings === undefined ? settings : lane.settings),
    };
  });
  if (new Set(lanes.map((lane) => lane.id)).size !== lanes.length)
    throw new Error("Duplicate saved conversation lanes");
  return {
    id: string(item.id),
    title: string(item.title),
    updatedAt: number(item.updatedAt),
    ...settings,
    lanes,
  };
}

export function readConversations(): Conversation[] {
  const raw = sessionStorage.getItem(STORAGE_KEY);
  if (raw === null) return [];
  if (new TextEncoder().encode(raw).byteLength > MAX_BYTES)
    throw new Error("Saved conversations exceed the storage limit");
  const data = record(JSON.parse(raw));
  if (data.version !== 1 || !Array.isArray(data.conversations) || data.conversations.length > 50)
    throw new Error("Unsupported or invalid saved conversations");
  const items = data.conversations.map(conversation);
  if (new Set(items.map((item) => item.id)).size !== items.length)
    throw new Error("Duplicate saved conversations");
  return items.sort((a, b) => b.updatedAt - a.updatedAt);
}

function writeConversations(items: Conversation[]): Conversation[] {
  const raw = JSON.stringify({ version: 1, conversations: items });
  if (new TextEncoder().encode(raw).byteLength > MAX_BYTES)
    throw new Error("Saved conversations exceed the storage limit");
  sessionStorage.setItem(STORAGE_KEY, raw);
  return items;
}

export function saveConversation(value: Conversation): Conversation[] {
  const item = conversation(value);
  const items = readConversations().filter((saved) => saved.id !== item.id);
  if (items.length >= 50)
    throw new Error(
      "Saved conversation limit reached; delete a conversation before saving another",
    );
  items.push(item);
  items.sort((a, b) => b.updatedAt - a.updatedAt);
  return writeConversations(items);
}

export function deleteConversation(id: string): Conversation[] {
  return writeConversations(readConversations().filter((item) => item.id !== id));
}

export function clearConversations(): void {
  try {
    sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // storage unavailable
  }
  try {
    // Also scrub legacy localStorage entries written by older builds.
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // storage unavailable
  }
}

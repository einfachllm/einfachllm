// What a developer pastes to point a client at this gateway. Plain TypeScript
// (no JSX) so the unit tests can run it.
//
// The key never appears in a snippet: every client reads it from
// EINFACHLLM_API_KEY, so a copied block can go into a chat, a ticket or a
// repository without leaking anything.

export const CLIENTS = ["claude", "claudePlan", "codex", "gemini", "cursor", "python", "mcp"] as const;
export type Client = (typeof CLIENTS)[number];

export interface Snippet {
  /** Where the text goes: a shell, a file, or the client's settings. */
  target: "shell" | "codexConfig" | "cursorSettings" | "pythonFile";
  code: string;
}

/** Shell-quote as one single-quoted argument. */
const sq = (text: string) => `'${text.replace(/'/g, `'\\''`)}'`;

/** A string TOML and Python read back unchanged (both take JSON's escapes). */
const quoted = (text: string) => JSON.stringify(text);

/** An entry like `claude-*`: it covers model names and is none itself. */
export const isWildcard = (model: string) => model.endsWith("*");

/** The steps for one client. `origin` has no trailing slash. */
export function connectSnippets(client: Client, origin: string, model: string): Snippet[] {
  const v1 = `${origin}/v1`;
  switch (client) {
    case "claude":
      return [
        {
          target: "shell",
          code: [
            `export ANTHROPIC_BASE_URL=${sq(origin)}`,
            `export ANTHROPIC_AUTH_TOKEN="$EINFACHLLM_API_KEY"`,
            `export ANTHROPIC_MODEL=${sq(model)}`,
            // Background tasks use a second model; without this they ask
            // for one the key may not reach.
            `export ANTHROPIC_DEFAULT_HAIKU_MODEL=${sq(model)}`,
            "claude",
          ].join("\n"),
        },
      ];
    // Claude Code keeps its own Claude login in Authorization, so the
    // gateway key travels in a header of its own; a leftover token or API
    // key in the shell would replace the login.
    case "claudePlan":
      return [
        {
          target: "shell",
          code: [
            "unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY",
            `export ANTHROPIC_BASE_URL=${sq(origin)}`,
            `export ANTHROPIC_CUSTOM_HEADERS="x-einfachllm-api-key: $EINFACHLLM_API_KEY"`,
            // A wildcard serves whatever Claude Code asks for itself.
            ...(isWildcard(model)
              ? []
              : [
                  `export ANTHROPIC_MODEL=${sq(model)}`,
                  `export ANTHROPIC_DEFAULT_HAIKU_MODEL=${sq(model)}`,
                ]),
            "claude",
          ].join("\n"),
        },
      ];
    case "codex":
      return [
        {
          target: "codexConfig",
          code: [
            `model = ${quoted(model)}`,
            `model_provider = "einfachllm"`,
            "",
            "[model_providers.einfachllm]",
            `name = "einfachllm"`,
            `base_url = ${quoted(v1)}`,
            `env_key = "EINFACHLLM_API_KEY"`,
            `wire_api = "responses"`,
          ].join("\n"),
        },
        { target: "shell", code: "codex" },
      ];
    case "gemini":
      return [
        {
          target: "shell",
          code: [
            `export GOOGLE_GEMINI_BASE_URL=${sq(origin)}`,
            `export GEMINI_API_KEY="$EINFACHLLM_API_KEY"`,
            `gemini --model ${sq(model)}`,
          ].join("\n"),
        },
      ];
    case "cursor":
      return [{ target: "cursorSettings", code: `${v1}\n${model}` }];
    case "python":
      return [
        {
          target: "pythonFile",
          code: [
            "import os",
            "from openai import OpenAI",
            "",
            `client = OpenAI(base_url=${quoted(v1)}, api_key=os.environ["EINFACHLLM_API_KEY"])`,
            "reply = client.chat.completions.create(",
            `    model=${quoted(model)},`,
            `    messages=[{"role": "user", "content": "Hello"}],`,
            ")",
            "print(reply.choices[0].message.content)",
          ].join("\n"),
        },
      ];
    case "mcp":
      return [
        {
          target: "shell",
          code:
            `claude mcp add --transport http einfachllm ${sq(`${origin}/mcp`)} \\\n` +
            `  --header "Authorization: Bearer $EINFACHLLM_API_KEY"`,
        },
      ];
  }
}

/** Gemini CLI refuses plain http unless the host is this machine. */
export function needsHttps(client: Client, origin: string): boolean {
  if (client !== "gemini" || !origin.startsWith("http://")) return false;
  return !["localhost", "127.0.0.1", "[::1]"].includes(new URL(origin).hostname);
}

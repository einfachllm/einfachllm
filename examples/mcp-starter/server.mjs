// Minimal MCP server over Streamable HTTP, for trying einfachllm's /mcp
// gateway without bringing a real upstream.
//
// Dependency-free on purpose: one file, node built-ins only. It is an example,
// not part of the gateway — no auth, no persistence, no production hardening.
//
// Protocol: MCP revision 2025-06-18. Stateless: no Mcp-Session-Id is issued,
// which the gateway accepts. GET /mcp answers 405 (the spec-legal "no
// server-initiated stream"), so only request/response is offered.

import { createServer } from "node:http";

const PORT = Number(process.env.PORT ?? 9000);
const PROTOCOL_VERSION = "2025-06-18";
const MAX_BODY = 1 << 20; // 1 MiB: an example server, not a file host.

const TOOLS = [
  {
    name: "echo",
    description: "Return the given text unchanged.",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string", description: "Text to echo back" } },
      required: ["text"],
    },
  },
  {
    name: "add",
    description: "Add two numbers.",
    inputSchema: {
      type: "object",
      properties: {
        a: { type: "number", description: "First addend" },
        b: { type: "number", description: "Second addend" },
      },
      required: ["a", "b"],
    },
  },
  {
    name: "web_search",
    description: "Search the web through DuckDuckGo and return the top results.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Search query" },
        max_results: {
          type: "integer",
          minimum: 1,
          maximum: 10,
          default: 5,
          description: "Number of results to return (1-10, default 5)",
        },
      },
      required: ["query"],
    },
  },
];

const RESOURCES = [
  {
    uri: "starter://readme",
    name: "readme",
    description: "How this example MCP server is wired to the gateway.",
    mimeType: "text/plain",
  },
];

const PROMPTS = [
  {
    name: "summarize",
    description: "Ask the model to summarize a text in one sentence.",
    arguments: [{ name: "text", description: "Text to summarize", required: true }],
  },
];

// DuckDuckGo's no-JS HTML endpoint: no API key, but also no contract. It is
// rate-limited and the markup can change, which is why this stays an example.
const DDG_URL = "https://html.duckduckgo.com/html/";
const DDG_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
const DDG_TIMEOUT_MS = 8000;

const NAMED_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

function decodeEntities(value) {
  return value
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(Number(dec)))
    .replace(/&([a-z]+);/gi, (match, name) => NAMED_ENTITIES[name.toLowerCase()] ?? match);
}

function plainText(html) {
  return decodeEntities(html.replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ").trim();
}

// Result links are redirects: //duckduckgo.com/l/?uddg=<encoded target>.
function realUrl(href) {
  try {
    const url = new URL(href, "https://duckduckgo.com");
    const target = url.searchParams.get("uddg");
    if (/(^|\.)duckduckgo\.com$/i.test(url.hostname) && target) return target;
    return url.toString();
  } catch {
    return href;
  }
}

function resultAnchors(html, className) {
  const re = new RegExp(
    `<a\\b[^>]*class="[^"]*\\b${className}\\b[^"]*"[^>]*>([\\s\\S]*?)</a>`,
    "gi",
  );
  const out = [];
  for (const match of html.matchAll(re)) {
    const href = /\bhref="([^"]*)"/i.exec(match[0])?.[1] ?? "";
    out.push({ href, text: plainText(match[1]) });
  }
  return out;
}

async function webSearch(query, maxResults) {
  const response = await fetch(DDG_URL, {
    method: "POST",
    headers: {
      "user-agent": DDG_UA,
      "content-type": "application/x-www-form-urlencoded",
      accept: "text/html",
    },
    body: new URLSearchParams({ q: query }).toString(),
    signal: AbortSignal.timeout(DDG_TIMEOUT_MS),
  });
  if (!response.ok) throw new Error(`DuckDuckGo answered ${response.status}`);

  const html = await response.text();
  const titles = resultAnchors(html, "result__a");
  const snippets = resultAnchors(html, "result__snippet");
  const results = [];
  for (let i = 0; i < titles.length && results.length < maxResults; i += 1) {
    const url = realUrl(titles[i].href);
    if (!/^https?:\/\//i.test(url)) continue;
    if (/^https?:\/\/duckduckgo\.com\/y\.js/i.test(url)) continue; // sponsored slot
    results.push({ title: titles[i].text, url, snippet: snippets[i]?.text ?? "" });
  }
  if (results.length === 0) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: "DuckDuckGo returned no parsable results (rate limit or changed markup).",
        },
      ],
    };
  }
  const text = results
    .map((r, i) => `${i + 1}. ${r.title}\n   ${r.url}\n   ${r.snippet}`.trimEnd())
    .join("\n\n");
  return { content: [{ type: "text", text }] };
}

function result(msg, value) {
  return { jsonrpc: "2.0", id: msg.id ?? null, result: value };
}

function error(msg, code, message) {
  return { jsonrpc: "2.0", id: msg.id ?? null, error: { code, message } };
}

function text(value) {
  return { content: [{ type: "text", text: value }] };
}

async function callTool(params) {
  const args = params?.arguments ?? {};
  switch (params?.name) {
    case "echo":
      if (typeof args.text !== "string") return error(params, -32602, "echo needs a string 'text'");
      return text(args.text);
    case "add": {
      const a = Number(args.a);
      const b = Number(args.b);
      if (!Number.isFinite(a) || !Number.isFinite(b)) return error(params, -32602, "add needs numeric 'a' and 'b'");
      return text(String(a + b));
    }
    case "web_search": {
      if (typeof args.query !== "string" || args.query.trim() === "") {
        return error(params, -32602, "web_search needs a non-empty string 'query'");
      }
      const requested = Number(args.max_results ?? 5);
      const maxResults = Number.isFinite(requested) ? Math.min(10, Math.max(1, Math.trunc(requested))) : 5;
      try {
        return await webSearch(args.query.trim(), maxResults);
      } catch (err) {
        return {
          isError: true,
          content: [{ type: "text", text: `web_search failed: ${err?.message ?? err}` }],
        };
      }
    }
    default:
      return error(params, -32602, `unknown tool: ${params?.name}`);
  }
}

function readResource(params) {
  if (params?.uri !== "starter://readme") {
    return error(params, -32602, `unknown resource: ${params?.uri}`);
  }
  return {
    contents: [
      {
        uri: "starter://readme",
        mimeType: "text/plain",
        text:
          "This is examples/mcp-starter: a dependency-free MCP server used to\n" +
          "exercise einfachllm's /mcp gateway. Its tools appear here,\n" +
          "prefixed with the server id you registered (e.g. starter__echo).\n",
      },
    ],
  };
}

function getPrompt(params) {
  const name = params?.name;
  const textArg = params?.arguments?.text;
  if (name !== "summarize" || typeof textArg !== "string") {
    return error(params, -32602, "the only prompt is 'summarize' with a string 'text'");
  }
  return {
    description: "Summarize the given text in one sentence.",
    messages: [
      {
        role: "user",
        content: { type: "text", text: `Summarize this in one sentence:\n\n${textArg}` },
      },
    ],
  };
}

async function handle(msg) {
  switch (msg.method) {
    case "initialize":
      return result(msg, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false, subscribe: false },
          prompts: { listChanged: false },
        },
        serverInfo: { name: "mcp-starter", version: "0.1.0" },
        instructions: "Example MCP server for einfachllm's /mcp gateway.",
      });
    case "ping":
      return result(msg, {});
    case "tools/list":
      return result(msg, { tools: TOOLS });
    case "tools/call":
      return { jsonrpc: "2.0", id: msg.id ?? null, result: await callTool(msg.params) };
    case "resources/list":
      return result(msg, { resources: RESOURCES });
    case "resources/read":
      return { jsonrpc: "2.0", id: msg.id ?? null, result: readResource(msg.params) };
    case "prompts/list":
      return result(msg, { prompts: PROMPTS });
    case "prompts/get":
      return { jsonrpc: "2.0", id: msg.id ?? null, result: getPrompt(msg.params) };
    default:
      return error(msg, -32601, `method not found: ${msg.method}`);
  }
}

const server = createServer((req, res) => {
  if (req.method === "GET" && req.url === "/healthz") {
    res.writeHead(200, { "content-type": "text/plain" }).end("ok");
    return;
  }
  if (req.method !== "POST" || req.url !== "/mcp") {
    // 405 is the spec-legal answer for an upstream without a GET stream.
    res.writeHead(405, { allow: "POST" }).end();
    return;
  }

  let body = "";
  let tooLarge = false;
  req.on("data", (chunk) => {
    body += chunk;
    if (body.length > MAX_BODY) {
      tooLarge = true;
      req.destroy();
    }
  });
  req.on("end", async () => {
    if (tooLarge) {
      res.writeHead(413).end();
      return;
    }
    let msg;
    try {
      msg = JSON.parse(body);
    } catch {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }));
      return;
    }
    // Notifications and client-posted responses carry no id; MCP wants 202.
    if (msg.id === undefined || msg.id === null) {
      res.writeHead(202).end();
      return;
    }
    let reply;
    try {
      reply = await handle(msg);
    } catch (err) {
      reply = { jsonrpc: "2.0", id: msg.id, error: { code: -32603, message: `internal error: ${err?.message ?? err}` } };
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(reply));
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`mcp-starter listening on 0.0.0.0:${PORT}`);
});

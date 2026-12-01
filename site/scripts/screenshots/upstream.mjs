// Fake upstream for the site screenshots (run.sh): OpenAI-compatible chat completions
// (stream and non-stream) plus Ollama's /api/tags. Canned answers, real usage.
import http from "node:http";
// Per upstream model, so a side-by-side comparison shows two different answers.
const ANSWERS = [
  [/rate-limiting/i, /zwei Sätzen/i, {
    "mistral-large-latest": "Rate-Limiting begrenzt, wie viele Anfragen ein Client in einem Zeitfenster stellen darf — etwa 600 pro Minute. Überschüssige Anfragen werden mit HTTP 429 abgewiesen, damit der Dienst bei Lastspitzen stabil bleibt und alle Teams fair Kapazität bekommen.",
    gemma3: "Rate-Limiting legt fest, wie oft ein Nutzer oder eine Anwendung pro Zeiteinheit anfragen darf. Wer das Limit überschreitet, muss kurz warten, bevor die nächste Anfrage angenommen wird." }],
  [/rate limiting/i, /two sentences/i, {
    "mistral-large-latest": "Rate limiting caps how many requests a client may send within a time window — say 600 per minute. Requests above the limit are refused with HTTP 429, which keeps the service stable under load spikes and shares capacity fairly across teams.",
    gemma3: "Rate limiting sets how often a user or application may call a service per unit of time. Anyone over the limit has to wait briefly before the next request is accepted." }],
];
function answer(text, model) {
  for (const [a, b, out] of ANSWERS) if (a.test(text) && b.test(text)) return out[model] ?? Object.values(out)[0];
  return /[äöüß]|\b(der|die|das|und|ist)\b/i.test(text)
    ? "Gern. Hier ist eine kurze Zusammenfassung der wichtigsten Punkte aus Ihrer Anfrage."
    : "Sure. Here is a short summary of the key points from your request.";
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
http.createServer(async (req, res) => {
  let body = "";
  for await (const chunk of req) body += chunk;
  if (req.url.startsWith("/api/tags")) { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify({ models: [{ name: "gemma3" }, { name: "llama3.3:70b" }] })); }
  if (req.url.endsWith("/models")) { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify({ object: "list", data: [{ id: "mistral-large-latest", object: "model" }] })); }
  if (!req.url.endsWith("/chat/completions")) { res.statusCode = 404; return res.end("{}"); }
  const j = JSON.parse(body || "{}");
  const last = [...(j.messages || [])].reverse().find((m) => m.role === "user");
  const prompt = typeof last?.content === "string" ? last.content : JSON.stringify(last?.content ?? "");
  const text = answer(prompt, j.model);
  // Demo traffic stands in for real work (documents in context, long answers):
  // report realistic sizes unless the prompt is a short playground question.
  const bulk = /\[bulk\]/.test(prompt);
  const prompt_tokens = bulk ? 6000 + Math.round(Math.random() * 16000) : Math.max(8, Math.round(JSON.stringify(j.messages || []).length / 4));
  const completion_tokens = bulk ? 400 + Math.round(Math.random() * 1000) : Math.round(text.length / 4);
  const usage = { prompt_tokens, completion_tokens, total_tokens: prompt_tokens + completion_tokens };
  const id = "chatcmpl-demo" + Date.now(), created = Math.floor(Date.now() / 1000), model = j.model;
  // Each model answers at its own pace, as a real fleet does.
  const pace = { "mistral-large-latest": 520, "mistral-small-latest": 260, gemma3: 160, "llama3.3:70b": 640 }[model] ?? 200;
  await sleep(pace * (0.75 + Math.random() * 0.5));
  if (j.stream) {
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    const words = text.split(/(?<= )/);
    for (const w of words) {
      res.write(`data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: { content: w }, finish_reason: null }] })}\n\n`);
      await sleep(12);
    }
    res.write(`data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta: {}, finish_reason: "stop" }], usage })}\n\n`);
    res.end("data: [DONE]\n\n");
  } else {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ id, object: "chat.completion", created, model, choices: [{ index: 0, message: { role: "assistant", content: text }, finish_reason: "stop" }], usage }));
  }
}).listen(Number(process.env.UPSTREAM_PORT ?? 18080), "127.0.0.1", () => console.log("upstream ready"));

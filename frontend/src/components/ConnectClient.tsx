import { useEffect, useState } from "react";
import { CLIENTS, connectSnippets, isWildcard, needsHttps, type Client, type Snippet } from "../lib/connect";
import { useT } from "../lib/i18n";
import { CopyButton, Field, Input, Seg, Select } from "./ui";

/** How to point a client at this gateway with one key.
 *
 * `secret` is the key just created: it is used only to ask the gateway which
 * models it reaches (the same list the client will see) and never enters a
 * snippet. Without it, `models` is the key's own allowlist. */
export function ConnectClient({ secret, models = [] }: { secret?: string; models?: string[] }) {
  const t = useT();
  const [client, setClient] = useState<Client>("claude");
  const [reachable, setReachable] = useState<string[]>([]);
  const [chosen, setChosen] = useState("");

  useEffect(() => {
    if (!secret) return;
    const controller = new AbortController();
    setReachable([]);
    setChosen("");
    fetch("/v1/models", {
      headers: { Authorization: `Bearer ${secret}` },
      signal: controller.signal,
    })
      .then((resp) => (resp.ok ? resp.json() : { data: [] }))
      .then((body: { data?: { id?: unknown }[] }) =>
        setReachable(
          (body.data ?? []).map((m) => m.id).filter((id): id is string => typeof id === "string"),
        ),
      )
      // No list, no suggestions: the model field takes any name.
      .catch(() => undefined);
    return () => controller.abort();
  }, [secret]);

  const options = (secret ? reachable : models).filter(
    (id) => client === "claudePlan" || !isWildcard(id),
  );
  const model = (options.length === 0 || options.includes(chosen) ? chosen : options[0]) || "";
  const origin = window.location.origin;
  const labels: Record<Client, string> = {
    claude: "Claude Code",
    claudePlan: t("connect.claudePlan"),
    codex: "Codex",
    gemini: "Gemini CLI",
    cursor: "Cursor",
    python: "Python",
    mcp: "MCP",
  };
  const targets: Record<Snippet["target"], string> = {
    shell: t("connect.shell"),
    codexConfig: t("connect.codexConfig"),
    cursorSettings: t("connect.cursorSettings"),
    pythonFile: t("connect.pythonFile"),
  };

  return (
    <section aria-label={t("connect.title")} className="space-y-3">
      <h3 className="text-sm font-semibold">{t("connect.title")}</h3>
      <div className="flex flex-wrap items-end gap-3">
        <Seg
          label={t("connect.client")}
          options={CLIENTS.map((id) => ({ id, label: labels[id] }))}
          value={client}
          onChange={setClient}
        />
        {client !== "mcp" && (
          <Field label={t("connect.model")}>
            {options.length > 0 ? (
              <Select value={model} onChange={(e) => setChosen(e.target.value)}>
                {options.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </Select>
            ) : (
              <Input value={chosen} onChange={(e) => setChosen(e.target.value)} />
            )}
          </Field>
        )}
      </div>
      <p className="text-xs text-ink-60">{t("connect.keyHint")}</p>
      {connectSnippets(client, origin, model || t("connect.modelPlaceholder")).map((snippet) => (
        <div key={snippet.target} className="overflow-hidden rounded-md border border-line bg-white">
          <div className="flex items-center justify-between gap-3 bg-hover px-3 py-1 text-xs text-ink-65">
            <span>{targets[snippet.target]}</span>
            <CopyButton text={snippet.code} label={t("connect.copy")} />
          </div>
          <pre className="overflow-x-auto p-3 text-xs">{snippet.code}</pre>
        </div>
      ))}
      {client === "claudePlan" && (
        <p className="text-xs text-ink-60">{t("connect.claudePlanHint")}</p>
      )}
      {client === "cursor" && <p className="text-xs text-ink-60">{t("connect.cursorHint")}</p>}
      {needsHttps(client, origin) && (
        <p className="text-xs text-amber-700">{t("connect.httpsHint")}</p>
      )}
    </section>
  );
}

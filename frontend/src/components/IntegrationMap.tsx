import { useLayoutEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { integrations, type Integration, type Side } from "../lib/integrations";
import { useT } from "../lib/i18n";
import type { MessageKey } from "../locales/en";

// einfachllm in the middle, everything it is wired to around it: who comes in
// (left), where requests go (right), who watches (top), what it runs on and
// reports to (bottom). A node is lit when the active config document
// configures it — not because it answered; the document carries no health.
// Each node links to the page that edits or shows it. Same visual language as
// the sign-in backdrop: square = comes in, circle = goes out, diamond = agent,
// moving dots on a live wire; reduced motion keeps the wires still.

const TARGET: Record<string, string> = {
  providers: "/providers",
  mcp: "/mcp",
  guardrails: "/governance",
  presidio: "/governance",
  lakera: "/governance",
  nemo: "/governance",
};

const SIDES: { side: Side; title: MessageKey }[] = [
  { side: "watch", title: "settings.map.watch" },
  { side: "in", title: "settings.map.in" },
  { side: "out", title: "settings.map.out" },
  { side: "ops", title: "settings.map.ops" },
];

/** Nodes named by what they do rather than by a product: translated. */
const LABEL: Record<string, MessageKey> = {
  providers: "settings.map.node.providers",
  workload: "settings.map.node.workload",
  delegation: "settings.map.node.delegation",
  s3: "settings.map.node.s3",
  archive: "settings.map.node.archive",
  webhook: "settings.map.node.webhook",
  email: "settings.map.node.email",
};

type Wire = { id: string; d: string; on: boolean };

function Shape({ node }: { node: Integration }) {
  const cls = node.on ? "fill-accent stroke-accent" : "fill-transparent stroke-slate-400";
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" className="shrink-0">
      {node.side === "in" ? (
        <rect x="1.5" y="1.5" width="7" height="7" className={cls} strokeWidth="1.5" />
      ) : node.id === "a2a" ? (
        <path d="M5 1 9 5 5 9 1 5Z" className={cls} strokeWidth="1.5" />
      ) : (
        <circle cx="5" cy="5" r="3.6" className={cls} strokeWidth="1.5" />
      )}
    </svg>
  );
}

function Node({ node, register }: { node: Integration; register: (id: string, el: HTMLElement | null) => void }) {
  const t = useT();
  const status = node.via
    ? t("settings.map.via", { via: "Prometheus" })
    : node.on
      ? (node.detail ?? t("settings.map.on"))
      : t("settings.map.off");
  const body = (
    <>
      <Shape node={node} />
      <span className="min-w-0">
        <span className={"block truncate text-xs font-medium " + (node.on ? "text-slate-900" : "text-slate-500")}>
          {LABEL[node.id] ? t(LABEL[node.id]) : node.name}
        </span>
        <span className={"block truncate font-mono text-[10.5px] " + (node.on ? "text-accent" : "text-slate-400")}>
          {status}
        </span>
      </span>
    </>
  );
  const cls =
    "relative z-10 flex min-w-0 items-center gap-2 rounded-sm border bg-white px-2.5 py-1.5 transition " +
    (node.on ? "border-line hover:border-accent" : "border-dashed border-line hover:border-line-strong") +
    (node.via ? " opacity-80" : "");
  const to = node.via ? null : (TARGET[node.id] ?? "/config");
  return to ? (
    <Link
      to={to}
      ref={(el) => register(node.id, el)}
      data-integration={node.id}
      data-on={node.on}
      className={cls}
    >
      {body}
    </Link>
  ) : (
    <div ref={(el) => register(node.id, el)} data-integration={node.id} data-on={node.on} className={cls}>
      {body}
    </div>
  );
}

export function IntegrationMap({ doc }: { doc: unknown }) {
  const t = useT();
  const nodes = integrations(doc);
  const bySide = (side: Side) => nodes.filter((n) => n.side === side);
  const lit = nodes.filter((n) => n.on && !n.via).length;
  const total = nodes.filter((n) => !n.via).length;

  const frame = useRef<HTMLDivElement>(null);
  const hub = useRef<HTMLDivElement>(null);
  const inCol = useRef<HTMLDivElement>(null);
  const outCol = useRef<HTMLDivElement>(null);
  const els = useRef(new Map<string, HTMLElement>());
  const register = (id: string, el: HTMLElement | null) => {
    if (el) els.current.set(id, el);
    else els.current.delete(id);
  };
  const [wires, setWires] = useState<Wire[]>([]);
  const [motion, setMotion] = useState(true);
  const key = nodes.map((n) => `${n.id}:${n.on}`).join(",");

  useLayoutEffect(() => {
    setMotion(!window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const measure = () => {
      const f = frame.current?.getBoundingClientRect();
      const h = hub.current?.getBoundingClientRect();
      if (!f || !h || f.width < 720) {
        setWires([]);
        return;
      }
      const rel = (r: DOMRect) => ({
        l: r.left - f.left,
        r: r.right - f.left,
        t: r.top - f.top,
        b: r.bottom - f.top,
        cx: r.left - f.left + r.width / 2,
        cy: r.top - f.top + r.height / 2,
      });
      const H = rel(h);
      // Top and bottom wires turn sideways in the free band between the side
      // columns and their row, never across a column's nodes.
      const cols = [inCol.current, outCol.current].flatMap((c) => (c ? [rel(c.getBoundingClientRect())] : []));
      const colTop = Math.min(H.t, ...cols.map((c) => c.t));
      const colBottom = Math.max(H.b, ...cols.map((c) => c.b));
      const next: Wire[] = [];
      for (const n of nodes) {
        const el = els.current.get(n.id);
        if (!el) continue;
        const N = rel(el.getBoundingClientRect());
        let d: string;
        if (n.via) {
          const from = els.current.get(n.via);
          if (!from) continue;
          const F = rel(from.getBoundingClientRect());
          d = `M${F.r} ${F.cy} L${N.l} ${N.cy}`;
        } else if (n.side === "in") {
          // Drawn from the node to the hub, so the dots travel inward.
          const x0 = N.r, y0 = N.cy, x1 = H.l, y1 = H.cy + (N.cy - H.cy) * 0.25, mx = (x0 + x1) / 2;
          d = `M${x0} ${y0} C${mx} ${y0} ${mx} ${y1} ${x1} ${y1}`;
        } else if (n.side === "out") {
          const x0 = H.r, y0 = H.cy + (N.cy - H.cy) * 0.25, x1 = N.l, y1 = N.cy, mx = (x0 + x1) / 2;
          d = `M${x0} ${y0} C${mx} ${y0} ${mx} ${y1} ${x1} ${y1}`;
        } else if (n.side === "watch") {
          const x0 = H.cx + (N.cx - H.cx) * 0.25, y0 = H.t, x1 = N.cx, y1 = N.b, my = (colTop + y1) / 2;
          d = `M${x0} ${y0} C${x0} ${my} ${x1} ${my} ${x1} ${y1}`;
        } else {
          const x0 = H.cx + (N.cx - H.cx) * 0.25, y0 = H.b, x1 = N.cx, y1 = N.t, my = (colBottom + y1) / 2;
          d = `M${x0} ${y0} C${x0} ${my} ${x1} ${my} ${x1} ${y1}`;
        }
        next.push({ id: n.id, d, on: n.on });
      }
      setWires(next);
    };
    measure();
    const ro = new ResizeObserver(measure);
    if (frame.current) ro.observe(frame.current);
    return () => ro.disconnect();
    // The node set is derived from `doc`; `key` changes exactly when it does.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  // One line on a wide screen (equal columns), wrapping on a narrow one.
  const row = (side: Side) => (
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 md:auto-cols-fr md:grid-flow-col md:grid-cols-none">
      {bySide(side).map((n) => (
        <Node key={n.id} node={n} register={register} />
      ))}
    </div>
  );
  const column = (side: Side) => (
    <div ref={side === "in" ? inCol : outCol} className="flex flex-col gap-2">
      {bySide(side).map((n) => (
        <Node key={n.id} node={n} register={register} />
      ))}
    </div>
  );
  const heading = (side: Side) => (
    <h3 className="mb-2 text-[10.5px] font-semibold tracking-wider text-slate-500 uppercase">
      {t(SIDES.find((s) => s.side === side)!.title)}
    </h3>
  );

  return (
    <section aria-labelledby="integration-map-title" data-testid="integration-map">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h2 id="integration-map-title" className="text-sm font-semibold">
            {t("settings.map.title")}
          </h2>
          <p className="text-xs text-slate-500">{t("settings.map.intro")}</p>
        </div>
        <p className="font-mono text-xs text-slate-500">{t("settings.map.count", { lit, total })}</p>
      </div>

      <div ref={frame} className="relative">
        <svg aria-hidden="true" className="pointer-events-none absolute inset-0 hidden h-full w-full overflow-visible md:block">
          {wires.map((w) => (
            <g key={w.id}>
              <path
                id={`wire-${w.id}`}
                d={w.d}
                fill="none"
                className={w.on ? "stroke-accent" : "stroke-slate-300"}
                strokeOpacity={w.on ? 0.55 : 1}
                strokeWidth={w.on ? 1.25 : 1}
                strokeDasharray={w.on ? undefined : "3 4"}
              />
              {w.on && motion && (
                <circle r="2.4" className="fill-accent">
                  <animateMotion
                    dur={`${2.2 + (w.id.length % 5) * 0.35}s`}
                    begin={`${(w.id.charCodeAt(0) % 7) * 0.3}s`}
                    repeatCount="indefinite"
                  >
                    <mpath href={`#wire-${w.id}`} />
                  </animateMotion>
                </circle>
              )}
            </g>
          ))}
        </svg>

        <div className="grid gap-6 md:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)_minmax(0,1fr)] md:gap-x-16 md:gap-y-12">
          <div className="md:col-span-3">
            {heading("watch")}
            {row("watch")}
          </div>

          <div className="md:self-center">
            {heading("in")}
            {column("in")}
          </div>

          <div className="flex items-center justify-center">
            <div
              ref={hub}
              className="relative z-10 w-full max-w-60 rounded-md border border-accent bg-white px-5 py-4 text-center shadow-[0_18px_40px_-24px_rgb(0_0_0/0.35)]"
            >
              <div className="font-display text-[22px] font-semibold tracking-tight">
                einfach<span className="text-accent">llm</span>
              </div>
              <div className="mt-0.5 font-mono text-[10.5px] tracking-wider text-slate-500 uppercase">
                {t("settings.map.hub")}
              </div>
            </div>
          </div>

          <div className="md:self-center">
            {heading("out")}
            {column("out")}
          </div>

          <div className="md:col-span-3">
            {heading("ops")}
            {row("ops")}
          </div>
        </div>
      </div>

      <p className="mt-4 text-xs text-slate-500">{t("settings.map.legend")}</p>
    </section>
  );
}

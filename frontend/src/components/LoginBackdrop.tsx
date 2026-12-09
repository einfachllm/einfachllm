import { useEffect, useRef, type RefObject } from "react";
import { useT } from "../lib/i18n";

// The sign-in page's backdrop: what the gateway does, drawn behind the form.
// Requests leave clients on the left and pass two gates, in the order the
// gateway admits them (proxy.rs, mcp.rs). The access gate before the gateway —
// the sign-in card itself — decides from who asks and what they ask for,
// never the content: model or MCP tool allowlist, the open regions, rate limits,
// budgets; a refusal goes straight back to the client. The guardrail gate
// behind it, before the outside world, inspects content: PII is masked, an
// injection is stopped. What passes reaches an open-weights model, an MCP
// server or an A2A agent chain; the route to a closed region stays dashed
// and unused.
// Every request is answered on the return lane (the lower arc of each wire),
// and the answer coming in from outside crosses the guardrail gate before the
// gateway hands it to the client: an agent's A2A result and an MCP tool
// result are inspected (sometimes masked, now and then stopped), a model's
// tool call is held until it is complete and inspected, plain model text
// streams through unbuffered (response_guard.rs: assistant text is never
// inspected). Shapes carry the meaning: square = client, circle = model,
// diamond = agent or agent result, hexagon = MCP server or tool result,
// triangle = tool call, token train = streamed text, hollow = masked,
// magenta dot = refusal, magenta X = stopped.
//
// Purely decorative and illustrative: the names are fixed examples, never this
// deployment's configuration — an unauthenticated page must not reveal what it
// serves (the opt-in catalog view does that, and skips this backdrop).
// Colours are read from the live theme variables, so every data-theme scheme
// retints it; reduced motion draws one still frame; a hidden tab stops it.

const SOURCES: [string, string][] = [
  ["chat-app", "app"],
  ["ide-plugin", "app"],
  ["rag-pipeline", "app"],
  ["agent: planner", "A2A"],
  ["n8n-workflow", "app"],
];

type Target = { name: string; kind: "model" | "agent" | "mcp"; eu: boolean };
const TARGETS: Target[] = [
  { name: "deepseek-v3", kind: "model", eu: true },
  { name: "qwen3-235b", kind: "model", eu: true },
  { name: "llama-4-maverick", kind: "model", eu: true },
  { name: "gpt-oss-120b", kind: "model", eu: true },
  { name: "mistral-small-3", kind: "model", eu: true },
  { name: "mcp: github", kind: "mcp", eu: true },
  { name: "mcp: postgres", kind: "mcp", eu: true },
  { name: "agent: research", kind: "agent", eu: true },
  { name: "agent: writer", kind: "agent", eu: true },
  { name: "us-only-model", kind: "model", eu: false },
];

type Pt = [number, number];
type Node = { name: string; sub: string; x: number; y: number };
type Dst = Target & { x: number; y: number };
type Packet = {
  s: Node;
  d: Dst;
  leg: 0 | 1 | 2;
  t: number;
  v: number;
  guard: "pass" | "mask" | "block";
  /** Through the access gate (allowlist, region, rate limit, budget). */
  admitted: boolean;
  checked: boolean;
  masked: boolean;
  chain: boolean;
  dead: number | null;
  done: boolean;
};
/** An answer on its way back: from the target to the card (leg 0), then from the card to the client (leg 1); t runs 0 → 1 in the travel direction. */
type Reply = {
  s: Node;
  d: Dst | null;
  leg: 0 | 1;
  t: number;
  v: number;
  /** text streams through; a model's tool call and an agent/MCP result are inspected at the gate; err is a refusal. */
  kind: "text" | "tool" | "result" | "err";
  checked: boolean;
  masked: boolean;
  hold: number;
};
/** A verdict mark; an empty text draws the ring alone (a quiet "inspected, passed"). */
type Flash = { x: number; y: number; text: string; bad: boolean; life: number };

const LABEL_MIN_WIDTH = 720; // below this the labels would sit under the card

const LANE = 9; // how far the return lane bows away from the request wire

/** Smooth horizontal S-curve from a to b. */
function bez(a: Pt, b: Pt, t: number): Pt {
  const mx = (a[0] + b[0]) / 2;
  const u = 1 - t;
  return [
    u * u * u * a[0] + 3 * u * u * t * mx + 3 * u * t * t * mx + t * t * t * b[0],
    u * u * u * a[1] + 3 * u * u * t * a[1] + 3 * u * t * t * b[1] + t * t * t * b[1],
  ];
}

export function LoginBackdrop({ anchor }: { anchor: RefObject<HTMLElement | null> }) {
  const t = useT();
  const canvasRef = useRef<HTMLCanvasElement>(null);
  // Strings live in a ref so a language switch retexts without a restart.
  const strings = {
    gate: t("login.backdrop.guardrails"),
    access: t("login.backdrop.access"),
    checks: [
      t("login.backdrop.check.allowlist"),
      t("login.backdrop.check.region"),
      t("login.backdrop.check.rate"),
      t("login.backdrop.check.budget"),
    ],
    modelDenied: t("login.backdrop.modelDenied"),
    toolDenied: t("login.backdrop.toolDenied"),
    rateLimited: t("login.backdrop.rateLimited"),
    budgetExhausted: t("login.backdrop.budgetExhausted"),
    toolResultBlocked: t("login.backdrop.toolResultBlocked"),
    mcpSub: t("login.backdrop.mcpSub"),
    guards: [
      t("login.backdrop.guard.pii"),
      t("login.backdrop.guard.injection"),
      t("login.backdrop.guard.secrets"),
      t("login.backdrop.guard.topics"),
    ],
    masked: t("login.backdrop.masked"),
    blocked: t("login.backdrop.blocked"),
    nonEu: t("login.backdrop.nonEu"),
    openWeights: t("login.backdrop.openWeights"),
    nonEuSub: t("login.backdrop.nonEuSub"),
    resultMasked: t("login.backdrop.resultMasked"),
    resultBlocked: t("login.backdrop.resultBlocked"),
    toolBlocked: t("login.backdrop.toolBlocked"),
  };
  const text = useRef(strings);
  text.current = strings;

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    // Theme colours, re-read when the scheme changes (data-theme on <html>).
    const color = { accent: "", accent2: "", line: "", muted: "", ink: "", bg: "", mono: "" };
    const readColors = () => {
      const cs = getComputedStyle(document.documentElement);
      const v = (name: string) => cs.getPropertyValue(name).trim();
      color.accent = v("--color-accent");
      color.accent2 = v("--color-accent2");
      color.line = v("--color-slate-300");
      color.muted = v("--color-slate-500");
      color.ink = v("--color-slate-900");
      color.bg = v("--color-slate-50");
      color.mono = v("--font-mono") || "monospace";
    };
    readColors();

    let W = 0;
    let H = 0;
    let cardLeft = 0;
    let cardRight = 0;
    let cardMid = 0;
    let src: Node[] = [];
    let dst: Dst[] = [];
    let packets: Packet[] = [];
    let replies: Reply[] = [];
    let flashes: Flash[] = [];

    const layout = () => {
      const box = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      W = box.width;
      H = box.height;
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const card = anchor.current?.getBoundingClientRect();
      cardLeft = card ? card.left - box.left - 6 : W / 2 - 200;
      cardRight = card ? card.right - box.left + 6 : W / 2 + 200;
      cardMid = card ? card.top - box.top + card.height / 2 : H / 2;
      const sy = (i: number, n: number) => H * (0.16 + (0.68 * i) / (n - 1));
      const ty = (i: number, n: number) => H * (0.08 + (0.84 * i) / (n - 1));
      src = SOURCES.map(([name, sub], i) => ({ name, sub, x: Math.max(16, W * 0.05), y: sy(i, SOURCES.length) }));
      dst = TARGETS.map((target, i) => ({
        ...target,
        x: W * (target.kind === "agent" ? 0.88 : 0.95),
        y: ty(i, TARGETS.length),
      }));
      // Packets hold node objects; a relayout replaces them, so start afresh.
      packets = [];
      replies = [];
      flashes = [];
      if (reduce) seedStill();
      draw();
    };

    // The access gate stands before the gateway: allowlist, region, limits and
    // budget are the admission checks, decided before anything is inspected.
    const accessX = () => cardLeft - Math.min(110, Math.max(40, (cardLeft - 16) * 0.35));
    // The guardrail gate stands behind the gateway, before the outside world:
    // after admission, before the upstream call, and again on the answer
    // before the client gets it.
    const gateX = () => {
      const room = Math.min(...dst.map((d) => d.x)) - 130 - cardRight;
      return cardRight + Math.min(110, Math.max(40, room * 0.4));
    };
    const inPt = (s: Node): Pt => [cardLeft, cardMid + (s.y - cardMid) * 0.18];
    const outPt = (d: Dst): Pt => [cardRight, cardMid + (d.y - cardMid) * 0.18];
    const labels = () => W >= LABEL_MIN_WIDTH;

    const spawn = (): Packet => {
      const s = src[Math.floor(Math.random() * src.length)];
      const allowed = dst.filter((d) => d.eu);
      const d = Math.random() < 0.12 ? dst[dst.length - 1] : allowed[Math.floor(Math.random() * allowed.length)];
      const roll = Math.random();
      const p: Packet = {
        s,
        d,
        leg: 0,
        t: 0,
        v: 0.006 + Math.random() * 0.004,
        guard: roll < 0.08 ? "block" : roll < 0.24 ? "mask" : "pass",
        admitted: false,
        checked: false,
        masked: false,
        chain: d.name === "agent: research" && Math.random() < 0.7,
        dead: null,
        done: false,
      };
      packets.push(p);
      return p;
    };

    // Reduced motion: a still frame with requests spread along both legs.
    const seedStill = () => {
      for (let i = 0; i < 12; i++) {
        const p = spawn();
        p.d = dst[i % (dst.length - 1)];
        p.admitted = true;
        p.leg = (i % 2) as 0 | 1;
        p.t = 0.3 + (i % 5) * 0.12;
        p.checked = true;
        p.guard = "pass";
        p.masked = i % 4 === 0;
      }
      for (let i = 0; i < 8; i++) {
        const d = dst[(i * 3) % (dst.length - 1)];
        const kind = d.kind !== "model" ? "result" : i % 3 === 0 ? "tool" : "text";
        replies.push({ s: src[(i + 2) % src.length], d, leg: (i % 2) as 0 | 1, t: 0.25 + (i % 4) * 0.17, v: 0, kind, checked: true, masked: i === 5, hold: 0 });
      }
    };

    // The return lane: the same curve, bowed below it and meeting it at both ends.
    const lane = (a: Pt, b: Pt, t: number): Pt => {
      const [x, y] = bez(a, b, t);
      return [x, y + Math.sin(Math.PI * t) * LANE];
    };
    const replyPt = (r: Reply, t: number): Pt =>
      r.leg === 0 && r.d ? lane(outPt(r.d), [r.d.x, r.d.y], 1 - t) : lane([r.s.x, r.s.y], inPt(r.s), 1 - t);

    /** The gateway's refusal: from the gate back through the card (d set), or from the card itself (d null). */
    const refusal = (s: Node, d: Dst | null, t: number, v: number): Reply => ({ s, d, leg: d ? 0 : 1, t, v: v * 1.4, kind: "err", checked: true, masked: false, hold: 0 });

    const path = (a: Pt, b: Pt, back = false) => {
      ctx.beginPath();
      for (let k = 0; k <= 40; k++) {
        const [x, y] = back ? lane(a, b, k / 40) : bez(a, b, k / 40);
        if (k === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
    };

    const label = (x: number, y: number, main: string, sub: string, align: CanvasTextAlign, mainColor: string, subColor: string, a = 0.75) => {
      if (!labels()) return;
      ctx.textAlign = align;
      // A ground under the text so the wires never run through it.
      const w = Math.max(ctx.measureText(main).width, ctx.measureText(sub).width) + 6;
      ctx.globalAlpha = 0.85;
      ctx.fillStyle = color.bg;
      ctx.fillRect(align === "right" ? x - w + 3 : x - 3, y - 12, w, 25);
      ctx.globalAlpha = a;
      ctx.fillStyle = mainColor;
      ctx.fillText(main, x, y - 3);
      ctx.globalAlpha = a * 0.8;
      ctx.fillStyle = subColor;
      ctx.fillText(sub, x, y + 9);
      ctx.globalAlpha = 1;
    };

    const advance = () => {
      const gx = gateX();
      const ax = accessX();
      const str = text.current;
      for (const p of packets) {
        if (p.dead != null) {
          p.dead++;
          continue;
        }
        if (p.leg === 0) {
          p.t = Math.min(1, p.t + p.v);
          const [x, y] = bez([p.s.x, p.s.y], inPt(p.s), p.t);
          if (!p.admitted && x >= ax) {
            // Admission, in the gateway's order: allowlist, region, rate limit, budget.
            p.admitted = true;
            const roll = Math.random();
            const why =
              roll < (p.d.kind === "mcp" ? 0.15 : 0.05)
                ? p.d.kind === "mcp"
                  ? str.toolDenied
                  : str.modelDenied
                : !p.d.eu
                  ? str.nonEu
                  : Math.random() < 0.07
                    ? str.rateLimited
                    : Math.random() < 0.05
                      ? str.budgetExhausted
                      : null;
            if (why) {
              p.dead = 0;
              flashes.push({ x: ax, y, text: why, bad: true, life: 70 });
              replies.push(refusal(p.s, null, 1 - p.t, p.v));
              continue;
            }
          }
          if (p.t >= 1) {
            p.leg = 1;
            p.t = 0;
          }
        } else if (p.leg === 1) {
          p.t = Math.min(1, p.t + p.v * 1.2);
          const [x, y] = bez(outPt(p.d), [p.d.x, p.d.y], p.t);
          if (!p.checked && x >= gx) {
            p.checked = true;
            if (p.guard === "block") {
              p.dead = 0;
              flashes.push({ x: gx, y, text: str.blocked, bad: true, life: 70 });
              replies.push(refusal(p.s, p.d, 1 - p.t, p.v));
            } else if (p.guard === "mask") {
              p.masked = true;
              flashes.push({ x: gx, y, text: str.masked, bad: false, life: 55 });
            }
          } else if (p.t >= 1) {
            if (p.chain) {
              p.leg = 2;
              p.t = 0;
            } else p.done = true;
          }
        } else {
          p.t = Math.min(1, p.t + 0.03);
          if (p.t >= 1) p.done = true;
        }
        // Served: the target answers; after an A2A hop, the agent at the end of the chain.
        if (p.done) {
          const from = p.leg === 2 ? dst.find((d) => d.name === "agent: writer")! : p.d;
          const kind = from.kind !== "model" ? "result" : Math.random() < 0.3 ? "tool" : "text";
          replies.push({ s: p.s, d: from, leg: 0, t: 0, v: 0.005 + Math.random() * 0.003, kind, checked: false, masked: false, hold: 0 });
        }
      }
      packets = packets.filter((p) => !p.done && (p.dead == null || p.dead < 2));
      for (const r of replies) {
        if (r.hold > 0) {
          // A tool call waits at the gate until it is complete and inspected.
          if (--r.hold === 0) {
            const [x, y] = replyPt(r, r.t);
            if (Math.random() < 0.2) {
              flashes.push({ x, y, text: str.toolBlocked, bad: true, life: 70 });
              Object.assign(r, { kind: "err", v: r.v * 1.4 });
            } else flashes.push({ x, y, text: "", bad: false, life: 30 });
          }
          continue;
        }
        r.t = Math.min(1, r.t + r.v);
        if (r.leg === 0 && !r.checked && (r.kind === "tool" || r.kind === "result") && replyPt(r, r.t)[0] <= gx) {
          r.checked = true;
          const [x, y] = replyPt(r, r.t);
          if (r.kind === "tool") r.hold = 22;
          else {
            const roll = Math.random();
            if (roll < 0.1) {
              flashes.push({ x, y, text: r.d?.kind === "mcp" ? str.toolResultBlocked : str.resultBlocked, bad: true, life: 70 });
              Object.assign(r, { kind: "err", v: r.v * 1.4 });
            } else if (roll < 0.35) {
              r.masked = true;
              flashes.push({ x, y, text: str.resultMasked, bad: false, life: 55 });
            } else flashes.push({ x, y, text: "", bad: false, life: 30 });
          }
        }
        if (r.t >= 1 && r.leg === 0) {
          r.leg = 1;
          r.t = 0;
        } else if (r.t >= 1) r.t = 2; // arrived
      }
      replies = replies.filter((r) => r.t <= 1);
    };

    /** A dashed gate with its title and the checks it runs; labels never slide under the card. */
    const gate = (x: number, title: string, checks: string[], side: "left" | "right") => {
      ctx.strokeStyle = color.accent;
      ctx.globalAlpha = 0.55;
      ctx.lineWidth = 2;
      ctx.setLineDash([6, 4]);
      ctx.beginPath();
      ctx.moveTo(x, H * 0.1);
      ctx.lineTo(x, H * 0.9);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.lineWidth = 1;
      if (!labels()) return;
      ctx.textAlign = "center";
      ctx.globalAlpha = 0.9;
      ctx.fillStyle = color.accent;
      ctx.fillText(title.toUpperCase(), x, H * 0.1 - 10);
      checks.forEach((g, i) => {
        const y = H * (0.22 + i * 0.19);
        const w = ctx.measureText(g).width + 12;
        const cx = side === "left" ? Math.min(x, cardLeft - w / 2 - 2) : Math.max(x, cardRight + w / 2 + 2);
        ctx.globalAlpha = 0.9;
        ctx.fillStyle = color.bg;
        ctx.fillRect(cx - w / 2, y - 9, w, 14);
        ctx.globalAlpha = 0.8;
        ctx.fillStyle = color.muted;
        ctx.fillText(g, cx, y + 1);
      });
    };

    /** The outline of a node or an answer: diamond (agent), hexagon (MCP), circle otherwise. */
    const shape = (kind: Target["kind"], x: number, y: number, r: number) => {
      ctx.beginPath();
      if (kind === "agent") {
        ctx.moveTo(x, y - r);
        ctx.lineTo(x + r, y);
        ctx.lineTo(x, y + r);
        ctx.lineTo(x - r, y);
      } else if (kind === "mcp") {
        for (let k = 0; k < 6; k++) {
          const a = Math.PI / 6 + (k * Math.PI) / 3;
          if (k === 0) ctx.moveTo(x + r * Math.cos(a), y + r * Math.sin(a));
          else ctx.lineTo(x + r * Math.cos(a), y + r * Math.sin(a));
        }
      } else {
        ctx.arc(x, y, r * 0.65, 0, Math.PI * 2);
      }
      ctx.closePath();
    };

    const draw = () => {
      if (!W || !H) return;
      const str = text.current;
      const gx = gateX();
      ctx.clearRect(0, 0, W, H);
      ctx.lineWidth = 1;
      ctx.font = `10px ${color.mono}`;

      // Dot grid.
      ctx.fillStyle = color.line;
      ctx.globalAlpha = 0.5;
      for (let x = 12; x < W; x += 24) for (let y = 12; y < H; y += 24) ctx.fillRect(x, y, 1, 1);

      // Wires.
      ctx.strokeStyle = color.accent;
      ctx.globalAlpha = 0.2;
      for (const s of src) path([s.x, s.y], inPt(s));
      for (const d of dst.filter((n) => n.eu)) path(outPt(d), [d.x, d.y]);
      // Return lanes, fainter and dashed: answers flow back the same way.
      ctx.globalAlpha = 0.24;
      ctx.setLineDash([2, 3]);
      for (const s of src) path([s.x, s.y], inPt(s), true);
      for (const d of dst.filter((n) => n.eu)) path(outPt(d), [d.x, d.y], true);
      ctx.setLineDash([]);
      ctx.strokeStyle = color.accent2;
      ctx.globalAlpha = 0.35;
      ctx.setLineDash([3, 4]);
      for (const d of dst.filter((n) => !n.eu)) path(outPt(d), [d.x, d.y]);
      ctx.setLineDash([]);

      // The A2A hop: research hands over to writer.
      const research = dst.find((d) => d.name === "agent: research")!;
      const writer = dst.find((d) => d.name === "agent: writer")!;
      ctx.strokeStyle = color.accent;
      ctx.globalAlpha = 0.5;
      ctx.beginPath();
      ctx.moveTo(research.x, research.y + 5);
      ctx.lineTo(writer.x, writer.y - 5);
      ctx.stroke();

      // The two gates: access before the gateway, guardrails behind it.
      gate(accessX(), str.access, str.checks, "left");
      gate(gx, str.gate, str.guards, "right");

      // Nodes.
      ctx.globalAlpha = 1;
      for (const s of src) {
        ctx.fillStyle = color.accent;
        ctx.fillRect(s.x - 3, s.y - 3, 6, 6);
        label(s.x + 10, s.y, s.name, s.sub, "left", color.ink, color.muted);
      }
      for (const d of dst) {
        ctx.globalAlpha = 1;
        ctx.fillStyle = d.eu ? color.accent : color.accent2;
        shape(d.kind, d.x, d.y, 5);
        ctx.fill();
        const sub = d.kind === "agent" ? "A2A" : d.kind === "mcp" ? str.mcpSub : d.eu ? str.openWeights : str.nonEuSub;
        label(d.x - 10, d.y, d.name, sub, "right", d.eu ? color.ink : color.accent2, d.eu ? color.muted : color.accent2);
      }

      // Requests in flight.
      ctx.globalAlpha = 1;
      for (const p of packets) {
        if (p.dead != null) continue;
        let pt: Pt;
        if (p.leg === 0) pt = bez([p.s.x, p.s.y], inPt(p.s), p.t);
        else if (p.leg === 1) pt = bez(outPt(p.d), [p.d.x, p.d.y], p.t);
        else pt = [research.x, research.y + (writer.y - research.y) * p.t];
        ctx.beginPath();
        ctx.arc(pt[0], pt[1], p.masked ? 2.8 : 2.6, 0, Math.PI * 2);
        if (p.masked) {
          ctx.fillStyle = color.bg;
          ctx.fill();
          ctx.strokeStyle = color.accent;
          ctx.stroke();
        } else {
          ctx.fillStyle = color.accent;
          ctx.fill();
        }
      }

      // Answers on the way back: streamed text as a train of tokens, a tool
      // call as a triangle, an agent or MCP result in its source's shape, a
      // refusal as a dot.
      for (const r of replies) {
        const [x, y] = replyPt(r, r.t);
        ctx.globalAlpha = 0.95;
        ctx.fillStyle = color.accent;
        ctx.strokeStyle = color.accent;
        ctx.beginPath();
        if (r.kind === "text") {
          for (let k = 0; k < 4; k++) {
            const tk = r.t - k * 0.035;
            if (tk < 0) break;
            const [tx, ty] = replyPt(r, tk);
            ctx.globalAlpha = 0.85 - k * 0.18;
            ctx.beginPath();
            ctx.arc(tx, ty, 1.7, 0, Math.PI * 2);
            ctx.fill();
          }
          continue;
        }
        if (r.kind === "err") {
          ctx.fillStyle = color.accent2;
          ctx.arc(x, y, 2.4, 0, Math.PI * 2);
        } else if (r.kind === "tool") {
          // Pointing home, toward the client.
          ctx.moveTo(x - 4, y);
          ctx.lineTo(x + 3, y - 3.5);
          ctx.lineTo(x + 3, y + 3.5);
          ctx.closePath();
        } else shape(r.d?.kind ?? "agent", x, y, 3.5);
        if (r.masked) {
          ctx.fillStyle = color.bg;
          ctx.fill();
          ctx.stroke();
        } else ctx.fill();
      }
      ctx.globalAlpha = 1;

      // Admission and guardrail verdicts.
      for (const f of flashes) {
        const k = Math.max(0, f.life / 70);
        const c = f.bad ? color.accent2 : color.accent;
        ctx.strokeStyle = c;
        ctx.globalAlpha = Math.min(1, k);
        ctx.beginPath();
        ctx.arc(f.x, f.y, 4 + (1 - k) * 12, 0, Math.PI * 2);
        ctx.stroke();
        if (f.bad) {
          ctx.beginPath();
          ctx.moveTo(f.x - 4, f.y - 4);
          ctx.lineTo(f.x + 4, f.y + 4);
          ctx.moveTo(f.x + 4, f.y - 4);
          ctx.lineTo(f.x - 4, f.y + 4);
          ctx.stroke();
        }
        if (labels() && f.text) {
          ctx.textAlign = "left";
          const w = ctx.measureText(f.text).width;
          // Right of the mark, unless that would slide it under the card.
          const left = f.x < cardLeft && f.x + 22 + w > cardLeft ? f.x - 22 - w : f.x + 14;
          ctx.globalAlpha = Math.min(0.9, k * 1.4);
          ctx.fillStyle = color.bg;
          ctx.fillRect(left, f.y - 9, w + 8, 14);
          ctx.globalAlpha = Math.min(1, k * 1.4);
          ctx.fillStyle = c;
          ctx.fillText(f.text, left + 4, f.y + 1);
        }
      }
      ctx.globalAlpha = 1;
    };

    let raf = 0;
    let lastSpawn = 0;
    const frame = (ts: number) => {
      if (ts - lastSpawn > 260) {
        spawn();
        lastSpawn = ts;
      }
      advance();
      for (const f of flashes) f.life--;
      flashes = flashes.filter((f) => f.life > 0);
      draw();
      raf = requestAnimationFrame(frame);
    };
    const start = () => {
      if (reduce || raf || document.hidden) return;
      raf = requestAnimationFrame(frame);
    };
    const stop = () => {
      cancelAnimationFrame(raf);
      raf = 0;
    };
    const onVisibility = () => (document.hidden ? stop() : start());

    const resize = new ResizeObserver(layout);
    resize.observe(canvas);
    if (anchor.current) resize.observe(anchor.current);
    const theme = new MutationObserver(() => {
      readColors();
      draw();
    });
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    document.addEventListener("visibilitychange", onVisibility);
    layout();
    start();
    return () => {
      stop();
      resize.disconnect();
      theme.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [anchor]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      data-testid="login-backdrop"
      className="pointer-events-none absolute inset-0 hidden h-full w-full md:block"
    />
  );
}

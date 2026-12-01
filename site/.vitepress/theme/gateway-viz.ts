/*
 * The gateway traffic animation on the landing pages (site/index.md,
 * site/en/index.md).
 *
 * A self-contained, SIMULATED scene: agents, people and apps stream light
 * through the gateway's five layers out to LLM providers, MCP servers and
 * A2A agents. No network, no login, no real data — an illustration of what
 * the gateway does, drawn from a local particle model. One fixed view (the
 * iso stack) with fixed settings; the Vue component only starts, stops and
 * pauses it.
 */

/* eslint-disable @typescript-eslint/no-explicit-any */

export type Lang = "de" | "en";

export interface VizApi {
  start(): void;
  stop(): void;
  pause(v: boolean): void;
  destroy(): void;
}

const TAU = Math.PI * 2;
const clamp = (v: number, a: number, b: number) => (v < a ? a : v > b ? b : v);
const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
const rand = (a = 1, b?: number) => (b === undefined ? Math.random() * a : a + Math.random() * (b - a));
const easeOutCubic = (t: number) => 1 - Math.pow(1 - t, 3);
const easeOutBack = (t: number) => {
  const c = 1.70158;
  return 1 + (c + 1) * Math.pow(t - 1, 3) + c * Math.pow(t - 1, 2);
};
function hexRgb(h: string): [number, number, number] {
  h = h.replace("#", "");
  if (h.length === 3) h = h.split("").map((c) => c + c).join("");
  const n = parseInt(h, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}
function rgba(h: string, a: number) {
  const [r, g, b] = hexRgb(h);
  return `rgba(${r},${g},${b},${a})`;
}

const MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
const SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';

interface Palette {
  bg0: string;
  bg1: string;
  nebula: string[];
  grid: string;
  lane: string;
  core: string;
  accent: string;
  accent2: string;
  text: string;
  dim: string;
  types: Record<string, string>;
}

const P: Palette = {
  bg0: "#04101a", bg1: "#0a2233", nebula: ["#0a3a52", "#0e4a66", "#062a3e"],
  grid: "#15506e", lane: "#2f9fc4", core: "#9fe4ff", accent: "#12a3c9", accent2: "#7fd8ef",
  text: "#dcf3ff", dim: "#6f93a8",
  types: { agent: "#59c2ff", people: "#ff5fd0", app: "#ffc24d", provider: "#6fffb8", mcp: "#4de3ff", a2a: "#b07dff" },
};

// The scene's fixed settings (formerly sliders in the visual lab).
// Below this canvas width (CSS px) the scene drops its headline, badge,
// legend and node subtitles, which otherwise overlap the stack and the nodes,
// and moves up into the space the headline leaves.
const COMPACT_W = 860;
const COMPACT_SHIFT = 0.07;
// Below this width the caption under the stack runs into the side nodes.
const ONE_HOP_MIN_W = 480;

// Seconds of simulation after which the intro has played and traffic flows.
const SETTLED = 4;
const DENSITY = 1, SPEED = 1, GLOW = 1, TRAIL = 0.55, DEPTH = 0.5;

function labels(lang: Lang) {
  const de = {
    sources: "QUELLEN", dests: "ZIELE", layers: "SCHICHTEN",
    agent: "Agenten", people: "Personen", app: "Apps",
    provider: "Anbieter", mcp: "MCP", a2a: "A2A",
    agentSub: "autonome Worker", peopleSub: "Chat & Copilots", appSub: "Produkte & Dienste",
    providerSub: "jedes Modell · jede Region", mcpSub: "Tools & Kontext", a2aSub: "Agent-zu-Agent",
    soon: "BALD", badge: "SIMULATION · KEINE ECHTEN DATEN",
    gateway: "EINFACHLLM GATEWAY", gatewaySub: "AUTH · ROUTE · GUARD · AUDIT",
    routeParallel: "PARALLEL ROUTEN", oneHop: "EINFACHLLM · EIN HOP",
    eyebrow: "SO ARBEITET DAS GATEWAY", headA: "Ein Hop.", headB: "Volle Kontrolle.",
    headSub: "Auth, Richtlinien, Guardrails, Routing und Audit — jede Anfrage durchläuft alle fünf Schichten.",
    layerNames: ["AUDIT", "ROUTING", "GUARDRAILS", "RICHTLINIEN", "AUTH"],
    layerSubs: ["Logs · Verbrauch · Alerts", "Modelle · Fallbacks", "Inhalt · Region", "Limits · Budgets", "Keys · SSO · RBAC"],
  };
  const en = {
    sources: "SOURCES", dests: "DESTINATIONS", layers: "LAYERS",
    agent: "Agents", people: "People", app: "Apps",
    provider: "Providers", mcp: "MCP", a2a: "A2A",
    agentSub: "autonomous workers", peopleSub: "chat & copilots", appSub: "products & services",
    providerSub: "any model · any region", mcpSub: "tools & context", a2aSub: "agent-to-agent",
    soon: "SOON", badge: "SIMULATION · NO REAL DATA",
    gateway: "EINFACHLLM GATEWAY", gatewaySub: "AUTH · ROUTE · GUARD · AUDIT",
    routeParallel: "ROUTE IN PARALLEL", oneHop: "EINFACHLLM · ONE HOP",
    eyebrow: "HOW THE GATEWAY WORKS", headA: "One hop.", headB: "Full control.",
    headSub: "Auth, policies, guardrails, routing and audit — every request crosses all five layers.",
    layerNames: ["AUDIT", "ROUTING", "GUARDRAILS", "POLICIES", "AUTH"],
    layerSubs: ["logs · usage · alerts", "models · fallbacks", "content · region", "limits · budgets", "keys · SSO · RBAC"],
  };
  return lang === "en" ? en : de;
}

export function createGatewayScene(canvas: HTMLCanvasElement, opts: { lang?: Lang } = {}): VizApi {
  const L = labels(opts.lang || "de");
  const ctx = canvas.getContext("2d")!;
  let paused = false;
  const pal = () => P;

  let VW = 1280, VH = 600, dpr = 1;
  let sim = 0, energy = 0, last = 0, raf = 0, running = false;
  let pulses: any[] = [];

  /* ---------- sprites ---------- */
  const spriteCache = new Map<string, HTMLCanvasElement>();
  function glowSprite(color: string) {
    let c = spriteCache.get(color);
    if (c) return c;
    c = document.createElement("canvas");
    c.width = c.height = 64;
    const g = c.getContext("2d")!;
    const grd = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    grd.addColorStop(0, "rgba(255,255,255,0.95)");
    grd.addColorStop(0.18, rgba(color, 0.85));
    grd.addColorStop(0.45, rgba(color, 0.28));
    grd.addColorStop(1, rgba(color, 0));
    g.fillStyle = grd;
    g.fillRect(0, 0, 64, 64);
    spriteCache.set(color, c);
    return c;
  }
  function drawGlow(c: CanvasRenderingContext2D, x: number, y: number, r: number, color: string, alpha: number) {
    if (alpha <= 0.003 || r <= 0) return;
    c.globalAlpha = clamp(alpha, 0, 1);
    c.drawImage(glowSprite(color), x - r, y - r, r * 2, r * 2);
    c.globalAlpha = 1;
  }

  /* ---------- paths ---------- */
  function makePoly(pts: any[]) {
    const lens = [0];
    let total = 0;
    for (let i = 1; i < pts.length; i++) {
      total += Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y);
      lens.push(total);
    }
    return { pts, lens, total: Math.max(total, 1e-6) };
  }
  function polyPoint(poly: any, t: number) {
    const d = clamp(t, 0, 1) * poly.total;
    let i = 1;
    while (i < poly.lens.length - 1 && poly.lens[i] < d) i++;
    const seg = poly.lens[i] - poly.lens[i - 1] || 1e-6;
    const k = (d - poly.lens[i - 1]) / seg;
    return { x: lerp(poly.pts[i - 1].x, poly.pts[i].x, k), y: lerp(poly.pts[i - 1].y, poly.pts[i].y, k) };
  }
  function zigzag(p0: any, p2: any) {
    const D = 0.5 * (p2.x - p0.x), H = p2.y - p0.y, s = H >= 0 ? 1 : -1;
    const bend = D - s * H;
    if (bend <= 4 || D <= 4) return makePoly([p0, p2]);
    const j = { x: p2.x - bend, y: p0.y + 0.5 * s * (p2.x - bend - p0.x) };
    return makePoly([p0, j, p2]);
  }

  /* ---------- text & icons ---------- */
  function spacedText(c: CanvasRenderingContext2D, text: string, x: number, y: number, o: any = {}) {
    const { size = 12, color = "#fff", spacing = 2, align = "left", weight = 600, mono = true, alpha = 1 } = o;
    if (alpha <= 0.004) return 0;
    c.save();
    c.globalAlpha = clamp(alpha, 0, 1);
    c.font = `${weight} ${size}px ${mono ? MONO : SANS}`;
    c.fillStyle = color;
    c.textBaseline = "alphabetic";
    const chars = [...text];
    const widths = chars.map((ch) => c.measureText(ch).width);
    const total = widths.reduce((a, b) => a + b, 0) + spacing * Math.max(0, chars.length - 1);
    let cx = align === "center" ? x - total / 2 : align === "right" ? x - total : x;
    chars.forEach((ch, i) => {
      c.fillText(ch, cx, y);
      cx += widths[i] + spacing;
    });
    c.restore();
    return total;
  }
  function spacedWidth(c: CanvasRenderingContext2D, text: string, size: number, spacing: number) {
    c.save();
    c.font = `600 ${size}px ${MONO}`;
    const w = [...text].reduce((a, ch) => a + c.measureText(ch).width, 0) + spacing * (text.length - 1);
    c.restore();
    return w;
  }
  function roundRect(c: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }
  function drawIcon(c: CanvasRenderingContext2D, type: string, x: number, y: number, s: number, color: string, alpha = 1) {
    c.save();
    c.globalAlpha = clamp(alpha, 0, 1);
    c.strokeStyle = color;
    c.fillStyle = color;
    c.lineWidth = Math.max(1.1, s * 0.085);
    c.lineCap = "round";
    c.lineJoin = "round";
    const r = s * 0.5;
    if (type === "agent") {
      roundRect(c, x - r * 0.84, y - r * 0.55, r * 1.68, r * 1.2, r * 0.28); c.stroke();
      c.beginPath(); c.moveTo(x, y - r * 0.55); c.lineTo(x, y - r * 0.95); c.stroke();
      c.beginPath(); c.arc(x, y - r * 1.02, r * 0.12, 0, TAU); c.fill();
      c.beginPath(); c.arc(x - r * 0.34, y + r * 0.02, r * 0.11, 0, TAU); c.fill();
      c.beginPath(); c.arc(x + r * 0.34, y + r * 0.02, r * 0.11, 0, TAU); c.fill();
    } else if (type === "people") {
      c.beginPath(); c.arc(x, y - r * 0.32, r * 0.34, 0, TAU); c.stroke();
      c.beginPath(); c.arc(x, y + r * 0.92, r * 0.62, Math.PI, TAU); c.stroke();
    } else if (type === "app") {
      const g = r * 0.16, w = r * 0.72;
      for (const [dx, dy] of [[-1, -1], [1, -1], [-1, 1], [1, 1]]) {
        roundRect(c, x + dx * (w / 2 + g / 2) - w / 2, y + dy * (w / 2 + g / 2) - w / 2, w, w, r * 0.14); c.stroke();
      }
    } else if (type === "provider") {
      c.beginPath();
      c.moveTo(x, y - r * 0.85); c.lineTo(x + r * 0.8, y - r * 0.4); c.lineTo(x, y + r * 0.05); c.lineTo(x - r * 0.8, y - r * 0.4); c.closePath(); c.stroke();
      c.beginPath(); c.moveTo(x - r * 0.8, y + r * 0.12); c.lineTo(x, y + r * 0.57); c.lineTo(x + r * 0.8, y + r * 0.12); c.stroke();
      c.beginPath(); c.moveTo(x - r * 0.8, y + r * 0.55); c.lineTo(x, y + r * 1.0); c.lineTo(x + r * 0.8, y + r * 0.55); c.stroke();
    } else if (type === "mcp") {
      roundRect(c, x - r * 0.5, y - r * 0.25, r * 1.0, r * 0.85, r * 0.16); c.stroke();
      c.beginPath(); c.moveTo(x - r * 0.24, y - r * 0.25); c.lineTo(x - r * 0.24, y - r * 0.72); c.stroke();
      c.beginPath(); c.moveTo(x + r * 0.24, y - r * 0.25); c.lineTo(x + r * 0.24, y - r * 0.72); c.stroke();
      c.beginPath(); c.moveTo(x, y + r * 0.6); c.lineTo(x, y + r * 0.95); c.stroke();
    } else if (type === "a2a") {
      c.beginPath(); c.arc(x - r * 0.55, y, r * 0.32, 0, TAU); c.stroke();
      c.beginPath(); c.arc(x + r * 0.55, y, r * 0.32, 0, TAU); c.stroke();
      c.beginPath(); c.moveTo(x - r * 0.18, y - r * 0.16); c.lineTo(x + r * 0.18, y - r * 0.16); c.stroke();
      c.beginPath(); c.moveTo(x + r * 0.02, y - r * 0.3); c.lineTo(x + r * 0.18, y - r * 0.16); c.lineTo(x + r * 0.02, y - r * 0.02); c.stroke();
      c.beginPath(); c.moveTo(x + r * 0.18, y + r * 0.16); c.lineTo(x - r * 0.18, y + r * 0.16); c.stroke();
      c.beginPath(); c.moveTo(x - r * 0.02, y + r * 0.02); c.lineTo(x - r * 0.18, y + r * 0.16); c.lineTo(x - r * 0.02, y + r * 0.3); c.stroke();
    }
    c.restore();
  }

  /* ---------- shared furniture ---------- */
  const stars = Array.from({ length: 150 }, () => ({ x: Math.random(), y: Math.random(), r: rand(0.4, 1.4), tw: rand(TAU), sp: rand(0.4, 1.4) }));
  const dust = Array.from({ length: 90 }, () => ({ x: Math.random(), y: Math.random(), r: rand(0.6, 2.0), tw: rand(TAU), vx: rand(-0.006, 0.006), vy: rand(-0.003, 0.003) }));

  function addPulse(x: number, y: number, color: string, big = false) {
    pulses.push({ x, y, r: big ? 0.012 : 0.006, vr: big ? 0.3 : 0.16, a: big ? 0.85 : 0.5, va: big ? 1.1 : 1.5, color, lw: big ? 2 : 1.2 });
    if (pulses.length > 60) pulses.splice(0, pulses.length - 60);
  }
  function updatePulses(dt: number) {
    for (const p of pulses) { p.r += p.vr * dt; p.a -= p.va * dt; }
    pulses = pulses.filter((p) => p.a > 0);
  }
  function drawPulses(c: CanvasRenderingContext2D, W: number, H: number) {
    c.save();
    c.globalCompositeOperation = "lighter";
    for (const p of pulses) {
      c.strokeStyle = rgba(p.color, clamp(p.a, 0, 1) * 0.8);
      c.lineWidth = p.lw;
      c.beginPath(); c.arc(p.x * W, p.y * H, p.r * Math.min(W, H), 0, TAU); c.stroke();
    }
    c.restore();
  }
  function drawBackground(c: CanvasRenderingContext2D, W: number, H: number, p: Palette) {
    const g = c.createLinearGradient(0, 0, 0, H);
    g.addColorStop(0, p.bg0); g.addColorStop(1, p.bg1);
    c.fillStyle = g; c.fillRect(0, 0, W, H);
    c.save();
    c.globalCompositeOperation = "lighter";
    const blobs = [
      { x: 0.22 + 0.03 * Math.sin(sim * 0.11), y: 0.28, r: 0.55, c: p.nebula[0], a: 0.34 },
      { x: 0.78 + 0.03 * Math.cos(sim * 0.09), y: 0.62, r: 0.6, c: p.nebula[1], a: 0.26 },
      { x: 0.55, y: 0.92 + 0.02 * Math.sin(sim * 0.13), r: 0.5, c: p.nebula[2], a: 0.3 },
    ];
    for (const b of blobs) {
      const rg = c.createRadialGradient(b.x * W, b.y * H, 0, b.x * W, b.y * H, b.r * Math.max(W, H));
      rg.addColorStop(0, rgba(b.c, b.a)); rg.addColorStop(1, rgba(b.c, 0));
      c.fillStyle = rg; c.fillRect(0, 0, W, H);
    }
    for (const s of stars) {
      const a = 0.1 + 0.22 * Math.pow(0.5 + 0.5 * Math.sin(sim * s.sp + s.tw), 2);
      c.fillStyle = rgba(p.text, a);
      c.fillRect(s.x * W, s.y * H, s.r, s.r);
    }
    c.restore();
  }
  function drawDust(c: CanvasRenderingContext2D, W: number, H: number, p: Palette, dt: number) {
    c.save();
    c.globalCompositeOperation = "lighter";
    for (const d of dust) {
      if (!paused) { d.x = (d.x + d.vx * dt + 1) % 1; d.y = (d.y + d.vy * dt + 1) % 1; }
      const a = 0.03 + 0.09 * Math.pow(0.5 + 0.5 * Math.sin(sim * 0.7 + d.tw), 2);
      drawGlow(c, d.x * W, d.y * H, d.r * 3, p.accent2, a * (0.4 + 0.6 * GLOW));
    }
    c.restore();
  }
  function drawVignette(c: CanvasRenderingContext2D, W: number, H: number) {
    const rg = c.createRadialGradient(W * 0.5, H * 0.45, Math.min(W, H) * 0.32, W * 0.5, H * 0.5, Math.max(W, H) * 0.78);
    rg.addColorStop(0, "rgba(0,0,0,0)"); rg.addColorStop(1, "rgba(0,0,0,0.52)");
    c.fillStyle = rg; c.fillRect(0, 0, W, H);
  }
  function wrapLines(c: CanvasRenderingContext2D, text: string, maxW: number, size: number, spacing: number) {
    c.save(); c.font = `400 ${size}px ${SANS}`;
    const words = text.split(" "); const lines: string[] = []; let cur = "";
    for (const w of words) {
      const t = cur ? cur + " " + w : w;
      if (c.measureText(t).width + spacing * t.length > maxW && cur) { lines.push(cur); cur = w; } else cur = t;
    }
    if (cur) lines.push(cur);
    c.restore();
    return lines;
  }
  function drawHeadline(c: CanvasRenderingContext2D, W: number, H: number, p: Palette, intro: number, eyebrow: string, a: string, b: string, sub: string) {
    const x = W * 0.045, y = H * 0.085;
    const al = easeOutCubic(intro);
    const big = clamp(20, H * 0.05, 56);
    const subSize = clamp(9, W * 0.0088, 12.5);
    const subLines = wrapLines(c, sub, W * 0.55, subSize, 0.6);
    const subY = y + big * 2.18 + clamp(12, H * 0.026, 22);
    const boxH = subY + subLines.length * subSize * 1.5 + 8;
    c.save();
    const scx = W * 0.2;
    c.translate(scx, boxH * 0.45);
    c.scale(W * 0.44, boxH * 0.85);
    const sg = c.createRadialGradient(0, 0, 0, 0, 0, 1);
    sg.addColorStop(0, rgba(p.bg0, 0.8 * al)); sg.addColorStop(0.6, rgba(p.bg0, 0.46 * al)); sg.addColorStop(1, rgba(p.bg0, 0));
    c.fillStyle = sg; c.fillRect(-1.6, -1.6, 3.2, 3.2);
    c.restore();
    spacedText(c, eyebrow, x, y, { size: clamp(8.5, W * 0.008, 11), color: p.accent, spacing: 3, alpha: al });
    spacedText(c, a, x, y + big * 1.12, { size: big, color: p.text, spacing: 0.5, weight: 700, mono: false, alpha: al });
    spacedText(c, b, x, y + big * 2.18, { size: big, color: p.accent2, spacing: 0.5, weight: 700, mono: false, alpha: al });
    subLines.forEach((ln, i) => spacedText(c, ln, x, subY + i * subSize * 1.5, { size: subSize, color: p.dim, spacing: 0.6, weight: 400, mono: false, alpha: al }));
    const bx = W * 0.955, by = y;
    const blink = 0.55 + 0.45 * Math.sin(sim * 3);
    const bsize = clamp(8, W * 0.0078, 10.5);
    c.save(); c.globalAlpha = al;
    c.fillStyle = rgba(p.accent2, blink);
    c.beginPath(); c.arc(bx - spacedWidth(c, L.badge, bsize, 2) - 12, by - 3.5, 3, 0, TAU); c.fill();
    c.restore();
    spacedText(c, L.badge, bx, by, { size: bsize, color: p.dim, spacing: 2, align: "right", alpha: al });
  }
  function soonTag(c: CanvasRenderingContext2D, cx: number, lw: number, y: number, W: number, p: Palette, alpha: number, below: number) {
    const w = 38, h = 13;
    const px = cx + lw / 2 + 8;
    const x = px + w + 8 <= W ? px : cx - w / 2;
    const yy = px + w + 8 <= W ? y : y + below;
    c.save(); c.globalAlpha = alpha;
    roundRect(c, x, yy - h + 2, w, h, 6);
    c.fillStyle = rgba(p.accent2, 0.14); c.fill();
    c.strokeStyle = rgba(p.accent2, 0.6); c.lineWidth = 1; c.stroke();
    c.restore();
    spacedText(c, L.soon, x + w / 2, yy - 2, { size: 7.5, color: p.accent2, spacing: 1.5, align: "center", alpha });
  }
  function drawLegend(c: CanvasRenderingContext2D, W: number, H: number, p: Palette, intro: number) {
    const al = easeOutCubic(intro) * 0.95;
    const size = clamp(8, W * 0.008, 10.5);
    const x0 = W * 0.045, y1 = H * 0.955;
    const groups = [
      { title: L.sources, items: [["agent", L.agent], ["people", L.people], ["app", L.app]] },
      { title: L.dests, items: [["provider", L.provider], ["mcp", L.mcp], ["a2a", L.a2a]] },
    ];
    let gx = x0;
    for (const gr of groups) {
      let x = gx;
      spacedText(c, gr.title, x, y1, { size: size * 0.85, color: p.dim, spacing: 2, alpha: al * 0.7 });
      x += spacedWidth(c, gr.title, size * 0.85, 2) + 14;
      for (const [t, name] of gr.items) {
        const col = p.types[t];
        c.save(); c.globalAlpha = al; c.fillStyle = col; c.shadowColor = col; c.shadowBlur = 6;
        c.beginPath(); c.arc(x + 3, y1 - 3, 3, 0, TAU); c.fill(); c.restore();
        spacedText(c, name.toUpperCase(), x + 11, y1, { size, color: p.text, spacing: 1.2, alpha: al });
        x += 11 + spacedWidth(c, name.toUpperCase(), size, 1.2) + 16;
      }
      gx = x + 18;
    }
  }

  /* ---------- traffic ---------- */
  class Traffic {
    rate: number; packets: any[] = []; acc = 0;
    constructor(rate: number) { this.rate = rate; }
    spawnOne(inLane: number, outLane: number, colorIn: string, colorOut: string, delay = 0) {
      if (this.packets.length >= 420) return;
      this.packets.push({ phase: 0, inLane, outLane, t: -delay, v: 1 / rand(2.1, 3.3), size: rand(0.75, 1.25), colorIn, colorOut });
    }
    update(dt: number, nIn: number, nOut: number, typeOfIn: (i: number) => string, typeOfOut: (i: number) => string, onGate: () => void, onDone: () => void) {
      this.acc += dt * this.rate * DENSITY;
      while (this.acc >= 1) {
        this.acc -= 1;
        const i = Math.floor(rand(nIn)), o = Math.floor(rand(nOut));
        this.spawnOne(i, o, typeOfIn(i), typeOfOut(o));
      }
      const keep: any[] = [];
      for (const p of this.packets) {
        p.t += dt * SPEED * p.v;
        if (p.t >= 1) {
          if (p.phase === 0) { p.phase = 1; p.t = 0; onGate(); } else { onDone(); continue; }
        }
        keep.push(p);
      }
      this.packets = keep;
    }
  }
  function strokePoly(c: CanvasRenderingContext2D, poly: any) {
    c.beginPath();
    poly.pts.forEach((q: any, i: number) => (i === 0 ? c.moveTo(q.x, q.y) : c.lineTo(q.x, q.y)));
    c.stroke();
  }

  /* ---------- the iso stack ---------- */
  function isoChip(c: CanvasRenderingContext2D, x: number, y: number, hw: number, depth: number, o: any) {
    const hh = hw * 0.5;
    c.fillStyle = o.side1;
    c.beginPath(); c.moveTo(x - hw, y); c.lineTo(x, y + hh); c.lineTo(x, y + hh + depth); c.lineTo(x - hw, y + depth); c.closePath(); c.fill();
    c.fillStyle = o.side2;
    c.beginPath(); c.moveTo(x + hw, y); c.lineTo(x, y + hh); c.lineTo(x, y + hh + depth); c.lineTo(x + hw, y + depth); c.closePath(); c.fill();
    const g = c.createLinearGradient(x - hw, y - hh, x + hw, y + hh);
    g.addColorStop(0, o.topA); g.addColorStop(1, o.topB);
    c.fillStyle = g;
    c.beginPath(); c.moveTo(x, y - hh); c.lineTo(x + hw, y); c.lineTo(x, y + hh); c.lineTo(x - hw, y); c.closePath(); c.fill();
    c.strokeStyle = o.line; c.lineWidth = 1.1; c.stroke();
    c.strokeStyle = o.line; c.globalAlpha *= 0.55;
    c.beginPath();
    c.moveTo(x - hw, y); c.lineTo(x - hw, y + depth); c.lineTo(x, y + hh + depth); c.lineTo(x + hw, y + depth); c.lineTo(x + hw, y);
    c.moveTo(x, y + hh); c.lineTo(x, y + hh + depth);
    c.stroke();
    c.globalAlpha /= 0.55;
    if (o.inner) {
      const iw = hw * o.inner, ih = iw * 0.5;
      c.strokeStyle = o.line; c.globalAlpha *= 0.6;
      c.beginPath(); c.moveTo(x, y - ih); c.lineTo(x + iw, y); c.lineTo(x, y + ih); c.lineTo(x - iw, y); c.closePath(); c.stroke();
      c.globalAlpha /= 0.6;
    }
    if (o.pins) {
      c.strokeStyle = o.pinColor; c.lineWidth = 1;
      const n = o.pinN, len = o.pinLen;
      for (let k = 1; k < n; k++) {
        const t = k / n;
        const lx = lerp(x - hw, x, t), ly = lerp(y + depth, y + hh + depth, t);
        c.beginPath(); c.moveTo(lx, ly); c.lineTo(lx - len * 0.894, ly + len * 0.447); c.stroke();
        const rx = lerp(x + hw, x, t), ry = lerp(y + depth, y + hh + depth, t);
        c.beginPath(); c.moveTo(rx, ry); c.lineTo(rx + len * 0.894, ry + len * 0.447); c.stroke();
      }
    }
  }
  const iso = {
    enteredAt: 0, traffic: new Traffic(5.5), lastGatePulse: -1,
    sources: [
      { type: "agent", label: L.agent, sub: L.agentSub, x: 0.145, y: 0.335 },
      { type: "people", label: L.people, sub: L.peopleSub, x: 0.105, y: 0.565 },
      { type: "app", label: L.app, sub: L.appSub, x: 0.155, y: 0.795 },
    ],
    dests: [
      { type: "provider", label: L.provider, sub: L.providerSub, x: 0.855, y: 0.315 },
      { type: "mcp", label: L.mcp, sub: L.mcpSub, x: 0.895, y: 0.565 },
      { type: "a2a", label: L.a2a, sub: L.a2aSub, x: 0.845, y: 0.795, soon: true },
    ],
    layerColor(i: number, p: Palette) { return [p.types.a2a, p.types.mcp, p.types.people, p.types.app, p.accent2][i]; },
    layout(W: number, H: number) {
      const m = Math.min(W, H), sf = 0.85 + 0.5 * DEPTH;
      const cw = m * 0.05 * sf, gw = m * 0.13 * sf, lh = m * 0.026 * sf, gap = lh * 0.62;
      const shift = W < COMPACT_W ? COMPACT_SHIFT : 0;
      const gx = 0.5 * W, gy = (0.565 - shift) * H;
      const layers: number[] = [];
      for (let i = 0; i < 5; i++) layers.push(gy + (2 - i) * (lh + gap));
      const src = this.sources.map((s) => ({ ...s, px: s.x * W, py: (s.y - shift) * H }));
      const dst = this.dests.map((d) => ({ ...d, px: d.x * W, py: (d.y - shift) * H }));
      const lanesIn = src.map((s, i) => zigzag({ x: s.px + cw, y: s.py }, { x: gx - gw, y: layers[i + 1] }));
      const lanesOut = dst.map((d, i) => zigzag({ x: gx + gw, y: layers[i + 1] }, { x: d.px - cw, y: d.py }));
      return { m, sf, cw, gw, lh, gap, gx, gy, layers, src, dst, lanesIn, lanesOut };
    },
    pointAt(p: any, t: number) {
      const Ly = this.layout(VW, VH);
      const poly = p.phase === 0 ? Ly.lanesIn[p.inLane] : Ly.lanesOut[p.outLane];
      return polyPoint(poly, clamp(t, 0, 1));
    },
    typeOfIn(i: number) { return pal().types[this.sources[i].type]; },
    typeOfOut(i: number) { return pal().types[this.dests[i].type]; },
    onGate() {
      energy = Math.min(1.6, energy + 0.12);
      const Ly = this.layout(VW, VH);
      if (sim - this.lastGatePulse > 0.1) { this.lastGatePulse = sim; addPulse(Ly.gx / VW, Ly.gy / VH, pal().core); }
    },
    update(dt: number) {
      this.traffic.update(dt, 3, 3, (i) => this.typeOfIn(i), (i) => this.typeOfOut(i), () => this.onGate(), () => {});
    },
    draw(c: CanvasRenderingContext2D, W: number, H: number) {
      const p = pal();
      const Ly = this.layout(W, H);
      const compact = W < COMPACT_W;
      const intro = clamp((sim - this.enteredAt) / 1.3, 0, 1);
      const { m, sf, cw, gw, lh, gx, gy, layers } = Ly;
      {
        c.save();
        c.strokeStyle = rgba(p.grid, 0.28); c.lineWidth = 1;
        const sp = m * 0.085;
        for (let x = -H; x < W + H; x += sp) {
          c.globalAlpha = 0.1;
          c.beginPath(); c.moveTo(x, 0); c.lineTo(x + H * 0.5, H); c.stroke();
          c.beginPath(); c.moveTo(x, 0); c.lineTo(x - H * 0.5, H); c.stroke();
        }
        c.restore();
      }
      c.save();
      const laneA = easeOutCubic(intro);
      const allLanes = [...Ly.lanesIn.map((l, i) => ({ l, type: this.sources[i].type })), ...Ly.lanesOut.map((l, i) => ({ l, type: this.dests[i].type }))];
      for (const { l, type } of allLanes) {
        const col = p.types[type];
        c.strokeStyle = rgba(col, 0.06 * laneA); c.lineWidth = 4.5; strokePoly(c, l);
        c.strokeStyle = rgba(col, 0.22 * laneA); c.lineWidth = 1.1; strokePoly(c, l);
        if (l.pts.length === 3) {
          const j = l.pts[1];
          c.save(); c.globalCompositeOperation = "lighter";
          drawGlow(c, j.x, j.y, 7 * sf, col, 0.35 * laneA * (0.5 + 0.5 * GLOW));
          c.restore();
          c.save(); c.translate(j.x, j.y); c.rotate(Math.PI / 4);
          c.fillStyle = rgba(col, 0.85 * laneA);
          const s = 3.2 * sf; c.fillRect(-s / 2, -s / 2, s, s);
          c.restore();
        }
      }
      c.restore();
      const ig = easeOutBack(clamp((sim - this.enteredAt - 0.2) / 0.9, 0, 1));
      if (ig > 0.01) {
        c.save();
        c.translate(gx, gy); c.scale(ig, ig); c.translate(-gx, -gy);
        const e = 0.4 + energy * 0.6;
        c.save(); c.globalCompositeOperation = "lighter";
        drawGlow(c, gx, gy, gw * (1.7 + energy * 0.4), p.core, 0.14 * e * (0.5 + 0.5 * GLOW));
        c.restore();
        const sweep = Math.floor(sim * 1.3) % 5;
        const hh = gw * 0.5, faceLen = gw * 1.118;
        for (let i = 0; i < 5; i++) {
          const cy = layers[i];
          const lc = this.layerColor(i, p);
          const hot = i === sweep;
          isoChip(c, gx, cy, gw, lh, {
            topA: rgba(lc, 0.1 + 0.04 * i + (hot ? 0.16 * e : 0)),
            topB: rgba(p.accent, 0.05 + 0.02 * i),
            side1: rgba(p.bg1, 0.96), side2: rgba(p.bg0, 0.96),
            line: rgba(lc, hot ? 0.95 : 0.42 + 0.05 * i),
            pins: i < 3, pinN: 7, pinLen: m * 0.014 * sf, pinColor: rgba(p.lane, 0.55),
            inner: i === 4 ? 0.62 : 0,
          });
          {
            c.save();
            c.transform(0.894, -0.447, 0, 1, gx, cy + hh);
            const fs = Math.max(6, lh * 0.5);
            spacedText(c, L.layerNames[i], faceLen * 0.5, lh * 0.74, { size: fs, color: rgba(lc, hot ? 1 : 0.88), spacing: fs * 0.16, align: "center", alpha: intro });
            c.restore();
            c.save();
            c.transform(0.894, 0.447, 0, 1, gx - gw, cy);
            spacedText(c, "0" + (5 - i), faceLen * 0.5, lh * 0.74, { size: Math.max(5, lh * 0.4), color: rgba(p.dim, 0.95), spacing: 1.2, align: "center", alpha: intro });
            c.restore();
          }
          if (hot) {
            c.save(); c.globalCompositeOperation = "lighter";
            drawGlow(c, gx, cy, gw * 0.9, lc, 0.12 * e * (0.5 + 0.5 * GLOW));
            c.restore();
          }
        }
        c.restore();
        {
          spacedText(c, "GATEWAY", gx, layers[4] + gw * 0.055, { size: gw * 0.165, color: p.text, spacing: 3.5, align: "center", alpha: intro });
          if (!compact) spacedText(c, L.routeParallel, gx, H * 0.175, { size: clamp(9, m * 0.014, 13), color: p.accent, spacing: 4, align: "center", alpha: intro });
          if (W >= ONE_HOP_MIN_W) spacedText(c, L.oneHop, gx, gy + 2 * (lh + Ly.gap) + lh + gw * 0.5 + 22, { size: clamp(8.5, m * 0.013, 12), color: p.dim, spacing: 3, align: "center", alpha: intro });
        }
      }
      for (const pk of this.traffic.packets) {
        if (pk.t <= 0) continue;
        const N = Math.round(TRAIL * 12);
        const step = 0.014 * (0.6 + TRAIL * 0.9);
        const color = pk.phase === 0 ? pk.colorIn : pk.colorOut;
        const poly = pk.phase === 0 ? Ly.lanesIn[pk.inLane] : Ly.lanesOut[pk.outLane];
        const baseA = 0.3 + 0.62 * GLOW;
        const rMul = 0.7 + 0.55 * GLOW;
        c.save(); c.globalCompositeOperation = "lighter";
        for (let i = N; i >= 0; i--) {
          const tt = pk.t - i * step;
          if (tt <= 0 || tt > 1) continue;
          const q = polyPoint(poly, tt);
          const k = 1 - i / (N + 1);
          const s = 4.6 * sf * pk.size * (0.5 + 0.5 * k);
          drawGlow(c, q.x, q.y, s * 2.6 * rMul, color, baseA * Math.pow(k, 1.7) * 0.55);
          c.save(); c.translate(q.x, q.y); c.rotate(Math.PI / 4);
          c.fillStyle = rgba(color, baseA * Math.pow(k, 1.4) * 0.95);
          c.fillRect(-s / 2, -s / 2, s, s);
          if (i === 0) { c.fillStyle = rgba("#ffffff", 0.9); c.fillRect(-s * 0.18, -s * 0.18, s * 0.36, s * 0.36); }
          c.restore();
        }
        c.restore();
      }
      const drawChipNode = (n: any) => {
        const col = p.types[n.type];
        c.save(); c.globalCompositeOperation = "lighter";
        drawGlow(c, n.px, n.py, cw * 1.8, col, 0.16 * (0.5 + 0.5 * GLOW) * intro);
        c.restore();
        c.save(); c.globalAlpha = intro;
        isoChip(c, n.px, n.py, cw, cw * 0.42, {
          topA: rgba(col, 0.16), topB: rgba(p.bg1, 0.9),
          side1: rgba(p.bg1, 0.97), side2: rgba(p.bg0, 0.97),
          line: rgba(col, 0.7),
          pins: true, pinN: 4, pinLen: m * 0.01 * sf, pinColor: rgba(p.lane, 0.5),
          inner: 0.55,
        });
        c.restore();
        drawIcon(c, n.type, n.px, n.py - cw * 0.06, cw * 0.62, col, intro);
        {
          const ly = n.py + cw * 0.5 + cw * 0.42 + 18;
          const ls = clamp(9, m * 0.015, 13), ss = clamp(7.5, m * 0.0115, 10);
          const lw = spacedWidth(c, n.label, ls, 2.5), sw = spacedWidth(c, n.sub, ss, 0.8);
          const cx = clamp(n.px, lw / 2 + 8, W - lw / 2 - 8);
          const sx = clamp(n.px, sw / 2 + 8, W - sw / 2 - 8);
          spacedText(c, n.label, cx, ly, { size: ls, color: p.text, spacing: 2.5, align: "center", alpha: intro });
          if (!compact) spacedText(c, n.sub, sx, ly + 14, { size: ss, color: p.dim, spacing: 0.8, align: "center", weight: 400, mono: false, alpha: intro });
          if (n.soon) soonTag(c, cx, lw, ly, W, p, intro, compact ? 18 : 30);
        }
      };
      Ly.src.forEach(drawChipNode);
      Ly.dst.forEach(drawChipNode);
      if (!compact) {
        drawHeadline(c, W, H, p, intro, L.eyebrow, L.headA, L.headB, L.headSub);
        drawLegend(c, W, H, p, intro);
      }
    },
  };

  /* ---------- engine ---------- */
  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    VW = w; VH = h;
  }
  function drawScene(c: CanvasRenderingContext2D, W: number, H: number, dt: number) {
    const p = pal();
    c.save();
    drawBackground(c, W, H, p);
    drawDust(c, W, H, p, dt);
    const pv = VW, ph = VH;
    VW = W; VH = H;
    iso.draw(c, W, H);
    drawPulses(c, W, H);
    VW = pv; VH = ph;
    drawVignette(c, W, H);
    c.restore();
  }
  function step(dt: number) {
    sim += dt;
    energy *= Math.exp(-dt * 1.9);
    iso.update(dt);
    updatePulses(dt);
  }
  function frame(now: number) {
    if (!running) return;
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    if (!paused) step(dt);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawScene(ctx, VW, VH, dt);
    raf = requestAnimationFrame(frame);
  }
  function start() {
    if (running) return;
    running = true;
    last = performance.now();
    raf = requestAnimationFrame(frame);
  }
  function stop() {
    running = false;
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  const ro = new ResizeObserver(() => resize());
  ro.observe(canvas);
  resize();
  // Draw one frame immediately so the panel is never blank before start.
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  drawScene(ctx, VW, VH, 0);

  const api: VizApi = {
    start,
    stop,
    pause(v) {
      paused = !!v;
      // A scene paused before its intro has played is an empty background:
      // run it forward until the stack, nodes and some traffic are on screen.
      if (paused) while (sim < SETTLED) step(1 / 30);
    },
    destroy() { stop(); ro.disconnect(); },
  };
  return api;
}
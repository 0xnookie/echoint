"use client";

import { useEffect, useRef, useState } from "react";
import { safeImg } from "@/lib/format";
import { KIND_FALLBACK } from "@/lib/theme";
import type { GraphEdge, GraphNode } from "@/lib/types";

interface SimNode extends GraphNode {
  x: number; y: number; vx: number; vy: number; deg: number; fixed?: boolean; im?: HTMLImageElement;
}
interface SimLink { s: SimNode; t: SimNode; e: GraphEdge }

/** Canvas force-directed entity graph: avatar nodes, auto-fit, drag, pan and zoom. */
export function ForceGraph({ nodes, edges, colors, hidden }: {
  nodes: GraphNode[]; edges: GraphEdge[]; colors: Record<string, string>; hidden: Set<string>;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const hiddenRef = useRef(hidden);
  hiddenRef.current = hidden;
  const [info, setInfo] = useState<{ node: SimNode; links: SimLink[] } | null>(null);

  useEffect(() => {
    const cv = canvasRef.current;
    if (!cv) return;
    const ctx = cv.getContext("2d");
    if (!ctx) return;
    let W = 0, H = 0, run = true;
    const dpr = window.devicePixelRatio || 1;
    const size = () => {
      W = cv.clientWidth; H = cv.clientHeight;
      cv.width = W * dpr; cv.height = H * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    size();
    const idx: Record<string, number> = {};
    const N: SimNode[] = nodes.map((n, i) => {
      idx[n.id] = i;
      const a = (i / Math.max(1, nodes.length)) * Math.PI * 2;
      const node: SimNode = { ...n, x: W / 2 + Math.cos(a) * W * 0.3 * (0.6 + Math.random() * 0.4),
        y: H / 2 + Math.sin(a) * H * 0.3 * (0.6 + Math.random() * 0.4), vx: 0, vy: 0, deg: 0 };
      const ok = safeImg(n.img);
      if (ok) { node.im = new Image(); node.im.referrerPolicy = "no-referrer"; node.im.src = ok; }
      return node;
    });
    const L: SimLink[] = edges.filter((e) => e.src in idx && e.dst in idx).map((e) => ({ s: N[idx[e.src]], t: N[idx[e.dst]], e }));
    L.forEach((l) => { l.s.deg++; l.t.deg++; });
    const root = N.find((n) => n.root);
    if (root) { root.x = W / 2; root.y = H / 2; root.fixed = true; }
    let ox = 0, oy = 0, sc = 1, alpha = 1, touched = false, fitted = false;
    let hover: SimNode | null = null, drag: SimNode | null = null, pan = false;
    const vis = (n: SimNode) => !hiddenRef.current.has(n.kind);
    const rad = (n: SimNode) => (n.root ? 26 : n.im ? 16 : Math.min(10, 5 + Math.sqrt(n.deg) * 1.6));
    const css = (k: string) => getComputedStyle(document.documentElement).getPropertyValue(k).trim();

    const fit = () => {
      const vs = N.filter(vis);
      if (!vs.length) return;
      let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
      vs.forEach((n) => { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x + (n.root ? 120 : 90)); y1 = Math.max(y1, n.y); });
      sc = Math.min(W / (x1 - x0 + 80), H / (y1 - y0 + 80), 1.5);
      ox = (W - (x0 + x1) * sc) / 2; oy = (H - (y0 + y1) * sc) / 2; fitted = true;
    };
    const tick = () => {
      if (alpha < 0.015) return;
      for (let i = 0; i < N.length; i++) {
        const a = N[i]; if (!vis(a)) continue;
        for (let j = i + 1; j < N.length; j++) {
          const b = N[j]; if (!vis(b)) continue;
          const dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01;
          if (d2 > 90000) continue;
          const f = 900 / d2; a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
        }
      }
      L.forEach((l) => {
        if (!vis(l.s) || !vis(l.t)) return;
        const dx = l.t.x - l.s.x, dy = l.t.y - l.s.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (d - (l.s.root || l.t.root ? 150 : 110)) * 0.018;
        l.s.vx += (dx / d) * f; l.s.vy += (dy / d) * f; l.t.vx -= (dx / d) * f; l.t.vy -= (dy / d) * f;
      });
      N.forEach((n) => {
        if (n === drag || n.fixed) return;
        n.vx += (W / 2 - n.x) * 0.006; n.vy += (H / 2 - n.y) * 0.006;
        const sp = Math.hypot(n.vx, n.vy); if (sp > 18) { n.vx *= 18 / sp; n.vy *= 18 / sp; }
        n.x += n.vx * alpha; n.y += n.vy * alpha; n.vx *= 0.6; n.vy *= 0.6;
      });
      alpha *= 0.985;
      if (!touched && !fitted && alpha < 0.08) fit();
    };
    const draw = () => {
      if (!run) return;
      tick();
      ctx.clearRect(0, 0, W, H);
      ctx.save(); ctx.translate(ox, oy); ctx.scale(sc, sc);
      const fg = css("--fg"), muted = `rgb(${css("--muted")})`, ink = `rgb(${css("--fg-strong")})`, bg = `rgb(${css("--bg")})`;
      const mono = css("--font-mono") || "monospace";
      L.forEach((l) => {
        if (!vis(l.s) || !vis(l.t)) return;
        const on = hover && (l.s === hover || l.t === hover);
        ctx.strokeStyle = on ? "#8f86ff" : `rgb(${fg} / ${l.e.confidence === "low" ? 0.16 : 0.32})`;
        ctx.lineWidth = on ? 2 : 1;
        ctx.setLineDash(l.e.confidence === "low" ? [4, 5] : []);
        ctx.beginPath(); ctx.moveTo(l.s.x, l.s.y); ctx.lineTo(l.t.x, l.t.y); ctx.stroke();
        if (on) { ctx.setLineDash([]); ctx.fillStyle = muted; ctx.font = `11px ${mono}`; ctx.fillText(l.e.rel.replace(/_/g, " "), (l.s.x + l.t.x) / 2 + 5, (l.s.y + l.t.y) / 2 - 4); }
      });
      ctx.setLineDash([]);
      N.forEach((n) => {
        if (!vis(n)) return;
        const r = rad(n), col = colors[n.kind] ?? KIND_FALLBACK;
        if (n.im && n.im.complete && n.im.naturalWidth) {
          ctx.save(); ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 7); ctx.closePath(); ctx.clip();
          ctx.drawImage(n.im, n.x - r, n.y - r, r * 2, r * 2); ctx.restore();
          ctx.beginPath(); ctx.arc(n.x, n.y, r + 1.5, 0, 7); ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.stroke();
        } else {
          ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 7); ctx.fillStyle = n.root ? ink : col; ctx.fill();
          ctx.lineWidth = 2; ctx.strokeStyle = bg; ctx.stroke();
        }
        if (n.sev === "critical" || n.sev === "high") {
          ctx.beginPath(); ctx.arc(n.x, n.y, r + 5, 0, 7); ctx.strokeStyle = n.sev === "critical" ? "#ef4444" : "#f97316"; ctx.lineWidth = 1.5; ctx.stroke();
        }
        const near = hover && (n === hover || L.some((l) => (l.s === hover && l.t === n) || (l.t === hover && l.s === n)));
        if (n.root || near || n.deg > 2 || n.im || N.length <= 45) {
          ctx.fillStyle = n.root || near ? ink : muted;
          ctx.font = `${n.root ? "600 13px" : "12px"} ${mono}`;
          ctx.fillText(n.label.length > 40 ? `${n.label.slice(0, 38)}…` : n.label, n.x + r + 6, n.y + 4);
        }
      });
      ctx.restore();
      requestAnimationFrame(draw);
    };
    const at = (ev: MouseEvent): [SimNode | null, number, number] => {
      const b = cv.getBoundingClientRect();
      const x = (ev.clientX - b.left - ox) / sc, y = (ev.clientY - b.top - oy) / sc;
      let best: SimNode | null = null, bd = 400;
      N.forEach((n) => { if (!vis(n)) return; const d = (n.x - x) ** 2 + (n.y - y) ** 2; if (d < Math.max(bd, rad(n) ** 2)) { bd = d; best = n; } });
      return [best, x, y];
    };
    const onMove = (ev: MouseEvent) => {
      const [n, x, y] = at(ev);
      if (drag) { drag.x = x; drag.y = y; alpha = Math.max(alpha, 0.25); }
      else if (pan) { ox += ev.movementX; oy += ev.movementY; }
      else if (n !== hover) {
        hover = n;
        setInfo(n ? { node: n, links: L.filter((l) => l.s === n || l.t === n).slice(0, 8) } : null);
      }
    };
    const onDown = (ev: MouseEvent) => { touched = true; const [n] = at(ev); if (n) { drag = n; n.fixed = false; } else pan = true; cv.style.cursor = "grabbing"; };
    const onUp = () => { drag = null; pan = false; cv.style.cursor = "grab"; };
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault(); touched = true;
      const f = ev.deltaY < 0 ? 1.1 : 0.9, b = cv.getBoundingClientRect(), mx = ev.clientX - b.left, my = ev.clientY - b.top;
      ox = mx - (mx - ox) * f; oy = my - (my - oy) * f; sc *= f;
    };
    cv.addEventListener("mousemove", onMove);
    cv.addEventListener("mousedown", onDown);
    window.addEventListener("mouseup", onUp);
    cv.addEventListener("wheel", onWheel, { passive: false });
    window.addEventListener("resize", size);
    requestAnimationFrame(draw);
    return () => {
      run = false;
      cv.removeEventListener("mousemove", onMove);
      cv.removeEventListener("mousedown", onDown);
      window.removeEventListener("mouseup", onUp);
      cv.removeEventListener("wheel", onWheel);
      window.removeEventListener("resize", size);
    };
  }, [nodes, edges, colors]);

  return (
    <div className="graph-grid relative h-[clamp(520px,70vh,820px)] overflow-hidden border-t border-line/60">
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full cursor-grab" />
      <span className="pointer-events-none absolute right-4 top-3.5 rounded-full border border-line bg-card/80 px-3 py-1.5 font-mono text-xs text-muted">dashed = low confidence</span>
      {info && (
        <div className="pointer-events-none absolute bottom-4 left-4 max-w-[420px] rounded-2xl border border-line bg-card/95 px-3.5 py-3 text-[13.5px]">
          <div className="font-semibold text-fg-strong">{info.node.label}</div>
          <div className="mb-1.5 font-mono text-xs text-faint">{info.node.kind} · {info.node.deg} link(s)</div>
          {info.links.map((l, i) => (
            <div key={i} className="truncate font-mono text-xs text-muted">
              {l.s === info.node ? `→ ${l.e.rel} ${l.t.label}` : `← ${l.e.rel} ${l.s.label}`}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

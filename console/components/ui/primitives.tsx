"use client";

import { ArrowUpRight } from "lucide-react";
import type { CSSProperties, ReactNode } from "react";
import { cap, cx, initials, safeImg, safeUrl, splitNode } from "@/lib/format";
import { CONF_COLOR, KIND_FALLBACK, SEV_COLOR, STATUS_COLOR } from "@/lib/theme";
import type { Confidence, Severity } from "@/lib/types";

const tint = (c: string) => ({ "--c": c }) as CSSProperties;

export function Panel({ title, aside, children, flat, className }: {
  title?: ReactNode; aside?: ReactNode; children: ReactNode; flat?: boolean; className?: string;
}) {
  return (
    <section className={cx("panel animate-fade-in", flat && "flat", className)}>
      {title != null && (
        <div className="panel-head">
          <h3 className="flex items-center gap-2.5 text-[17px] font-semibold text-fg-strong">{title}</h3>
          {aside != null && <div className="font-mono text-[13px] text-faint">{aside}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Tile({ icon, label, value, sub, color }: {
  icon?: ReactNode; label: string; value: ReactNode; sub: string; color?: string;
}) {
  return (
    <div className="tile animate-fade-in">
      <div className="flex items-center gap-3 text-[15px] text-muted">
        {icon && <span className="tile-ico">{icon}</span>}
        {label}
      </div>
      <div className="mt-3 text-[40px] font-bold leading-tight tracking-tight text-fg-strong tabular-nums" style={color ? { color } : undefined}>
        {value}
      </div>
      <div className="mt-1.5 font-mono text-[13px] text-faint">{sub}</div>
    </div>
  );
}

export function SevPill({ s, sm }: { s: Severity; sm?: boolean }) {
  return <span className={cx("pill", sm && "sm")} style={tint(SEV_COLOR[s])}>{cap(s)}</span>;
}

export function ConfPill({ c, sm }: { c: Confidence; sm?: boolean }) {
  if (!c) return <span className="font-mono text-faint">–</span>;
  return <span className={cx("pill", sm && "sm")} style={tint(CONF_COLOR[c] ?? CONF_COLOR.low)}>{c}</span>;
}

export function StatusPill({ st }: { st: string }) {
  return <span className="pill sm" style={tint(STATUS_COLOR[st] ?? STATUS_COLOR.skipped)}>{st}</span>;
}

export function Dot({ color, pulse }: { color: string; pulse?: boolean }) {
  return (
    <span
      className={cx("inline-block h-2 w-2 shrink-0 rounded-full", pulse && "animate-pulse-soft")}
      style={{ background: color, boxShadow: `0 0 0 3px ${color}33` }}
    />
  );
}

export function Avatar({ src, label, size = 30, rounded = "full", className }: {
  src?: string; label?: string; size?: number; rounded?: "full" | "xl"; className?: string;
}) {
  const ok = safeImg(src);
  const shape = rounded === "full" ? "rounded-full" : "rounded-2xl";
  if (ok) {
    return (
      <img src={ok} alt="" loading="lazy" referrerPolicy="no-referrer" width={size} height={size}
        className={cx("shrink-0 border border-line bg-card2 object-cover", shape, className)}
        style={{ width: size, height: size }} />
    );
  }
  if (!label) return null;
  return (
    <span className={cx("grid shrink-0 place-items-center bg-card2 font-semibold", shape, className)}
      style={{ width: size, height: size, fontSize: Math.max(11, size * 0.36) }}>
      {initials(label)}
    </span>
  );
}

export function ExtLink({ href }: { href?: string }) {
  const ok = safeUrl(href);
  if (!ok) return null;
  return (
    <a href={ok} target="_blank" rel="noopener noreferrer" title="open"
      className="ml-1.5 inline-grid h-[22px] w-[22px] place-items-center rounded-md border border-line align-[1px] text-muted transition hover:border-fg/35 hover:text-fg">
      <ArrowUpRight size={12} />
    </a>
  );
}

export function Entity({ id, colors }: { id: string; colors: Record<string, string> }) {
  const { kind, value } = splitNode(id);
  return (
    <span className="inline-flex min-w-0 max-w-full items-center gap-1.5" title={id}>
      <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: colors[kind] ?? KIND_FALLBACK }} />
      <span className="truncate">{value}</span>
      <span className="shrink-0 font-mono text-[12px] text-faint">{kind}</span>
    </span>
  );
}

export function PageHeader({ crumb, title, sub, img, purpose, actions }: {
  crumb: string; title: string; sub: string; img?: string; purpose?: string; actions?: ReactNode;
}) {
  return (
    <div className="animate-fade-in">
      <div className="font-mono text-sm text-muted">{crumb}</div>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <h1 className="mt-2.5 flex items-center gap-4 text-[38px] font-bold leading-tight tracking-tight text-fg-strong">
            {img && <Avatar src={img} size={48} />}
            <span className="truncate">{title}</span>
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-2.5 font-mono text-[14.5px] text-muted">
            <span className="live-dot" />
            {sub}
          </div>
          {purpose && <div className="mt-1.5 font-mono text-[13px] text-faint">purpose: {purpose}</div>}
        </div>
        {actions}
      </div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-6 py-7 font-mono text-[13.5px] text-faint">{children}</div>;
}

export function Bar({ value, max }: { value: number; max: number }) {
  return <div className="bar"><i style={{ width: `${max ? Math.min(100, (value / max) * 100) : 0}%` }} /></div>;
}

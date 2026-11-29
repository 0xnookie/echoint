"use client";

import { useState } from "react";
import { cap, cx, SEVERITIES } from "@/lib/format";
import { SEV_COLOR } from "@/lib/theme";
import type { Severity } from "@/lib/types";

/** Severity donut with a hoverable legend (Redstrike dashboard style). */
export function SeverityDonut({ counts, total, label = "findings" }: {
  counts: Record<Severity, number>; total: number; label?: string;
}) {
  const [hover, setHover] = useState<Severity | null>(null);
  const R = 52;
  const C = 2 * Math.PI * R;
  const sum = total || 1;
  let offset = 0;
  const segs = SEVERITIES.filter((s) => counts[s] > 0).map((s) => {
    const len = (counts[s] / sum) * C;
    const dash = Math.max(len - 5, 1);
    const seg = { s, dash, offset };
    offset += len;
    return seg;
  });
  return (
    <div className="flex flex-wrap items-center gap-7">
      <svg viewBox="0 0 140 140" width={170} height={170} className="shrink-0">
        <circle cx={70} cy={70} r={R} fill="none" stroke="rgb(var(--fg) / .08)" strokeWidth={14} />
        {segs.map(({ s, dash, offset: off }) => (
          <circle key={s} cx={70} cy={70} r={R} fill="none" stroke={SEV_COLOR[s]} strokeWidth={14} strokeLinecap="round"
            strokeDasharray={`${dash} ${C - dash}`} strokeDashoffset={-off} transform="rotate(-90 70 70)"
            opacity={hover && hover !== s ? 0.28 : 1} style={{ transition: "opacity .15s" }}
            onMouseEnter={() => setHover(s)} onMouseLeave={() => setHover(null)} />
        ))}
        <text x={70} y={72} textAnchor="middle" fill="rgb(var(--fg-strong))" fontSize={28} fontWeight={700}>
          {hover ? counts[hover] : total}
        </text>
        <text x={70} y={92} textAnchor="middle" fill="rgb(var(--muted))" fontSize={11}>
          {hover ?? label}
        </text>
      </svg>
      <div className="min-w-[180px] max-w-[300px] flex-1">
        {SEVERITIES.map((s) => (
          <div key={s} onMouseEnter={() => setHover(s)} onMouseLeave={() => setHover(null)}
            className={cx("my-1.5 flex items-center gap-2.5 text-[14.5px] transition-opacity", hover && hover !== s && "opacity-45")}>
            <i className="h-[11px] w-[11px] rounded-[3px]" style={{ background: SEV_COLOR[s] }} />
            {cap(s)}
            <b className="ml-auto pl-4 font-mono text-[13px] font-medium text-muted">
              {counts[s]} · {Math.round((counts[s] / sum) * 100)}%
            </b>
          </div>
        ))}
      </div>
    </div>
  );
}

"use client";

import { Minus, Plus, RefreshCw } from "lucide-react";
import type { ReactNode } from "react";
import { useConsole } from "@/lib/store";
import type { CaseView, ChangeRow } from "@/lib/types";
import { Empty, PageHeader, Panel, SevPill, Tile } from "@/components/ui/primitives";

function Rows({ rows, empty, extra }: { rows: ChangeRow[]; empty: string; extra?: (r: ChangeRow) => ReactNode }) {
  const { query } = useConsole();
  const q = query.toLowerCase();
  const shown = rows.filter((r) => !q || `${r.k} ${r.v} ${r.d} ${r.t}`.toLowerCase().includes(q));
  if (!shown.length) return <Empty>{empty}</Empty>;
  return (
    <div className="rows">
      {shown.map((r, i) => (
        <div key={i}>
          <SevPill s={r.s} sm />
          <div className="min-w-0 flex-1">
            <div className="truncate text-[15px] text-fg-strong">{r.v}</div>
            <div className="mt-0.5 truncate font-mono text-[12.5px] text-faint">
              {[r.k, r.t && `via ${r.t}`, r.d].filter(Boolean).join(" · ")}
            </div>
          </div>
          {extra?.(r)}
        </div>
      ))}
    </div>
  );
}

/** What the newest scan of the case's target added, removed or changed versus the previous scan. */
export function ChangesView({ v }: { v: CaseView }) {
  const c = v.changes;
  if (!c) {
    return (
      <>
        <PageHeader crumb="echoint / changes" title="Changes" sub="needs two scans of the same target in this case" />
        <div className="mt-8"><Panel><Empty>Run the same scan again later (e.g. a monthly self-audit) to see what changed.</Empty></Panel></div>
      </>
    );
  }
  const hot = c.added.filter((r) => r.s === "critical" || r.s === "high").length;
  return (
    <>
      <PageHeader crumb="echoint / changes" title="Changes since the last scan" purpose={v.purpose}
        sub={`${c.from} → ${c.to} · ${c.added.length} new · ${c.removed.length} gone · ${c.changed.length} changed`} />
      <div className="mt-7 grid gap-[22px] sm:grid-cols-3">
        <Tile icon={<Plus size={18} />} label="New" value={c.added.length} sub={hot ? `${hot} high or critical` : "since the previous scan"}
          color={hot ? "#ef4444" : undefined} />
        <Tile icon={<Minus size={18} />} label="Gone" value={c.removed.length} sub="no longer found" />
        <Tile icon={<RefreshCw size={18} />} label="Changed" value={c.changed.length} sub="severity or confidence" />
      </div>
      <div className="mt-[22px] grid gap-[22px] xl:grid-cols-2">
        <Panel title="New findings" aside={c.added.length}><Rows rows={c.added} empty="nothing new" /></Panel>
        <Panel title="Gone" aside={c.removed.length}><Rows rows={c.removed} empty="nothing disappeared" /></Panel>
      </div>
      {c.changed.length > 0 && (
        <div className="mt-[22px]">
          <Panel title="Changed" aside={c.changed.length}>
            <Rows rows={c.changed} empty="" extra={(r) => (
              <span className="whitespace-nowrap font-mono text-[12px] text-faint">
                {r.was && r.was !== r.s ? `${r.was} → ${r.s}` : ""}
                {r.conf && r.conf[0] !== r.conf[1] ? ` confidence ${r.conf[0] || "–"} → ${r.conf[1] || "–"}` : ""}
              </span>
            )} />
          </Panel>
        </div>
      )}
    </>
  );
}

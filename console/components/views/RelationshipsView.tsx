"use client";

import { useState } from "react";
import { atLeast, cx } from "@/lib/format";
import { useConsole } from "@/lib/store";
import type { CaseView, Confidence } from "@/lib/types";
import { ConfPill, Entity, PageHeader } from "@/components/ui/primitives";

export function RelationshipsView({ v }: { v: CaseView }) {
  const { query } = useConsole();
  const [explicitOnly, setExplicitOnly] = useState(false);
  const [minConf, setMinConf] = useState<Confidence>("");
  const q = query.toLowerCase();
  const rows = v.relations.filter((r) => (!explicitOnly || r.x) && (!minConf || atLeast(r.c, minConf))
    && (!q || `${r.s} ${r.r} ${r.d} ${r.e}`.toLowerCase().includes(q)));
  return (
    <>
      <PageHeader crumb="echoint / relationships" title="Relationships" purpose={v.purpose}
        sub={`${v.relations.length} edges · ${v.relations.filter((r) => r.x).length} explicit · confidence-scored`} />
      <div className="my-6 flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex gap-0.5 rounded-full border border-line p-1">
          {([["All edges", false], ["Explicit only", true]] as const).map(([label, val]) => (
            <button key={label} onClick={() => setExplicitOnly(val)}
              className={cx("h-[34px] rounded-full px-4 text-[14.5px]", explicitOnly === val ? "bg-brand font-medium text-brand-fg" : "text-muted")}>{label}</button>
          ))}
        </div>
        <select className="h-[42px] rounded-xl border border-line bg-card px-3" value={minConf} onChange={(e) => setMinConf(e.target.value as Confidence)}>
          <option value="">Any confidence</option><option value="medium">Medium+</option><option value="high">High+</option>
        </select>
      </div>
      <section className="panel flat animate-fade-in">
        <div className="scroll-thin overflow-x-auto">
          <table className="tbl">
            <thead><tr><th>From</th><th>Relation</th><th>To</th><th>Confidence</th><th>Evidence</th></tr></thead>
            <tbody>
              {rows.slice(0, 800).map((r, i) => (
                <tr key={i}>
                  <td className="max-w-[360px]"><Entity id={r.s} colors={v.colors} /></td>
                  <td className="whitespace-nowrap font-mono text-muted">
                    {r.r}
                    {(r.w || r.rt) && (
                      <div className="mt-0.5 text-[11.5px] text-faint">{[r.w, r.rt && `${r.rt} role`].filter(Boolean).join(" · ")}</div>
                    )}
                  </td>
                  <td className="max-w-[360px]"><Entity id={r.d} colors={v.colors} /></td>
                  <td><ConfPill c={r.c} /></td>
                  <td className="font-mono text-[12.5px] text-faint">{r.e || (r.x ? "" : "derived from findings")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="px-6 py-4 font-mono text-[13px] text-faint">Showing {Math.min(rows.length, 800)} of {rows.length}</div>
      </section>
    </>
  );
}

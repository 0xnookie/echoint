"use client";

import { useState } from "react";
import { KIND_FALLBACK } from "@/lib/theme";
import type { CaseView } from "@/lib/types";
import { ForceGraph } from "@/components/graph/ForceGraph";
import { PageHeader } from "@/components/ui/primitives";

export function GraphView({ v }: { v: CaseView }) {
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const kinds = Array.from(new Set(v.graph.nodes.map((n) => n.kind)));
  const toggle = (k: string) => setHidden((cur) => {
    const next = new Set(cur);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    return next;
  });
  return (
    <>
      <PageHeader crumb="echoint / graph" title="Entity graph" purpose={v.purpose}
        sub={`${v.graph.nodes.length} entities · ${v.graph.edges.length} edges shown · drag to move, scroll to zoom`} />
      <section className="panel flat mt-7 animate-fade-in">
        <div className="flex flex-wrap gap-2 px-6 pb-4 pt-5">
          {kinds.map((k) => (
            <button key={k} className="chip" aria-pressed={!hidden.has(k)} onClick={() => toggle(k)}>
              <i className="h-2 w-2 rounded-full" style={{ background: v.colors[k] ?? KIND_FALLBACK }} />
              {k}
              <b className="font-mono text-[12.5px] font-medium text-faint">{v.graph.nodes.filter((n) => n.kind === k).length}</b>
            </button>
          ))}
        </div>
        <ForceGraph nodes={v.graph.nodes} edges={v.graph.edges} colors={v.colors} hidden={hidden} />
      </section>
    </>
  );
}

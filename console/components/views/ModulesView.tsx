"use client";

import type { CaseView } from "@/lib/types";
import { PageHeader, StatusPill } from "@/components/ui/primitives";

export function ModulesView({ v }: { v: CaseView }) {
  const failed = v.modules.filter((m) => m.st === "error" || m.st === "timeout").length;
  const skipped = v.modules.filter((m) => m.st === "skipped").length;
  return (
    <>
      <PageHeader crumb="echoint / modules" title="Modules" purpose={v.purpose}
        sub={`${v.modules.length} modules · ${failed} failed · ${skipped} skipped · ${v.duration}s`} />
      <section className="panel flat mt-7 animate-fade-in">
        <div className="scroll-thin overflow-x-auto">
          <table className="tbl">
            <thead><tr><th>Module</th><th>Status</th><th>Findings</th><th>Time</th><th>Notes</th></tr></thead>
            <tbody>
              {v.modules.map((m, i) => (
                <tr key={i}>
                  <td className="whitespace-nowrap font-mono font-semibold text-fg-strong">{m.n}</td>
                  <td><StatusPill st={m.st} /></td>
                  <td className="font-mono">{m.f}</td>
                  <td className="font-mono text-muted">{m.t}s</td>
                  <td className="font-mono text-[12.5px] text-faint">{m.e}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

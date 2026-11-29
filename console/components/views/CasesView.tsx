"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Check, FolderOpen, Search } from "lucide-react";
import { cx, timeAgo } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { SEV_COLOR } from "@/lib/theme";
import type { Severity } from "@/lib/types";
import { Avatar, Dot, PageHeader, Panel } from "@/components/ui/primitives";

const SEVS: Severity[] = ["critical", "high", "medium", "low"];

/** All cases in the cases folder - pick one to make it the active context (like Engagements). */
export function CasesView() {
  const router = useRouter();
  const { cases, activeId, setActiveId, root, state } = useConsole();
  const [q, setQ] = useState("");
  const shown = cases.filter((c) => !q || `${c.title} ${c.type} ${c.purpose ?? ""}`.toLowerCase().includes(q.toLowerCase()));
  const open = (id: string) => {
    setActiveId(id);
    router.push("/");
  };
  return (
    <>
      <PageHeader crumb="echoint / cases" title="Cases"
        sub={`${cases.length} case${cases.length === 1 ? "" : "s"} · ${root || "no cases folder"}`} />
      <div className="my-6 flex flex-wrap items-center justify-between gap-3">
        <label className="flex h-[42px] w-full max-w-md items-center gap-2.5 rounded-xl border border-line bg-card px-3">
          <Search size={16} className="text-muted" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter cases…" className="flex-1 bg-transparent outline-none placeholder:text-faint" />
        </label>
        <span className="font-mono text-[13px] text-faint">add a case: echoint person &quot;Name&quot; -o cases/&lt;name&gt;/01.json</span>
      </div>
      {state === "ready" && (
        <div className="grid gap-5 md:grid-cols-2 2xl:grid-cols-3">
          {shown.map((c) => {
            const active = c.id === activeId;
            const sev = c.severity;
            return (
              <Panel key={c.id} flat className={cx("transition", active && "ring-1 ring-fg/25")}>
                <div className="flex items-start gap-4 p-5">
                  <Avatar src={c.face} label={c.title} size={52} rounded="xl" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <h3 className="truncate text-lg font-semibold text-fg-strong">{c.title}</h3>
                      {active && <span className="pill sm" style={{ ["--c" as string]: "#22c55e" }}>active</span>}
                    </div>
                    <div className="mt-0.5 flex items-center gap-2 font-mono text-[12.5px] text-muted">
                      <Dot color={c.error ? "#ef4444" : c.partial ? "#eab308" : "#3b82f6"} />
                      {c.type} · {c.scans ?? 1} scan{(c.scans ?? 1) === 1 ? "" : "s"} · updated {timeAgo(c.updated)}
                    </div>
                    {c.purpose && <div className="mt-2 line-clamp-2 text-[13.5px] text-muted">{c.purpose}</div>}
                    {(c.subject || c.retain_until) && (
                      <div className="mt-1.5 flex flex-wrap gap-x-3 font-mono text-[12px] text-faint">
                        {c.subject && <span>subject: {c.subject}</span>}
                        {c.retain_until && (
                          <span className={c.expired ? "text-red-500" : ""}>
                            {c.expired ? `retention expired ${c.retain_until}` : `keep until ${c.retain_until}`}
                          </span>
                        )}
                        {typeof c.changes === "number" && c.changes > 0 && <span>{c.changes} new since last scan</span>}
                      </div>
                    )}
                    {c.error && <div className="mt-2 font-mono text-[12.5px] text-red-500">{c.error}</div>}
                  </div>
                </div>
                {!c.error && (
                  <div className="grid grid-cols-4 border-t border-line text-center">
                    {[["findings", c.findings], ["entities", c.entities], ["relations", c.relations], ["exposure", c.score]].map(([k, v]) => (
                      <div key={k as string} className="border-l border-line py-3 first:border-l-0">
                        <div className="text-xl font-bold tabular-nums text-fg-strong">{v ?? 0}</div>
                        <div className="font-mono text-[11.5px] text-faint">{k}</div>
                      </div>
                    ))}
                  </div>
                )}
                <div className="flex items-center justify-between gap-3 border-t border-line px-5 py-3">
                  <div className="flex gap-3 font-mono text-[12.5px]">
                    {sev && SEVS.map((s) => (
                      <span key={s} style={{ color: SEV_COLOR[s] }} className="font-semibold">{s[0].toUpperCase()}{sev[s]}</span>
                    ))}
                  </div>
                  <button onClick={() => open(c.id)} disabled={!!c.error}
                    className={cx("inline-flex h-9 items-center gap-2 rounded-full px-4 text-sm font-medium transition",
                      active ? "border border-line text-muted hover:text-fg" : "bg-brand text-brand-fg hover:opacity-90", c.error && "opacity-40")}>
                    {active ? <><Check size={14} /> Open</> : <><FolderOpen size={14} /> Switch</>}
                    <ArrowRight size={14} />
                  </button>
                </div>
              </Panel>
            );
          })}
        </div>
      )}
      {state === "ready" && !shown.length && <div className="mt-10 text-center font-mono text-sm text-faint">No case matches the filter.</div>}
      {state !== "ready" && (
        <div className="mt-10 text-center font-mono text-sm text-faint">
          {state === "loading" ? "loading cases…" : "Start the console with `echoint console --cases <folder>` to list cases."}
        </div>
      )}
    </>
  );
}

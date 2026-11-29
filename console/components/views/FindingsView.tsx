"use client";

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Search } from "lucide-react";
import { atLeast, cap, countBySeverity, cx, matchQuery, SEVERITIES } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { GROUPS, SEV_COLOR } from "@/lib/theme";
import type { CaseView, Confidence, Severity } from "@/lib/types";
import { Avatar, ConfPill, ExtLink, PageHeader, SevPill } from "@/components/ui/primitives";

const PAGE = 250;

export function FindingsView({ v, group, title, top }: {
  v: CaseView; group?: keyof typeof GROUPS; title: string; top?: ReactNode;
}) {
  const { query, setQuery } = useConsole();
  const base = useMemo(() => (group ? v.findings.filter((f) => GROUPS[group].includes(f.k)) : v.findings), [v, group]);
  const [sev, setSev] = useState<Set<Severity>>(new Set(SEVERITIES));
  const [kind, setKind] = useState("");
  const [conf, setConf] = useState<Confidence>("");
  const [limit, setLimit] = useState(PAGE);
  useEffect(() => { setKind(""); setLimit(PAGE); }, [v, group]);

  const counts = countBySeverity(base);
  const kinds = useMemo(() => Array.from(new Set(base.map((f) => f.k))), [base]);
  const rows = base.filter((f) => sev.has(f.s) && (!kind || f.k === kind) && (!conf || (f.c && atLeast(f.c, conf))) && matchQuery(f, query));
  const pivot = rows.some((f) => f.t);
  const toggle = (s: Severity) => setSev((cur) => {
    const next = new Set(cur);
    if (next.has(s)) next.delete(s);
    else next.add(s);
    return next;
  });
  const sel = "h-[42px] rounded-xl border border-line bg-card px-3 text-[14.5px]";

  return (
    <>
      <PageHeader crumb={`echoint / ${title.toLowerCase()}`} title={title} purpose={v.purpose}
        sub={`${base.length} findings · ${counts.critical} critical · ${counts.high} high`} />
      {top}
      <div className="my-6 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {SEVERITIES.filter((s) => counts[s]).map((s) => (
            <button key={s} aria-pressed={sev.has(s)} onClick={() => toggle(s)} className="chip">
              <i className="h-2 w-2 rounded-full" style={{ background: SEV_COLOR[s] }} />
              {cap(s)} <b className="font-mono text-[12.5px] font-medium text-faint">{counts[s]}</b>
            </button>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          <label className="flex h-[42px] items-center gap-2 rounded-xl border border-line bg-card px-3">
            <Search size={15} className="text-muted" />
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter…" className="w-40 bg-transparent outline-none placeholder:text-faint" />
          </label>
          <select className={sel} value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">All kinds</option>
            {kinds.map((k) => <option key={k} value={k}>{(v.kindTitles[k] ?? k)} ({base.filter((f) => f.k === k).length})</option>)}
          </select>
          <select className={sel} value={conf} onChange={(e) => setConf(e.target.value as Confidence)}>
            <option value="">Any confidence</option>
            <option value="medium">Medium+</option>
            <option value="high">High+</option>
          </select>
        </div>
      </div>
      <section className="panel flat animate-fade-in">
        <div className="scroll-thin overflow-x-auto">
          <table className="tbl">
            <thead><tr><th>Kind</th><th>Finding</th><th>Severity</th><th>Confidence</th>{pivot && <th>Target</th>}<th>Sources</th></tr></thead>
            <tbody>
              {rows.slice(0, limit).map((f, i) => (
                <tr key={i} className="sev" style={{ ["--c" as string]: SEV_COLOR[f.s] }}>
                  <td className="whitespace-nowrap font-mono text-[12.5px] text-muted">{f.k}</td>
                  <td>
                    <div className="flex items-center gap-3">
                      <Avatar src={f.a} size={30} />
                      <div className="min-w-0">
                        <div className="break-words text-[15px] text-fg-strong">{f.v}<ExtLink href={f.u} /></div>
                        {f.d && <div className="mt-1 max-w-[820px] break-words font-mono text-[12.5px] text-faint">{f.d}</div>}
                      </div>
                    </div>
                  </td>
                  <td><SevPill s={f.s} /></td>
                  <td><ConfPill c={f.c} /></td>
                  {pivot && <td className="max-w-[220px] truncate font-mono text-[12px] text-faint">{f.t || "—"}</td>}
                  <td className="font-mono text-[12px] text-faint">{f.src.join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="flex items-center justify-between px-6 py-4 font-mono text-[13px] text-faint">
          <span>Showing {Math.min(rows.length, limit)} of {rows.length}</span>
          {rows.length > limit ? (
            <button className="rounded-full border border-line px-4 py-1.5 text-fg hover:border-fg/30" onClick={() => setLimit((l) => l + 500)}>Show more</button>
          ) : <span className={cx(query && "text-fg")}>{query ? `filter: "${query}"` : `${v.findings.length} total`}</span>}
        </div>
      </section>
    </>
  );
}

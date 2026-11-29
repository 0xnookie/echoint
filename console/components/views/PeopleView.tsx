"use client";

import { useMemo, useState } from "react";
import { Search, UsersRound } from "lucide-react";
import { cap, cx } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { PERSON_STATUS_COLOR } from "@/lib/theme";
import type { CaseView, PersonRow } from "@/lib/types";
import { Avatar, ConfPill, Dot, Empty, ExtLink, PageHeader, Panel, Tile } from "@/components/ui/primitives";
import { CredentialsPanel, ExposurePill } from "./Credentials";

type Filter = "all" | "current" | "former" | "unknown" | "exposed";

const span = (p: PersonRow) =>
  p.status === "former" ? [p.first, p.last].filter(Boolean).join(" → ") || "–"
    : p.first && p.first !== p.last ? `since ${p.first}` : p.last || "–";

export function PeopleView({ v }: { v: CaseView }) {
  const { query, setQuery } = useConsole();
  const [filter, setFilter] = useState<Filter>("all");
  const all = useMemo(() => v.people?.rows ?? [], [v]);
  const n = (f: Filter) => all.filter((p) => (f === "exposed" ? p.exposure.length > 0 : p.status === f)).length;
  const q = query.toLowerCase();
  const rows = all.filter((p) =>
    (filter === "all" || (filter === "exposed" ? p.exposure.length > 0 : p.status === filter)) &&
    (!q || [p.name, p.role, p.org, ...p.emails.map((e) => e.v)].join(" ").toLowerCase().includes(q)));
  const org = all.find((p) => p.org)?.org ?? v.target;

  return (
    <>
      <PageHeader crumb="echoint / people" title={`People at ${org}`} purpose={v.purpose}
        sub={`${all.length} people · ${n("current")} current · ${n("former")} former · ${n("exposed")} with leaked credentials`} />

      <div className="mt-7 grid gap-[22px] sm:grid-cols-2 xl:grid-cols-4">
        <Tile label="Current staff" value={n("current")} sub="live team page, recent profiles" color={PERSON_STATUS_COLOR.current} />
        <Tile label="Former staff" value={n("former")} sub="archived team pages, ex- titles" />
        <Tile label="Leaked credentials" value={n("exposed")} sub="people whose work address leaked"
          color={n("exposed") ? "#ef4444" : undefined} />
        <Tile label="Address pattern" value={<span className="font-mono text-[22px]">{v.people?.pattern ? v.people.pattern.split("@")[0] : "–"}</span>}
          sub={v.people?.pattern ? `@${v.people.domain} · from known addresses` : "no personal address seen yet"} />
      </div>

      <div className="my-6 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {(["all", "current", "former", "unknown", "exposed"] as Filter[]).filter((f) => f === "all" || n(f)).map((f) => (
            <button key={f} aria-pressed={filter === f} onClick={() => setFilter(f)} className="chip">
              {f !== "all" && <i className="h-2 w-2 rounded-full" style={{ background: f === "exposed" ? "#ef4444" : PERSON_STATUS_COLOR[f] }} />}
              {f === "exposed" ? "Leaked credentials" : cap(f)}
              <b className="font-mono text-[12.5px] font-medium text-faint">{f === "all" ? all.length : n(f)}</b>
            </button>
          ))}
        </div>
        <label className="flex h-[42px] items-center gap-2 rounded-xl border border-line bg-card px-3">
          <Search size={15} className="text-muted" />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Name, role, address…"
            className="w-48 bg-transparent outline-none placeholder:text-faint" />
        </label>
      </div>

      <Panel title={<><UsersRound size={17} className="text-muted" />Staff</>} aside={rows.length}>
        {rows.length ? (
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead>
                <tr><th>Person</th><th>Status / confidence</th><th>Seen / sources</th><th>Work address</th><th>Credentials</th></tr>
              </thead>
              <tbody>
                {rows.map((p) => (
                  <tr key={p.name}>
                    <td>
                      <div className="flex min-w-[220px] items-center gap-3">
                        <Avatar src={p.img} label={p.name} size={36} />
                        <div className="min-w-0">
                          <div className="flex items-center font-medium text-fg-strong"><span className="truncate">{p.name}</span><ExtLink href={p.u} /></div>
                          <div className="truncate text-[13.5px] text-muted">{p.role || "–"}</div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <span className="inline-flex cursor-help items-center gap-2 text-[14px]" title={p.basis || undefined}><Dot color={PERSON_STATUS_COLOR[p.status] ?? "#94a3b8"} />{p.status}</span>
                      <div className="mt-1.5"><ConfPill c={p.c} sm /></div>
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="font-mono text-[13px] text-faint">{span(p)}</div>
                      <div className="mt-0.5 text-[12px] text-faint">{p.src.join(", ")}</div>
                    </td>
                    <td>
                      {p.emails.length ? p.emails.map((e) => (
                        <div key={e.v} className={cx("font-mono text-[13px]", e.p ? "text-faint" : "text-fg")}
                          title={e.p ? "probable: built from the address pattern, not verified" : `linked (${e.c})`}>
                          {e.v}{e.p && <span className="ml-1.5 text-[11.5px]">(probable)</span>}
                        </div>
                      )) : <span className="text-faint">–</span>}
                    </td>
                    <td>
                      {p.exposure.length ? (
                        <div className="flex flex-col gap-1">
                          {p.exposure.slice(0, 3).map((x, i) => (
                            <div key={i} className="flex min-w-[220px] flex-wrap items-center gap-x-2 gap-y-0.5" title={x.l}>
                              <ExposurePill e={x.e} sm />
                              <span className="text-[13px] text-muted">{x.b}{x.d ? ` · ${x.d.slice(0, 7)}` : ""}</span>
                            </div>
                          ))}
                        </div>
                      ) : <span className="font-mono text-[12.5px] text-faint">{p.emails.some((e) => !e.p) ? "none found" : "not checked"}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>{all.length ? "no one matches the filter" : "no staff found - run a domain scan with the employees module"}</Empty>}
        <div className="border-t border-line px-6 py-3 font-mono text-[12px] text-faint">
          {"current = on today's team page, a current profile title or the GitHub org · former = gone from today's team page or marked ex-/former · hover a status for its basis · leads, not facts"}
        </div>
      </Panel>

      {(v.credentials?.length ?? 0) > 0 && <div className="mt-[22px]"><CredentialsPanel v={v} /></div>}
    </>
  );
}

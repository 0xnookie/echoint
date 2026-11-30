"use client";

import { MapPin } from "lucide-react";
import { CONF_RANK, detailParts, matchQuery } from "@/lib/format";
import { useConsole } from "@/lib/store";
import type { CaseView } from "@/lib/types";
import { Avatar, ConfPill, Empty, ExtLink, PageHeader, Panel } from "@/components/ui/primitives";
import { faceOf } from "./OverviewView";

export function IdentityView({ v }: { v: CaseView }) {
  const { query } = useConsole();
  const id = v.identity;
  const face = faceOf(v);
  const accounts = v.findings
    .filter((f) => (f.k === "account" || f.k === "profile") && matchQuery(f, query))
    .sort((a, b) => (CONF_RANK[b.c] ?? -1) - (CONF_RANK[a.c] ?? -1) || Number(!!a.t) - Number(!!b.t));
  const mentions = v.findings.filter((f) => f.k === "url" && /mention/.test(f.d));
  return (
    <>
      <PageHeader crumb="echoint / identity" title={v.target} img={face?.img} purpose={v.purpose}
        sub={`${id.accounts} accounts · ${id.orgs.length} organisations · ${id.emails.length} emails`} />
      <div className="mb-[22px] mt-7 grid gap-[22px] lg:grid-cols-2">
        <Panel title="Organisations & roles" aside={id.orgs.length}>
          {id.orgs.length ? (
            <div className="rows">
              {id.orgs.map((o, i) => (
                <div key={i}>
                  <div className="min-w-0 flex-1">
                    <div className="text-[15px] text-fg-strong">{o.name}</div>
                    <div className="mt-1 break-words font-mono text-[12.5px] text-faint">{[o.role, o.rel, o.w, o.ev].filter(Boolean).join(" · ")}</div>
                    {o.rt && (
                      <span className="mt-1.5 inline-block rounded-md border border-line px-1.5 py-0.5 font-mono text-[11px] text-muted"
                        title={o.rt === "registered" ? "stated in an imprint or official register" : "how the organisation's own page describes the role"}>
                        {o.rt} role
                      </span>
                    )}
                  </div>
                  <ConfPill c={o.conf} />
                </div>
              ))}
            </div>
          ) : <Empty>none found</Empty>}
        </Panel>
        <Panel title="Emails & locations">
          {id.emails.length || id.locations.length ? (
            <div className="rows">
              {id.emails.map((e) => (
                <div key={e.v}>
                  <span className={`flex-1 font-mono${e.p ? " text-muted" : ""}`}
                        title={e.p ? "guessed from a common address format, not verified" : undefined}>
                    {e.v}{e.p && <span className="ml-1.5 text-[11.5px]">(guess)</span>}
                  </span>
                  <ConfPill c={e.c} />
                </div>
              ))}
              {id.locations.map((l) => (
                <div key={l}>
                  <MapPin size={15} className="text-muted" />
                  {id.maps?.[l] ? (
                    <a className="flex-1 hover:underline" href={id.maps[l]} target="_blank" rel="noopener noreferrer"
                       title="open in OpenStreetMap">{l} ↗</a>
                  ) : <span className="flex-1">{l}</span>}
                </div>
              ))}
            </div>
          ) : <Empty>none found</Empty>}
        </Panel>
      </div>
      <Panel title="Accounts & profiles" aside={accounts.length}>
        <div className="panel-body">
          {accounts.length ? (
            <div className="grid gap-4 [grid-template-columns:repeat(auto-fill,minmax(300px,1fr))]">
              {accounts.map((f, i) => {
                const parts = detailParts(f.d);
                return (
                  <div key={i} className="flex min-w-0 items-start gap-3.5 rounded-[18px] border border-fg/10 p-4">
                    <Avatar src={f.a} label={parts[0] || f.v} size={44} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2"><span className="truncate font-medium text-fg-strong">{parts[0] || f.k}</span><ConfPill c={f.c} sm /></div>
                      <div className="mt-1 flex items-center font-mono text-[12.5px] text-faint"><span className="truncate">{f.v}</span><ExtLink href={f.u} /></div>
                      <div className="mt-1.5 line-clamp-3 font-mono text-[12.5px] text-faint">{parts.slice(1, 5).join(" · ")}</div>
                      {f.t && <div className="mt-1 font-mono text-[12px] text-faint">via {f.t}</div>}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : <Empty>no accounts found</Empty>}
        </div>
      </Panel>
      {mentions.length > 0 && (
        <Panel title="Mentions on the web" aside={mentions.length} className="mt-[22px]">
          <div className="rows">
            {mentions.map((f, i) => (
              <div key={i}>
                <Avatar src={f.a} size={30} />
                <div className="min-w-0 flex-1"><div className="flex items-center text-[15px] text-fg-strong"><span className="truncate">{f.v}</span><ExtLink href={f.u} /></div>
                  <div className="mt-1 font-mono text-[12.5px] text-faint">{f.d}</div></div>
                <ConfPill c={f.c} />
              </div>
            ))}
          </div>
        </Panel>
      )}
    </>
  );
}

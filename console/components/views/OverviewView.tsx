"use client";

import Link from "next/link";
import { Bug, Gauge, Network, Waypoints } from "lucide-react";
import { countBySeverity } from "@/lib/format";
import { GROUPS, KIND_FALLBACK, PERSON_LIKE } from "@/lib/theme";
import type { CaseView } from "@/lib/types";
import { SeverityDonut } from "@/components/ui/Donut";
import { Avatar, Bar, ConfPill, Empty, Entity, PageHeader, Panel, SevPill, StatusPill, Tile } from "@/components/ui/primitives";
import { CredentialsPanel } from "./Credentials";

const ViewAll = ({ href }: { href: string }) => (
  <Link href={href} className="font-mono text-[13px] text-faint transition hover:text-fg">View all ↗</Link>
);

export const faceOf = (v: CaseView) => v.identity.avatars.find((a) => a.conf !== "low");

function IdentityPanel({ v }: { v: CaseView }) {
  const face = faceOf(v);
  const id = v.identity;
  return (
    <Panel title="Identity" aside={<ViewAll href="/identity/" />}>
      <div className="panel-body">
        <div className="flex items-start gap-5">
          {face ? <Avatar src={face.img} size={92} rounded="xl" /> : <Avatar label={v.target} size={92} rounded="xl" />}
          <div className="min-w-0 flex-1">
            <h4 className="truncate text-[21px] font-semibold text-fg-strong">{v.target}</h4>
            <div className="mt-0.5 font-mono text-[13px] text-faint">
              {[`${id.accounts} accounts`, `${id.emails.length} emails`, id.locations[0]].filter(Boolean).join(" · ")}
            </div>
            {id.orgs.slice(0, 4).map((o, i) => (
              <div key={i} className="mt-2 flex min-w-0 items-center gap-2.5">
                <span className="min-w-0 truncate" title={`${o.role || o.rel} ${o.name}`}>
                  <span className="text-fg-strong">{o.role || o.rel}</span>
                  <span className="text-faint">{o.role ? " @ " : " "}</span>
                  {o.name}
                </span>
                <ConfPill c={o.conf} sm />
              </div>
            ))}
            {!id.orgs.length && <div className="mt-2 text-faint">No employer or role found</div>}
          </div>
        </div>
        {id.avatars.length > 1 && (
          <div className="mt-5 flex flex-wrap gap-3">
            {id.avatars.slice(0, 8).map((a, i) => (
              <figure key={i} className="flex w-[70px] flex-col items-center gap-1" title={a.label}>
                <Avatar src={a.img} size={54}
                  className={a.conf === "high" || a.conf === "confirmed" ? "border-2 !border-green-500" : a.conf === "medium" ? "border-2 !border-yellow-500" : ""} />
                <figcaption className="w-full truncate text-center font-mono text-[11px] text-faint">{a.site}</figcaption>
              </figure>
            ))}
          </div>
        )}
      </div>
    </Panel>
  );
}

function SurfacePanel({ v }: { v: CaseView }) {
  const count = (k: string) => v.findings.filter((f) => f.k === k).length;
  const items: [string, number][] = [["Hosts", count("subdomain")], ["IP addresses", count("ip")], ["Open ports", count("port")],
    ["Technologies", count("tech")], ["Emails", count("email")], ["Interesting URLs", count("url")]];
  const max = Math.max(1, ...items.map((i) => i[1]));
  return (
    <Panel title="Attack surface">
      <div className="rows">
        {items.map(([k, n]) => (
          <div key={k}><div className="flex-1"><div className="flex justify-between"><span>{k}</span><span className="font-mono text-muted">{n}</span></div><Bar value={n} max={max} /></div></div>
        ))}
      </div>
    </Panel>
  );
}

export function OverviewView({ v }: { v: CaseView }) {
  const sev = countBySeverity(v.findings);
  const top = v.highlights.map((i) => v.findings[i]).filter(Boolean).slice(0, 7);
  const explicit = v.relations.filter((r) => r.x);
  const rels = (explicit.length ? explicit : v.relations).slice(0, 7);
  const kinds = v.kinds.slice(0, 7);
  const kmax = Math.max(1, ...kinds.map((k) => k.n));
  const mods = v.modules.filter((m) => m.st !== "skipped").sort((a, b) => b.f - a.f).slice(0, 7);
  const partial = v.modules.some((m) => m.st === "error" || m.st === "timeout");
  const face = faceOf(v);
  const exposure = GROUPS.exposure;
  return (
    <>
      <PageHeader crumb={`echoint / ${v.type} / ${v.target.toLowerCase()}`} title={v.target} img={face?.img} purpose={v.purpose}
        sub={`${v.type} footprint · ${v.findings.length} findings · ${v.graph.nodes.length} entities · ${v.relations.length} relations · exposure ${v.score}/100`} />
      {v.meta && (
        <div className="mt-1.5 flex flex-wrap gap-x-4 font-mono text-[12.5px] text-faint">
          <span>subject: {v.meta.subject}</span>
          {v.meta.authorisation && <span>authorisation: {v.meta.authorisation}</span>}
          {v.meta.legal_basis && <span>legal basis: {v.meta.legal_basis}</span>}
          {v.meta.retain_until && (
            <span className={v.meta.expired ? "text-red-500" : ""}>
              {v.meta.expired ? `retention expired ${v.meta.retain_until} - run echoint prune` : `keep until ${v.meta.retain_until}`}
            </span>
          )}
        </div>
      )}
      {v.changes && (v.changes.added.length > 0 || v.changes.removed.length > 0) && (
        <Link href="/changes/" className="mt-3 inline-flex items-center gap-2 font-mono text-[13px] text-muted hover:text-fg">
          {v.changes.added.length} new · {v.changes.removed.length} gone since the scan of {v.changes.from} →
        </Link>
      )}
      <div className="my-7 flex flex-wrap gap-3">
        <Link href="/graph/" className="inline-flex h-[42px] items-center rounded-full bg-brand px-5 font-medium text-brand-fg">Open entity graph</Link>
        <Link href="/findings/" className="inline-flex h-[42px] items-center rounded-full border border-line px-5 font-medium hover:border-fg/30">All findings</Link>
        {v.archive && <span className="inline-flex h-[42px] items-center rounded-full border border-line px-5 text-muted">Archived since {v.archive.first ?? "?"}</span>}
      </div>
      <div className="grid grid-cols-2 gap-[22px] md:grid-cols-3 2xl:grid-cols-6">
        <Tile icon={<Bug size={18} strokeWidth={1.6} />} label="Findings" value={v.findings.length} sub={`${v.sources} sources`} />
        <Tile label="Critical" value={sev.critical} sub="findings" color="var(--crit)" />
        <Tile label="High" value={sev.high} sub="findings" color="var(--high)" />
        <Tile icon={<Network size={18} strokeWidth={1.6} />} label="Entities" value={v.graph.nodes.length} sub="in graph" />
        <Tile icon={<Waypoints size={18} strokeWidth={1.6} />} label="Relations" value={v.relations.length} sub={`${v.relations.filter((r) => r.x).length} explicit`} />
        <Tile icon={<Gauge size={18} strokeWidth={1.6} />} label="Exposure" value={v.score} sub="score / 100"
          color={v.score >= 60 ? "var(--crit)" : v.score >= 30 ? "var(--high)" : undefined} />
      </div>
      <div className="mt-[22px] grid gap-[22px] lg:grid-cols-2 2xl:grid-cols-3 [&>*:nth-child(3)]:lg:col-span-2 [&>*:nth-child(3)]:2xl:col-span-1">
        {PERSON_LIKE.has(v.type) ? <IdentityPanel v={v} /> : <SurfacePanel v={v} />}
        <Panel title="Severity breakdown" aside="all findings">
          <div className="panel-body"><SeverityDonut counts={sev} total={v.findings.length} /></div>
        </Panel>
        <Panel title="Top issues" aside={<ViewAll href="/exposure/" />}>
          {top.length ? (
            <div className="rows">
              {top.map((f, i) => (
                <div key={i}><SevPill s={f.s} /><div className="min-w-0 flex-1"><div className="truncate text-[15px] text-fg-strong">{f.v}</div>
                  <div className="truncate font-mono text-[12.5px] text-faint">{f.t ? `${f.t} · ` : ""}{f.d}</div></div></div>
              ))}
            </div>
          ) : <Empty>✓ no medium-or-higher issues{v.findings.some((f) => exposure.includes(f.k)) ? "" : " · no exposure data"}</Empty>}
        </Panel>
      </div>
      <div className="mt-[22px] grid gap-[22px] lg:grid-cols-2 2xl:grid-cols-3 [&>*:nth-child(3)]:lg:col-span-2 [&>*:nth-child(3)]:2xl:col-span-1">
        <Panel title="Key relationships" aside={<ViewAll href="/relationships/" />}>
          {rels.length ? (
            <div className="rows">
              {rels.map((r, i) => (
                <div key={i}>
                  <div className="flex min-w-0 flex-1 flex-col gap-1">
                    <Entity id={r.s} colors={v.colors} />
                    <div className="flex min-w-0 items-center gap-2 pl-0.5">
                      <span className="whitespace-nowrap font-mono text-[12.5px] text-faint">↳ {r.r}</span>
                      <Entity id={r.d} colors={v.colors} />
                    </div>
                  </div>
                  <ConfPill c={r.c} />
                </div>
              ))}
            </div>
          ) : <Empty>no explicit relationships</Empty>}
        </Panel>
        <Panel title="Entities by kind">
          <div className="rows">
            {kinds.map((k) => (
              <div key={k.k}>
                <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: v.colors[k.k] ?? KIND_FALLBACK }} />
                <div className="flex-1"><div className="flex justify-between"><span>{k.t}</span><span className="font-mono text-muted">{k.n}</span></div><Bar value={k.n} max={kmax} /></div>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Sources" aside={<span className={`livepill ${partial ? "warn" : "ok"} !h-7 !text-xs`}><span className="h-2 w-2 rounded-full bg-current" />{partial ? "PARTIAL" : "DONE"}</span>}>
          <div className="rows">
            {mods.map((m) => (
              <div key={m.n}>
                <div className="min-w-0 flex-1">
                  <div className="flex justify-between gap-3"><span className="truncate font-mono font-semibold text-fg-strong">{m.n}</span><span className="font-mono text-faint">{m.t}s</span></div>
                  <div className="mt-1 flex items-center justify-between gap-3"><span className="truncate text-[13.5px] text-muted">{m.e || `${m.f} findings`}</span><StatusPill st={m.st} /></div>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      </div>
      {(v.credentials?.length ?? 0) > 0 && (
        <div className="mt-[22px]"><CredentialsPanel v={v} limit={5} /></div>
      )}
      {v.archive && v.archive.years.length > 0 && (
        <div className="mt-[22px]">
          <Panel title="Wayback Machine" aside={`${v.archive.first ?? ""} → ${v.archive.last ?? ""}`}>
            <div className="panel-body flex flex-wrap gap-1.5">
              {Array.from({ length: new Date().getFullYear() - Number(v.archive.years[0]) + 1 }, (_, i) => String(Number(v.archive!.years[0]) + i)).map((y) => (
                <span key={y} className={`rounded-md px-2 py-1 font-mono text-xs ${v.archive!.years.includes(y) ? "bg-brand text-brand-fg" : "bg-fg/[0.06] text-faint"}`}>{y}</span>
              ))}
            </div>
          </Panel>
        </div>
      )}
    </>
  );
}

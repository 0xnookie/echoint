"use client";

import { KeyRound } from "lucide-react";
import type { CSSProperties } from "react";
import { useConsole } from "@/lib/store";
import { EXPOSURE_COLOR, EXPOSURE_SHORT } from "@/lib/theme";
import type { CaseView, ExposureKind } from "@/lib/types";
import { Empty, Panel } from "@/components/ui/primitives";

export function ExposurePill({ e, sm }: { e: ExposureKind; sm?: boolean }) {
  if (!e) return null;
  return (
    <span className={sm ? "pill sm" : "pill"} style={{ "--c": EXPOSURE_COLOR[e] ?? "#94a3b8" } as CSSProperties}>
      {EXPOSURE_SHORT[e] ?? e}
    </span>
  );
}

/** Identities whose password leaked or whose logins were captured by an infostealer. */
export function CredentialsPanel({ v, limit }: { v: CaseView; limit?: number }) {
  const { query } = useConsole();
  const all = (v.credentials ?? []).filter((c) =>
    !query || [c.id, c.breach, c.label, ...c.people].join(" ").toLowerCase().includes(query.toLowerCase()));
  const rows = limit ? all.slice(0, limit) : all;
  const ids = new Set(all.map((c) => c.id));
  return (
    <Panel title={<><KeyRound size={17} className="text-muted" />Leaked credentials</>}
      aside={`${ids.size} identit${ids.size === 1 ? "y" : "ies"} · ${all.length} exposure${all.length === 1 ? "" : "s"}`}>
      {rows.length ? (
        <div className="overflow-x-auto">
          <table className="tbl">
            <thead>
              <tr><th>Identity</th><th>Person</th><th>Exposed in</th><th>What leaked</th><th>Date</th></tr>
            </thead>
            <tbody>
              {rows.map((c, i) => (
                <tr key={i}>
                  <td className="font-mono text-[13.5px] text-fg-strong">{c.id}</td>
                  <td>{c.people.length ? c.people.join(", ") : <span className="text-faint">–</span>}</td>
                  <td>{c.breach}</td>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      <ExposurePill e={c.exp} sm />
                      {c.sites > 0 && <span className="font-mono text-[12px] text-faint">{c.sites} login{c.sites === 1 ? "" : "s"} captured</span>}
                    </div>
                  </td>
                  <td className="whitespace-nowrap font-mono text-[13px] text-faint">{c.date || "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {limit && all.length > limit && (
            <div className="px-6 py-3 font-mono text-[12.5px] text-faint">+{all.length - limit} more on the Exposure page</div>
          )}
        </div>
      ) : (
        <Empty>no leaked passwords or stolen credentials found</Empty>
      )}
      <div className="border-t border-line px-6 py-3 font-mono text-[12px] text-faint">
        exposure facts only · ECHOINT never retrieves or stores passwords or hashes · breach data:{" "}
        <a className="underline decoration-dotted hover:text-fg" href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a> (CC BY 4.0),{" "}
        <a className="underline decoration-dotted hover:text-fg" href="https://xposedornot.com" target="_blank" rel="noopener noreferrer">XposedOrNot</a>,{" "}
        <a className="underline decoration-dotted hover:text-fg" href="https://leakcheck.io" target="_blank" rel="noopener noreferrer">LeakCheck</a>,{" "}
        <a className="underline decoration-dotted hover:text-fg" href="https://www.hudsonrock.com" target="_blank" rel="noopener noreferrer">Hudson Rock</a>
      </div>
    </Panel>
  );
}

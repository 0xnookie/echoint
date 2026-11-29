"use client";

import { countBySeverity } from "@/lib/format";
import { useConsole } from "@/lib/store";

export function StatusBar() {
  const { view, activeCase, cases, state } = useConsole();
  const sev = view ? countBySeverity(view.findings) : null;
  const partial = !!activeCase?.partial;
  const sep = <span className="text-faint">·</span>;
  return (
    <footer className="fixed bottom-0 right-0 z-10 flex h-9 items-center gap-[18px] border-t border-line bg-bg px-5 font-mono text-[13px] text-muted left-0 lg:left-[var(--sb,264px)]">
      <span className="flex items-center gap-2 text-fg"><span className="h-2 w-2 rounded-full bg-blue-500" />{view?.slug ?? "no-case"}</span>
      {sep}
      <span>cases:{cases.length}</span>
      {view && sev && (
        <>
          <span>type:{view.type}</span>
          {sep}
          <span>findings:{view.findings.length}</span>
          <span className="font-semibold text-[var(--crit)]">C{sev.critical}</span>
          <span className="font-semibold text-[var(--high)]">H{sev.high}</span>
          <span className="font-semibold text-yellow-600 dark:text-[var(--med)]">M{sev.medium}</span>
          <span className="font-semibold text-sky-700 dark:text-[var(--low)]">L{sev.low}</span>
          {sep}
          <span className="hidden md:inline">entities:{view.graph.nodes.length}</span>
          <span className="hidden md:inline">relations:{view.relations.length}</span>
        </>
      )}
      <span className="flex-1" />
      <span className={partial ? "text-yellow-600 dark:text-amber-400" : state === "offline" ? "text-faint" : "text-green-700 dark:text-green-400"}>
        ● {state === "offline" ? "offline" : partial ? "partial" : "done"}
      </span>
    </footer>
  );
}

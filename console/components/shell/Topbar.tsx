"use client";

import { Download, PanelLeft, RotateCcw, Search } from "lucide-react";
import { cx, initials } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { ThemeToggle } from "./ThemeToggle";

export function Topbar({ onToggleSidebar, onOpenPalette }: { onToggleSidebar: () => void; onOpenPalette: () => void }) {
  const { state, activeCase, view, refresh, viewLoading } = useConsole();
  const partial = !!activeCase?.partial;
  const download = () => {
    if (!view) return;
    const blob = new Blob([JSON.stringify(view, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${view.slug}.json`;
    document.body.append(a);
    a.click();
    a.remove();
  };
  const iconBtn = "grid h-[42px] w-[42px] place-items-center rounded-xl border border-line text-muted transition hover:border-fg/30 hover:text-fg";
  return (
    <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-line bg-bg/80 px-6 backdrop-blur-md">
      <button type="button" onClick={onToggleSidebar} className={iconBtn} title="Toggle sidebar"><PanelLeft size={17} /></button>
      <button type="button" onClick={onOpenPalette}
        className="flex h-[42px] w-full max-w-[560px] items-center gap-2.5 rounded-xl border border-line bg-card px-3 text-left text-[15px] text-faint transition hover:border-fg/25">
        <Search size={17} className="text-muted" />
        <span className="flex-1 truncate">Search findings, cases, views…</span>
        <span className="rounded-md border border-line px-1.5 py-0.5 font-mono text-[11px]">Ctrl K</span>
      </button>
      <span className="flex-1" />
      {state === "offline" ? (
        <span className="livepill off"><span className="h-2 w-2 rounded-full bg-current" />Offline</span>
      ) : activeCase ? (
        <span className={cx("livepill", partial ? "warn" : "ok")}>
          <span className={cx("h-2 w-2 rounded-full bg-current", viewLoading && "animate-pulse-soft")} />
          {viewLoading ? "Loading case" : partial ? "Case ready · partial" : "Case ready"}
        </span>
      ) : null}
      <button type="button" onClick={refresh} className={iconBtn} title="Reload cases"><RotateCcw size={16} /></button>
      <button type="button" onClick={download} disabled={!view} className={cx(iconBtn, !view && "opacity-40")} title="Download case JSON"><Download size={16} /></button>
      <ThemeToggle />
      <span className="grid h-10 w-10 place-items-center rounded-full bg-card2 font-bold">{initials(activeCase?.title ?? "E").slice(0, 1)}</span>
    </header>
  );
}

"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { CornerDownLeft, FolderKanban, ListChecks, Search } from "lucide-react";
import { cx, matchQuery } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { SevPill } from "@/components/ui/primitives";
import { NAV } from "./nav";

interface Item {
  key: string;
  group: "Views" | "Cases" | "Findings";
  label: string;
  hint: string;
  run: () => void;
  sev?: import("@/lib/types").Severity;
}

/** Ctrl/⌘ K palette: jump to a view, switch case, or open matching findings. */
export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const { cases, setActiveId, view, setQuery } = useConsole();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQ("");
      setSel(0);
      window.setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  const items = useMemo<Item[]>(() => {
    const needle = q.toLowerCase();
    const out: Item[] = [];
    NAV.filter((n) => !needle || n.label.toLowerCase().includes(needle)).forEach((n) =>
      out.push({ key: `v${n.href}`, group: "Views", label: n.label, hint: n.href, run: () => router.push(n.href) }));
    cases.filter((c) => !needle || `${c.title} ${c.type}`.toLowerCase().includes(needle)).slice(0, 6).forEach((c) =>
      out.push({ key: `c${c.id}`, group: "Cases", label: c.title, hint: `${c.type} · ${c.findings ?? 0} findings`,
        run: () => { setActiveId(c.id); router.push("/"); } }));
    if (view && needle.length >= 2) {
      view.findings.filter((f) => matchQuery(f, q)).slice(0, 8).forEach((f, i) =>
        out.push({ key: `f${i}${f.v}`, group: "Findings", label: f.v, hint: f.k, sev: f.s,
          run: () => { setQuery(q); router.push("/findings/"); } }));
    }
    return out;
  }, [q, cases, view, router, setActiveId, setQuery]);

  useEffect(() => setSel(0), [q]);

  if (!open) return null;
  const pick = (i: number) => {
    items[i]?.run();
    onClose();
  };
  let group = "";
  return (
    <div className="fixed inset-0 z-50 grid place-items-start bg-black/50 pt-[12vh] backdrop-blur-sm" onMouseDown={onClose}>
      <div className="mx-auto w-[min(640px,92vw)] overflow-hidden rounded-2xl border border-line bg-card shadow-2xl" onMouseDown={(e) => e.stopPropagation()}>
        <label className="flex items-center gap-3 border-b border-line px-4">
          <Search size={17} className="text-muted" />
          <input ref={inputRef} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Jump to a view, case or finding…"
            className="h-14 flex-1 bg-transparent text-[15.5px] outline-none placeholder:text-faint"
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(items.length - 1, s + 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
              if (e.key === "Enter") { e.preventDefault(); pick(sel); }
              if (e.key === "Escape") onClose();
            }} />
          <span className="rounded-md border border-line px-1.5 py-0.5 font-mono text-[11px] text-faint">Esc</span>
        </label>
        <div className="scroll-thin max-h-[56vh] overflow-y-auto p-2">
          {items.map((it, i) => {
            const head = it.group !== group ? <div key={`h${it.group}`} className="px-3 pb-1 pt-2.5 text-[11px] font-medium uppercase tracking-[0.08em] text-faint">{it.group}</div> : null;
            group = it.group;
            const Icon = it.group === "Cases" ? FolderKanban : it.group === "Findings" ? ListChecks : NAV.find((n) => `v${n.href}` === it.key)?.icon ?? Search;
            return (
              <div key={it.key}>
                {head}
                <button onMouseEnter={() => setSel(i)} onClick={() => pick(i)}
                  className={cx("flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left", i === sel ? "bg-fg/[0.07]" : "")}>
                  <Icon size={16} className="shrink-0 text-muted" />
                  <span className="min-w-0 flex-1 truncate text-[14.5px] text-fg">{it.label}</span>
                  {it.sev && <SevPill s={it.sev} sm />}
                  <span className="shrink-0 font-mono text-[12px] text-faint">{it.hint}</span>
                  {i === sel && <CornerDownLeft size={13} className="text-faint" />}
                </button>
              </div>
            );
          })}
          {!items.length && <div className="px-3 py-6 text-center text-[13px] text-faint">Nothing matches.</div>}
        </div>
      </div>
    </div>
  );
}

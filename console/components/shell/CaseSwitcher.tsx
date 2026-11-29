"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Check, ChevronsUpDown, Search } from "lucide-react";
import { cx, timeAgo } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { Avatar, Dot } from "@/components/ui/primitives";

const statusOf = (partial?: boolean, error?: string) =>
  error ? { label: "Unreadable", color: "#ef4444" } : partial ? { label: "Partial", color: "#eab308" } : { label: "Ready", color: "#3b82f6" };

/**
 * Bottom-left case switcher (like Redstrike's engagement switcher). The trigger shows the active case
 * (face · name · status); clicking opens an upward popover listing every case so the user can switch in
 * place. The choice persists (localStorage + ?case=) and the case's dataset is lazy-loaded.
 */
export function CaseSwitcher({ onNavigate }: { onNavigate?: () => void }) {
  const { cases, activeCase, activeId, setActiveId } = useConsole();
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  if (!activeCase) {
    return (
      <div className="border-t border-line p-3">
        <div className="rounded-xl p-2 text-[13px] text-muted">No case loaded</div>
      </div>
    );
  }

  const choose = (id: string) => {
    if (id !== activeId) setActiveId(id);
    setOpen(false);
    setFilter("");
  };
  const f = filter.toLowerCase();
  const shown = cases.filter((c) => !f || `${c.title} ${c.type} ${c.purpose ?? ""}`.toLowerCase().includes(f));
  const st = statusOf(activeCase.partial, activeCase.error);

  return (
    <div ref={ref} className="relative border-t border-line p-3">
      {open && (
        <div role="listbox" className="absolute bottom-full left-3 right-3 mb-2 overflow-hidden rounded-xl border border-line bg-card shadow-lg">
          {cases.length > 5 && (
            <label className="flex items-center gap-2 border-b border-line px-3 py-2 text-muted">
              <Search size={13} />
              <input autoFocus value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter cases…"
                className="w-full bg-transparent text-[13px] text-fg outline-none placeholder:text-faint" />
            </label>
          )}
          <div className="scroll-thin max-h-80 overflow-y-auto p-1">
            {shown.map((c) => {
              const cs = statusOf(c.partial, c.error);
              const active = c.id === activeId;
              return (
                <button key={c.id} role="option" aria-selected={active} onClick={() => choose(c.id)}
                  className={cx("flex w-full items-center gap-2.5 rounded-lg px-2 py-2 text-left transition", active ? "bg-brand/10" : "hover:bg-card2")}>
                  <Avatar src={c.face} label={c.title} size={28} />
                  <div className="min-w-0 flex-1">
                    <div className={cx("truncate text-[13px] font-medium", active ? "text-fg-strong" : "text-fg")}>{c.title}</div>
                    <div className="flex items-center gap-1.5 truncate text-[11.5px] text-muted">
                      <Dot color={cs.color} />
                      {c.type} · {c.findings ?? 0} findings · {timeAgo(c.updated)}
                    </div>
                  </div>
                  {active && <Check size={14} className="shrink-0 text-fg-strong" />}
                </button>
              );
            })}
            {!shown.length && <div className="px-3 py-4 text-[12.5px] text-faint">No case matches.</div>}
          </div>
          <Link href="/cases/" onClick={() => { setOpen(false); onNavigate?.(); }}
            className="block border-t border-line px-3 py-2 text-[12px] font-medium text-muted transition hover:bg-card2 hover:text-fg">
            Manage cases →
          </Link>
        </div>
      )}

      <button type="button" onClick={() => setOpen((o) => !o)} aria-haspopup="listbox" aria-expanded={open}
        className="flex w-full items-center gap-3 rounded-xl border border-line p-2.5 text-left transition hover:bg-card2">
        <Avatar src={activeCase.face} label={activeCase.title} size={36} rounded="xl" />
        <div className="min-w-0 flex-1">
          <div className="truncate text-[15px] font-semibold text-fg-strong">{activeCase.title}</div>
          <div className="flex items-center gap-1.5 text-[12.5px] text-muted">
            <Dot color={st.color} />
            {activeCase.type} case · {st.label}
          </div>
        </div>
        <ChevronsUpDown size={15} className="shrink-0 text-muted" />
      </button>
    </div>
  );
}

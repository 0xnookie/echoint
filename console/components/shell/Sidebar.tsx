"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cx } from "@/lib/format";
import { useConsole } from "@/lib/store";
import { CaseSwitcher } from "./CaseSwitcher";
import { Logo } from "./Logo";
import { NAV, isActive } from "./nav";

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  const { view, cases } = useConsole();
  let group = "";
  return (
    <aside className="flex h-full w-[264px] flex-col border-r border-line bg-sidebar">
      <Link href="/" onClick={onNavigate} className="flex items-center gap-3 px-5 pb-3.5 pt-5">
        <Logo />
        <b className="text-[19px] font-bold tracking-tight text-fg-strong">ECHOINT</b>
      </Link>
      <nav className="scroll-thin flex-1 overflow-y-auto px-3 py-1">
        {NAV.map((item) => {
          if (view && item.show && !item.show(view)) return null;
          const header = item.group !== group ? <h6 key={`g-${item.group}`} className="mx-2.5 mb-1.5 mt-4 text-[11.5px] font-medium uppercase tracking-[0.08em] text-faint">{item.group}</h6> : null;
          group = item.group;
          const n = item.href === "/cases/" ? cases.length : view && item.count ? item.count(view) : null;
          const tone = view && item.tone ? item.tone(view) : "";
          const active = isActive(pathname, item.href);
          const Icon = item.icon;
          return (
            <div key={item.href}>
              {header}
              <Link href={item.href} onClick={onNavigate}
                className={cx("flex h-10 items-center gap-3 rounded-xl px-3 text-[15px] transition",
                  active ? "bg-fg/[0.08] font-semibold text-fg-strong" : "text-muted hover:bg-fg/[0.04] hover:text-fg")}>
                <Icon size={19} strokeWidth={1.6} className="shrink-0" />
                {item.label}
                {n != null && (
                  <span className={cx("ml-auto rounded-full px-[7px] py-px font-mono text-[11.5px] font-medium",
                    tone === "hot" ? "bg-red-500/15 text-red-500 dark:text-red-400"
                      : tone === "ok" ? "bg-green-500/15 text-green-700 dark:text-green-400"
                        : "bg-fg/[0.07] text-faint")}>
                    {n}
                  </span>
                )}
              </Link>
            </div>
          );
        })}
      </nav>
      <CaseSwitcher onNavigate={onNavigate} />
    </aside>
  );
}

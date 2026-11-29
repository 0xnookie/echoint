"use client";

import { useEffect, useState } from "react";
import { cx } from "@/lib/format";
import { CommandPalette } from "./CommandPalette";
import { Sidebar } from "./Sidebar";
import { StatusBar } from "./StatusBar";
import { Topbar } from "./Topbar";

export function AppShell({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = useState(false); // desktop
  const [drawer, setDrawer] = useState(false);       // mobile
  const [palette, setPalette] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const toggle = () => {
    if (window.matchMedia("(min-width: 1024px)").matches) setCollapsed((c) => !c);
    else setDrawer((d) => !d);
  };

  return (
    <div style={{ ["--sb" as string]: collapsed ? "0px" : "264px" }}>
      <div className={cx("fixed inset-y-0 left-0 z-30 transition-transform lg:translate-x-0",
        collapsed && "lg:-translate-x-full", drawer ? "translate-x-0" : "-translate-x-full")}>
        <Sidebar onNavigate={() => setDrawer(false)} />
      </div>
      {drawer && <div className="fixed inset-0 z-20 bg-black/40 lg:hidden" onClick={() => setDrawer(false)} />}
      <div className={cx("min-h-screen pb-10 transition-[margin]", collapsed ? "lg:ml-0" : "lg:ml-[264px]")}>
        <Topbar onToggleSidebar={toggle} onOpenPalette={() => setPalette(true)} />
        <main className="mx-auto max-w-[1540px] px-7 py-8 xl:px-9">{children}</main>
      </div>
      <StatusBar />
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}

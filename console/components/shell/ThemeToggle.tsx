"use client";

import { useEffect, useState } from "react";
import { useTheme } from "next-themes";
import { Moon, Sun } from "lucide-react";

export function ThemeToggle() {
  const { resolvedTheme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  const dark = !mounted || resolvedTheme === "dark";
  return (
    <button type="button" onClick={() => setTheme(dark ? "light" : "dark")} title="Toggle theme"
      className="grid h-[42px] w-[42px] place-items-center rounded-xl border border-line text-muted transition hover:border-fg/30 hover:text-fg">
      {dark ? <Sun size={17} /> : <Moon size={17} />}
    </button>
  );
}

"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { CaseEntry, CaseView, Manifest } from "./types";

const ACTIVE_KEY = "echoint.activeCase";
const POLL_MS = 15000;

type LoadState = "loading" | "ready" | "empty" | "offline";

interface ConsoleCtx {
  state: LoadState;
  root: string;
  cases: CaseEntry[];
  activeId: string;
  activeCase: CaseEntry | null;
  view: CaseView | null;
  viewLoading: boolean;
  viewError: string;
  setActiveId: (id: string) => void;
  refresh: () => void;
  query: string;
  setQuery: (q: string) => void;
}

const Ctx = createContext<ConsoleCtx | null>(null);

const safeGet = (k: string): string | null => {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
};
const safeSet = (k: string, v: string) => {
  try {
    localStorage.setItem(k, v);
  } catch {
    /* private mode */
  }
};

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return (await res.json()) as T;
}

/** Reflect the active case in the URL (?case=) so links and reloads keep it. */
function writeCaseParam(id: string) {
  const url = new URL(window.location.href);
  if (url.searchParams.get("case") === id) return;
  url.searchParams.set("case", id);
  window.history.replaceState(window.history.state, "", url.toString());
}

export function ConsoleProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<LoadState>("loading");
  const [root, setRoot] = useState("");
  const [cases, setCases] = useState<CaseEntry[]>([]);
  const [activeId, setActiveIdState] = useState("");
  const [view, setView] = useState<CaseView | null>(null);
  const [viewLoading, setViewLoading] = useState(false);
  const [viewError, setViewError] = useState("");
  const [query, setQuery] = useState("");
  const updatedRef = useRef<Record<string, number>>({});
  const viewFor = useRef("");

  const loadManifest = useCallback(async (initial: boolean) => {
    let manifest: Manifest;
    try {
      manifest = await fetchJson<Manifest>("/data/cases.json");
    } catch {
      if (initial) setState("offline");
      return;
    }
    setRoot(manifest.root);
    setCases(manifest.cases);
    if (!manifest.cases.length) {
      setState("empty");
      return;
    }
    setState("ready");
    setActiveIdState((cur) => {
      const ids = new Set(manifest.cases.map((c) => c.id));
      if (cur && ids.has(cur)) return cur;
      const fromUrl = new URLSearchParams(window.location.search).get("case");
      const stored = safeGet(ACTIVE_KEY);
      return [fromUrl, stored].find((x): x is string => !!x && ids.has(x)) ?? manifest.cases[0].id;
    });
    // a case whose files changed on disk is reloaded in place
    const changed = manifest.cases.filter((c) => updatedRef.current[c.id] && updatedRef.current[c.id] !== c.updated);
    manifest.cases.forEach((c) => (updatedRef.current[c.id] = c.updated));
    if (changed.some((c) => c.id === viewFor.current)) viewFor.current = "";
  }, []);

  useEffect(() => {
    void loadManifest(true);
    const tick = () => {
      if (document.visibilityState === "visible") void loadManifest(false);
    };
    const timer = window.setInterval(tick, POLL_MS);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [loadManifest]);

  const activeCase = useMemo(() => cases.find((c) => c.id === activeId) ?? null, [cases, activeId]);

  useEffect(() => {
    if (!activeId || viewFor.current === `${activeId}@${activeCase?.updated ?? 0}`) return;
    const key = `${activeId}@${activeCase?.updated ?? 0}`;
    viewFor.current = key;
    let cancelled = false;
    setViewLoading(true);
    setViewError("");
    fetchJson<CaseView>(`/data/case/${encodeURIComponent(activeId)}.json`)
      .then((v) => {
        if (!cancelled) setView(v);
      })
      .catch((e: Error) => {
        if (!cancelled) setViewError(e.message);
      })
      .finally(() => {
        if (!cancelled) setViewLoading(false);
      });
    writeCaseParam(activeId);
    return () => {
      cancelled = true;
    };
  }, [activeId, activeCase?.updated]);

  const setActiveId = useCallback((id: string) => {
    safeSet(ACTIVE_KEY, id);
    setActiveIdState(id);
    setQuery("");
  }, []);

  const refresh = useCallback(() => {
    viewFor.current = "";
    void loadManifest(false);
  }, [loadManifest]);

  const value = useMemo(
    () => ({ state, root, cases, activeId, activeCase, view, viewLoading, viewError, setActiveId, refresh, query, setQuery }),
    [state, root, cases, activeId, activeCase, view, viewLoading, viewError, setActiveId, refresh, query],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useConsole(): ConsoleCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useConsole outside ConsoleProvider");
  return ctx;
}

import type { Confidence, Finding, Severity } from "./types";

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const CONF_RANK: Record<string, number> = { confirmed: 3, high: 2, medium: 1, low: 0, "": -1 };

export const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);

export function initials(text: string): string {
  const parts = (text || "?").replace(/^https?:\/\/(www\.)?/, "").split(/[\s./@_-]+/).filter(Boolean);
  return parts.slice(0, 2).map((p) => p[0]!.toUpperCase()).join("") || "?";
}

/** Only http(s) links leave the console. */
export const safeUrl = (u: string | undefined | null): string | null =>
  typeof u === "string" && /^https?:\/\//i.test(u) ? u : null;

/** Only embedded raster images or https URLs are rendered. */
export const safeImg = (u: string | undefined | null): string | null =>
  typeof u === "string" &&
  (/^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(u) || /^https:\/\//i.test(u))
    ? u
    : null;

export function splitNode(id: string): { kind: string; value: string } {
  const i = id.indexOf(":");
  return i < 0 ? { kind: "", value: id } : { kind: id.slice(0, i), value: id.slice(i + 1) };
}

export function timeAgo(unixSeconds: number): string {
  if (!unixSeconds) return "—";
  const diff = Math.max(0, Date.now() / 1000 - unixSeconds);
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function countBySeverity(rows: Finding[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  rows.forEach((f) => (out[f.s] += 1));
  return out;
}

export const atLeast = (c: Confidence, min: Confidence) => !min || (CONF_RANK[c] ?? -1) >= CONF_RANK[min];

export function matchQuery(f: Finding, q: string): boolean {
  if (!q) return true;
  const needle = q.toLowerCase();
  return `${f.v} ${f.d} ${f.k} ${f.src.join(" ")} ${f.t}`.toLowerCase().includes(needle);
}

/** Visible detail parts of an account/profile row, without the leading confidence marker. */
export const detailParts = (d: string) => d.split(" · ").filter((x) => x && !x.startsWith("["));

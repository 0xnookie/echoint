import type { Severity } from "./types";

export const SEV_COLOR: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  info: "#94a3b8",
};

export const CONF_COLOR: Record<string, string> = {
  confirmed: "#22c55e",
  high: "#22c55e",
  medium: "#eab308",
  low: "#94a3b8",
};

export const STATUS_COLOR: Record<string, string> = {
  ok: "#22c55e",
  error: "#ef4444",
  timeout: "#eab308",
  skipped: "#94a3b8",
  pending: "#94a3b8",
};

export const KIND_FALLBACK = "#9aa3b2";

export const PERSON_STATUS_COLOR: Record<string, string> = {
  current: "#22c55e",
  former: "#94a3b8",
  unknown: "#eab308",
};

/** Credential exposure, worst first. */
export const EXPOSURE_COLOR: Record<string, string> = {
  stolen: "#ef4444",
  plaintext: "#ef4444",
  "weak hash": "#f97316",
  password: "#f97316",
  token: "#f97316",
  "strong hash": "#eab308",
  hint: "#eab308",
};

export const EXPOSURE_SHORT: Record<string, string> = {
  stolen: "infostealer",
  plaintext: "plaintext password",
  "weak hash": "weak hash",
  password: "password",
  token: "auth token",
  "strong hash": "strong hash",
  hint: "password hint",
};

/** Finding kinds per evidence view. */
export const GROUPS: Record<string, string[]> = {
  exposure: ["issue", "stealer", "breach", "paste", "vuln"],
  identity: ["account", "profile", "person", "organization", "location", "email", "key"],
  infrastructure: ["subdomain", "ip", "network", "port", "hostname", "dns", "registration", "tech"],
  web: ["url", "archive", "code", "social"],
};

export const PERSON_LIKE = new Set(["person", "email", "username"]);

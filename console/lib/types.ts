/** Data model served by `echoint console` (mirrors echoint/report/html.py:build_view). */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "" | "low" | "medium" | "high" | "confirmed";
export type ModuleStatus = "ok" | "error" | "timeout" | "skipped" | "pending";

export interface Finding {
  k: string;        // kind
  v: string;        // label / value
  d: string;        // one-line detail
  s: Severity;
  c: Confidence;
  src: string[];    // sources
  t: string;        // pivot target ("" = the case target)
  u: string;        // http(s) link or ""
  a: string;        // avatar (data: URI or https URL) or ""
}

export interface RelationRow {
  s: string;        // source node id "kind:value"
  r: string;        // relation label
  d: string;        // destination node id
  c: Confidence;
  e: string;        // evidence
  x: boolean;       // explicit (not derived from findings)
  w?: string;       // validity window: "2019-07 - 2025-07", "since 2026-01", "as of 2026-11"
  rt?: string;      // role type: registered | self-described
}

export interface GraphNode {
  id: string;
  kind: string;
  label: string;
  root: boolean;
  sev: Severity;
  img: string;
}

export interface GraphEdge {
  src: string;
  dst: string;
  rel: string;
  confidence: Confidence;
}

export interface ModuleRow {
  n: string;
  st: ModuleStatus;
  f: number;
  t: number;
  e: string;
}

export interface IdentityAvatar { img: string; site: string; conf: Confidence; label: string }
export interface IdentityOrg { name: string; rel: string; role: string; conf: Confidence; ev: string; rt?: string; w?: string }

export interface CaseMeta {
  title: string;
  purpose: string;
  subject: string;
  authorisation: string;
  legal_basis: string;
  lia: string;
  retain_until: string;
  notice: string;
  created: string;
  expired: boolean;
}

export interface ChangeRow { k: string; v: string; d: string; s: Severity; t: string; was?: Severity; conf?: [string, string] }

export interface CaseChanges { from: string; to: string; added: ChangeRow[]; removed: ChangeRow[]; changed: ChangeRow[] }

/** Credential exposure: facts only (never passwords or hashes). */
export type ExposureKind = "" | "stolen" | "plaintext" | "weak hash" | "password" | "token" | "strong hash" | "hint";

export interface CredentialRow {
  id: string;          // email / username whose credentials were exposed
  kind: string;
  breach: string;      // breach name or "Infostealer (family)"
  exp: ExposureKind;
  label: string;
  date: string;
  sites: number;       // logins captured by an infostealer
  people: string[];    // people linked to the address
}

export interface PersonRow {
  name: string;
  role: string;
  status: "current" | "former" | "unknown";
  basis?: string;      // why the status was given
  org: string;
  first: string;       // first seen (YYYY-MM)
  last: string;        // last seen
  c: Confidence;
  src: string[];
  img: string;
  u: string;
  emails: { v: string; c: Confidence; p: boolean }[];   // p = probable (derived from the address pattern)
  exposure: { b: string; e: ExposureKind; l: string; d: string }[];
}

export interface CaseView {
  tool: string;
  version: string;
  target: string;
  type: string;
  slug: string;
  purpose: string;
  started: string;
  duration: number;
  score: number;
  sources: number;
  findings: Finding[];
  highlights: number[];
  relations: RelationRow[];
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  modules: ModuleRow[];
  identity: {
    avatars: IdentityAvatar[];
    orgs: IdentityOrg[];
    emails: { v: string; c: Confidence; p?: boolean }[];   // p = guessed from the name, never found
    locations: string[];
    maps?: Record<string, string>;   // location -> OpenStreetMap link
    accounts: number;
  };
  archive: { years: string[]; first: string | null; last: string | null } | null;
  people?: { rows: PersonRow[]; pattern: string; domain: string };
  meta?: CaseMeta | null;
  changes?: CaseChanges | null;
  credentials?: CredentialRow[];
  kinds: { k: string; t: string; n: number }[];
  kindTitles: Record<string, string>;
  colors: Record<string, string>;
}

export interface CaseEntry {
  id: string;
  title: string;
  type: string;
  purpose?: string;
  updated: number;     // unix seconds
  findings?: number;
  severity?: Record<Severity, number>;
  score?: number;
  entities?: number;
  relations?: number;
  modules?: number;
  partial?: boolean;
  face?: string;
  scans?: number;
  error?: string;
  subject?: string;
  retain_until?: string;
  expired?: boolean;
  changes?: number | null;
}

export interface Manifest {
  tool: string;
  root: string;
  cases: CaseEntry[];
}

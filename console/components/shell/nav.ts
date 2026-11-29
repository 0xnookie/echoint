import {
  Cpu, FolderKanban, GitCompareArrows, UsersRound, Globe, LayoutDashboard, ListChecks, Server, Share2, ShieldAlert, UserRound, Waypoints,
  type LucideIcon,
} from "lucide-react";
import { GROUPS, PERSON_LIKE } from "@/lib/theme";
import type { CaseView } from "@/lib/types";

export interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
  group: "CASE" | "EVIDENCE" | "RUN";
  count?: (v: CaseView) => number;
  tone?: (v: CaseView) => "hot" | "ok" | "";
  show?: (v: CaseView) => boolean;
}

const inGroup = (v: CaseView, g: string) => v.findings.filter((f) => GROUPS[g].includes(f.k)).length;

export const NAV: NavItem[] = [
  { href: "/", label: "Overview", icon: LayoutDashboard, group: "CASE" },
  { href: "/cases/", label: "Cases", icon: FolderKanban, group: "CASE" },
  { href: "/identity/", label: "Identity", icon: UserRound, group: "CASE", count: (v) => inGroup(v, "identity"),
    show: (v) => PERSON_LIKE.has(v.type) || inGroup(v, "identity") > 0 },
  { href: "/people/", label: "People", icon: UsersRound, group: "CASE", count: (v) => v.people?.rows.length ?? 0,
    tone: (v) => (v.people?.rows.some((p) => p.exposure.length) ? "hot" : ""), show: (v) => (v.people?.rows.length ?? 0) > 0 },
  { href: "/graph/", label: "Graph", icon: Share2, group: "CASE", count: (v) => v.graph.nodes.length },
  { href: "/findings/", label: "Findings", icon: ListChecks, group: "EVIDENCE", count: (v) => v.findings.length },
  { href: "/exposure/", label: "Exposure", icon: ShieldAlert, group: "EVIDENCE", count: (v) => inGroup(v, "exposure"),
    tone: (v) => (v.findings.some((f) => f.s === "critical" || f.s === "high") ? "hot" : ""),
    show: (v) => inGroup(v, "exposure") > 0 || (v.credentials?.length ?? 0) > 0 },
  { href: "/infrastructure/", label: "Infrastructure", icon: Server, group: "EVIDENCE", count: (v) => inGroup(v, "infrastructure"),
    show: (v) => inGroup(v, "infrastructure") > 0 },
  { href: "/web/", label: "Web & archives", icon: Globe, group: "EVIDENCE", count: (v) => inGroup(v, "web"), show: (v) => inGroup(v, "web") > 0 },
  { href: "/changes/", label: "Changes", icon: GitCompareArrows, group: "EVIDENCE",
    count: (v) => (v.changes ? v.changes.added.length + v.changes.removed.length + v.changes.changed.length : 0),
    tone: (v) => (v.changes?.added.some((r) => r.s === "critical" || r.s === "high") ? "hot" : ""), show: (v) => !!v.changes },
  { href: "/relationships/", label: "Relationships", icon: Waypoints, group: "EVIDENCE", count: (v) => v.relations.length },
  { href: "/modules/", label: "Modules", icon: Cpu, group: "RUN", count: (v) => v.modules.length,
    tone: (v) => (v.modules.some((m) => m.st === "error" || m.st === "timeout") ? "" : "ok") },
];

export const isActive = (pathname: string, href: string) =>
  href === "/" ? pathname === "/" : pathname === href || pathname === href.replace(/\/$/, "");

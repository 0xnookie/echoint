"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { GraphView } from "@/components/views/GraphView";

export default function Page() {
  return <CaseGate>{(v) => <GraphView v={v} />}</CaseGate>;
}

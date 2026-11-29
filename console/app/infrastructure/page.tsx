"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { FindingsView } from "@/components/views/FindingsView";

export default function Page() {
  return <CaseGate>{(v) => <FindingsView v={v} group="infrastructure" title="Infrastructure" />}</CaseGate>;
}

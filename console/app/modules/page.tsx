"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { ModulesView } from "@/components/views/ModulesView";

export default function Page() {
  return <CaseGate>{(v) => <ModulesView v={v} />}</CaseGate>;
}

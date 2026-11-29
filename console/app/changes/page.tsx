"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { ChangesView } from "@/components/views/ChangesView";

export default function Page() {
  return <CaseGate>{(v) => <ChangesView v={v} />}</CaseGate>;
}

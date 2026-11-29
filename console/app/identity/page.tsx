"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { IdentityView } from "@/components/views/IdentityView";

export default function Page() {
  return <CaseGate>{(v) => <IdentityView v={v} />}</CaseGate>;
}

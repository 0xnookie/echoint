"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { RelationshipsView } from "@/components/views/RelationshipsView";

export default function Page() {
  return <CaseGate>{(v) => <RelationshipsView v={v} />}</CaseGate>;
}

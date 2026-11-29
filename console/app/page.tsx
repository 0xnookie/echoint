"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { OverviewView } from "@/components/views/OverviewView";

export default function Page() {
  return <CaseGate>{(v) => <OverviewView v={v} />}</CaseGate>;
}

"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { PeopleView } from "@/components/views/PeopleView";

export default function Page() {
  return <CaseGate>{(v) => <PeopleView v={v} />}</CaseGate>;
}

"use client";

import { CaseGate } from "@/components/views/CaseGate";
import { CredentialsPanel } from "@/components/views/Credentials";
import { FindingsView } from "@/components/views/FindingsView";

export default function Page() {
  return (
    <CaseGate>
      {(v) => (
        <FindingsView v={v} group="exposure" title="Exposure"
          top={(v.credentials?.length ?? 0) > 0 ? <div className="mt-7"><CredentialsPanel v={v} /></div> : null} />
      )}
    </CaseGate>
  );
}

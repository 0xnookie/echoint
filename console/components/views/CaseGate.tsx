"use client";

import { Loader2, Terminal } from "lucide-react";
import { useConsole } from "@/lib/store";
import type { CaseView } from "@/lib/types";
import { Panel } from "@/components/ui/primitives";

function Hint({ title, lines }: { title: string; lines: string[] }) {
  return (
    <Panel title={<><Terminal size={18} /> {title}</>} className="mx-auto mt-10 max-w-3xl">
      <div className="panel-body">
        <pre className="scroll-thin overflow-x-auto rounded-xl border border-line bg-card2 p-4 font-mono text-[13px] leading-6 text-fg">
          {lines.join("\n")}
        </pre>
      </div>
    </Panel>
  );
}

/** Renders children only once a case is loaded; otherwise explains what is missing. */
export function CaseGate({ children }: { children: (view: CaseView) => React.ReactNode }) {
  const { state, view, viewError, root } = useConsole();
  if (state === "offline") {
    return <Hint title="Console data is not reachable" lines={[
      "# start the console server (serves this UI and your cases)",
      "echoint console --cases cases/",
      "",
      "# developing the UI? run the server headless and proxy to it",
      "echoint console --cases cases/ --no-open   # then: npm run dev",
    ]} />;
  }
  if (state === "empty") {
    return <Hint title="No cases yet" lines={[
      `# cases folder: ${root}`,
      "# one sub-folder per case; every ECHOINT JSON report inside is merged",
      'echoint person "Jane Doe" --company ACME -q -o cases/jane-doe/01-person.json',
      "echoint domain example.com --passive -q -o cases/example-com/01-domain.json",
      "",
      "# new cases appear here automatically",
    ]} />;
  }
  if (viewError && !view) {
    return <Hint title="This case could not be loaded" lines={[viewError]} />;
  }
  if (!view) {
    return (
      <div className="mt-24 flex items-center justify-center gap-3 font-mono text-sm text-muted">
        <Loader2 size={16} className="animate-spin" /> loading case…
      </div>
    );
  }
  return <>{children(view)}</>;
}

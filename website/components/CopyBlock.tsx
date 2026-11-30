"use client";

import { useState } from "react";

export function CopyBlock({ code, label }: { code: string; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <div className="copyblock">
      {label ? <div className="kicker">{label}</div> : null}
      <pre>
        <code>{code}</code>
      </pre>
      <button
        type="button"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(code);
            setState("copied");
          } catch {
            setState("failed");
          }
          window.setTimeout(() => setState("idle"), 1600);
        }}
      >
        {state === "copied" ? "Copied" : state === "failed" ? "Select the text" : "Copy"}
      </button>
    </div>
  );
}

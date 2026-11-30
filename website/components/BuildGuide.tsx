"use client";

import { useEffect, useState } from "react";
import { DEV_STEPS, PROD_STEPS, type BuildStep } from "@/lib/build-steps";
import { CopyBlock } from "@/components/CopyBlock";

export function BuildGuide() {
  const [track, setTrack] = useState<"dev" | "prod">("dev");
  const steps = track === "dev" ? DEV_STEPS : PROD_STEPS;
  const storageKey = track === "dev" ? "ph-build-dev" : "ph-build-prod";
  const [done, setDone] = useState<Record<string, boolean>>({});
  const [open, setOpen] = useState(steps[0].id);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(storageKey);
      setDone(raw ? (JSON.parse(raw) as Record<string, boolean>) : {});
    } catch {
      setDone({});
    }
  }, [storageKey]);

  function toggle(id: string) {
    setDone((prev) => {
      const next = { ...prev, [id]: !prev[id] };
      localStorage.setItem(storageKey, JSON.stringify(next));
      return next;
    });
  }

  const count = steps.filter((s) => done[s.id]).length;
  const pct = Math.round((count / steps.length) * 100);

  return (
    <div>
      <div className="seg" role="group" aria-label="Build track">
        <button type="button" aria-pressed={track === "dev"} onClick={() => { setTrack("dev"); setOpen(DEV_STEPS[0].id); }}>
          Development board
        </button>
        <button type="button" aria-pressed={track === "prod"} onClick={() => { setTrack("prod"); setOpen(PROD_STEPS[0].id); }}>
          Production provisioning
        </button>
        <button
          type="button"
          className="chip"
          onClick={() => {
            setDone({});
            localStorage.removeItem(storageKey);
          }}
        >
          Reset progress
        </button>
      </div>
      <p className="muted" aria-live="polite">
        {count} of {steps.length} marked done on this browser.
      </p>
      <div className="progress-track" aria-hidden="true">
        <span style={{ width: `${pct}%` }} />
      </div>
      {track === "prod" ? (
        <div className="callout warn">
          <strong>eFuses are one-time programmable.</strong> The steps below are the sequence in
          firmware/tools/PROVISIONING.md. A wrong burn can leave the chip permanently unusable. Rehearse with{" "}
          <code>tools/provision.sh dry-run</code> first.
        </div>
      ) : (
        <div className="callout">
          <strong>Not yet run on the board.</strong> These are the build, flash and card steps from the firmware
          README. Host unit tests passing is not the same as a board bring-up.
        </div>
      )}
      <div className="checks">
        {steps.map((step, n) => (
          <StepRow
            key={step.id}
            n={n + 1}
            step={step}
            open={open === step.id}
            checked={Boolean(done[step.id])}
            onOpen={() => setOpen(step.id)}
            onToggle={() => toggle(step.id)}
          />
        ))}
      </div>
    </div>
  );
}

function StepRow({
  n,
  step,
  open,
  checked,
  onOpen,
  onToggle,
}: {
  n: number;
  step: BuildStep;
  open: boolean;
  checked: boolean;
  onOpen: () => void;
  onToggle: () => void;
}) {
  return (
    <article className="check">
      <input type="checkbox" checked={checked} onChange={onToggle} aria-label={`Mark “${step.title}” done`} />
      <div>
        <button type="button" onClick={onOpen} className="chip" aria-expanded={open}>
          {n}. {step.title}
        </button>
        {open ? (
          <div>
            <p>{step.body}</p>
            {step.warn ? (
              <p className="callout warn">
                <strong>Note. </strong>
                {step.warn}
              </p>
            ) : null}
            {step.command ? <CopyBlock code={step.command} /> : null}
          </div>
        ) : null}
      </div>
    </article>
  );
}

"use client";

import { useState } from "react";
import { OledScreen, type OledState } from "@/components/OledScreen";

type Line = { dir: "in" | "out"; text: string };

const SAMPLE_ID = "3F9A0C11D2E4B758";

const ACTIONS: { id: string; label: string; send: string; reply: string; screen: OledState }[] = [
  {
    id: "hello",
    label: "HELLO",
    send: "HELLO",
    reply: `OK POCKETHUNTER 1.0.0 ${SAMPLE_ID}`,
    screen: { kind: "connected" },
  },
  {
    id: "info",
    label: "INFO",
    send: "INFO",
    reply: `OK id=${SAMPLE_ID} pub=<130 hex> counter=4 keysrc=efuse disk=<card sectors> sys=8390656 sysrw=0 fw=1.0.0`,
    screen: { kind: "connected" },
  },
  {
    id: "chal",
    label: "CHALLENGE",
    send: "CHALLENGE <64 lower-case hex nonce>",
    reply: "OK sig=<DER hex of ECDSA P-256 over PH1|challenge|ID|nonce>",
    screen: { kind: "connected" },
  },
  {
    id: "show",
    label: "SHOW",
    send: "SHOW 40 Copying wallets",
    reply: "OK",
    screen: { kind: "progress", pct: 40, text: "Copying wallets" },
  },
  {
    id: "seal",
    label: "SEAL",
    send: "SEAL <64 hex seal> <unix time> <label>",
    reply: "OK counter=<n> sig=<DER hex>",
    screen: { kind: "progress", pct: 100, text: "Sealing" },
  },
  {
    id: "done",
    label: "DONE",
    send: "DONE Remove device",
    reply: "OK",
    screen: { kind: "done", text: "Remove device" },
  },
  {
    id: "unlock",
    label: "UNLOCK",
    send: "UNLOCK <128 hex Ed25519 signature>",
    reply: "OK counter=<n>",
    screen: { kind: "boot", id: SAMPLE_ID, status: "Ready" },
  },
  {
    id: "lock",
    label: "LOCK",
    send: "LOCK",
    reply: "OK",
    screen: { kind: "boot", id: SAMPLE_ID, status: "Ready" },
  },
];

export function ProtocolBench() {
  const [lines, setLines] = useState<Line[]>([
    { dir: "out", text: "Power on. Screen: PocketHunter / device ID / Ready" },
  ]);
  const [screen, setScreen] = useState<OledState>({ kind: "boot", id: SAMPLE_ID, status: "Ready" });

  function run(action: (typeof ACTIONS)[number]) {
    setLines((prev) => {
      const next: Line[] = [...prev, { dir: "in", text: action.send }, { dir: "out", text: action.reply }];
      return next.slice(-12);
    });
    setScreen(action.screen);
  }

  return (
    <div className="split">
      <div>
        <div className="seg" role="group" aria-label="PH1 commands">
          {ACTIONS.map((a) => (
            <button key={a.id} type="button" onClick={() => run(a)}>
              {a.label}
            </button>
          ))}
          <button
            type="button"
            className="chip"
            onClick={() => {
              setLines([{ dir: "out", text: "Power on. Screen: PocketHunter / device ID / Ready" }]);
              setScreen({ kind: "boot", id: SAMPLE_ID, status: "Ready" });
            }}
          >
            Reset
          </button>
        </div>
        <div className="term" aria-live="polite">
          {lines.map((l, i) => (
            <div key={i} className={l.dir}>
              {l.dir === "in" ? "> " : "< "}
              {l.text}
            </div>
          ))}
        </div>
        <p className="figure-cap">
          Shapes from docs/DEVICE-PROTOCOL.md. Firmware version 1.0.0 is PH_FW_VERSION in the tree. {SAMPLE_ID} is
          the document's example ID, not a real unit. Signatures are not fabricated here.
        </p>
      </div>
      <OledScreen state={screen} caption="Screen state after the last command, using the layouts in ph_screen.c." />
    </div>
  );
}

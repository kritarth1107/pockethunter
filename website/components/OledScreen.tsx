"use client";

import { useEffect, useRef, useState } from "react";
import { FONT5X7 } from "@/lib/font5x7";

export type OledState =
  | { kind: "boot"; id: string; status: string }
  | { kind: "connected" }
  | { kind: "progress"; pct: number | null; text: string }
  | { kind: "done"; text: string };

const W = 128;
const H = 64;

function glyph(ch: string): readonly number[] | null {
  const c = ch.charCodeAt(0);
  if (c < 0x20 || c > 0x7e) return FONT5X7[0x3f - 0x20];
  return FONT5X7[c - 0x20];
}

function wrap(text: string, maxLines = 3): string[] {
  const lines: string[] = [];
  let n = 0;
  let col = 0;
  const buf: string[][] = [[], [], []];
  let p = 0;
  const src = text ?? "";
  while (p < src.length && n < maxLines) {
    if (col === 0) {
      while (src[p] === " ") p++;
      if (p >= src.length) break;
    }
    const w = p;
    let wl = 0;
    while (w + wl < src.length && src[w + wl] !== " ") wl++;
    const need = (col ? 1 : 0) + wl;
    if (col + need <= 21) {
      if (col) {
        buf[n][col++] = " ";
      }
      for (let i = 0; i < wl; i++) {
        const c = src.charCodeAt(w + i);
        buf[n][col++] = c >= 0x20 && c <= 0x7e ? src[w + i] : "?";
      }
      p = w + wl;
      while (src[p] === " ") p++;
      continue;
    }
    if (col === 0) {
      for (let i = 0; i < 21 && w + i < src.length; i++) {
        const c = src.charCodeAt(w + i);
        buf[n][col++] = c >= 0x20 && c <= 0x7e ? src[w + i] : "?";
      }
      p = w + 21;
    }
    lines.push(buf[n].join(""));
    n++;
    col = 0;
  }
  if (col > 0 && n < maxLines) lines.push(buf[n].join(""));
  return lines;
}

function textWidth(text: string, scale: number) {
  return text.length * 6 * scale - scale;
}

export function OledScreen({
  state,
  caption,
}: {
  state: OledState;
  caption?: string;
}) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.fillStyle = "#050805";
    ctx.fillRect(0, 0, W, H);
    ctx.fillStyle = "#d7f5c4";

    const px = (x: number, y: number) => {
      if (x < 0 || y < 0 || x >= W || y >= H) return;
      ctx.fillRect(x, y, 1, 1);
    };
    const drawChar = (x: number, y: number, ch: string, scale: number) => {
      const g = glyph(ch);
      if (!g) return;
      for (let col = 0; col < 5; col++) {
        const bits = g[col];
        for (let row = 0; row < 8; row++) {
          if ((bits >> row) & 1) {
            for (let dx = 0; dx < scale; dx++) {
              for (let dy = 0; dy < scale; dy++) px(x + col * scale + dx, y + row * scale + dy);
            }
          }
        }
      }
    };
    const drawText = (x: number, y: number, text: string, scale: number) => {
      let cx = x;
      for (const ch of text) {
        drawChar(cx, y, ch, scale);
        cx += 6 * scale;
        if (cx >= W) break;
      }
    };
    const center = (y: number, text: string, scale: number) => {
      const tw = textWidth(text, scale);
      drawText(Math.max(0, Math.floor((W - tw) / 2)), y, text, scale);
    };
    const block = (y: number, text: string) => {
      wrap(text, 3).forEach((line, i) => drawText(0, y + i * 8, line, 1));
    };

    if (state.kind === "boot") {
      center(4, "PocketHunter", 1);
      for (let x = 8; x < W - 8; x++) px(x, 14);
      center(24, state.id, 1);
      center(44, state.status || "Ready", 1);
    } else if (state.kind === "connected") {
      center(2, "Connected", 2);
      block(32, "Start the PC from this device, or open START-HERE");
    } else if (state.kind === "progress") {
      if (state.pct !== null && state.pct >= 0) {
        const pct = Math.min(100, state.pct);
        for (let x = 0; x < W; x++) {
          px(x, 4);
          px(x, 17);
        }
        for (let y = 4; y <= 17; y++) {
          px(0, y);
          px(W - 1, y);
        }
        const fill = Math.floor(((W - 4) * pct) / 100);
        for (let y = 6; y <= 15; y++) for (let x = 2; x < 2 + fill; x++) px(x, y);
        center(21, `${pct}%`, 1);
        block(40, state.text);
      } else {
        block(20, state.text);
      }
    } else {
      center(2, "DONE", 3);
      block(40, state.text);
    }
  }, [state]);

  return (
    <figure className="oled-bezel">
      <canvas ref={ref} width={W} height={H} role="img" aria-label={caption || "PocketHunter OLED preview"} />
      {caption ? <figcaption className="figure-cap">{caption}</figcaption> : null}
    </figure>
  );
}

export function OledDemo() {
  const states: { id: string; label: string; state: OledState }[] = [
    { id: "boot", label: "Power on", state: { kind: "boot", id: "3F9A0C11D2E4B758", status: "Ready" } },
    { id: "nosd", label: "No card", state: { kind: "boot", id: "3F9A0C11D2E4B758", status: "No SD card" } },
    { id: "conn", label: "Connected", state: { kind: "connected" } },
    { id: "show", label: "SHOW", state: { kind: "progress", pct: 40, text: "Copying wallets" } },
    { id: "done", label: "DONE", state: { kind: "done", text: "Remove device" } },
  ];
  return <OledSwitcher states={states} />;
}

function OledSwitcher({ states }: { states: { id: string; label: string; state: OledState }[] }) {
  const [id, setId] = useState(states[0].id);
  const cur = states.find((s) => s.id === id) ?? states[0];
  return (
    <div>
      <OledScreen
        state={cur.state}
        caption="Layout follows ph_screen.c. Glyphs are the Adafruit-GFX classic 5×7 font vendored by the firmware (BSD). The ID is the example from DEVICE-PROTOCOL.md."
      />
      <div className="oled-states" role="group" aria-label="Screen states">
        {states.map((s) => (
          <button key={s.id} type="button" className="chip" aria-pressed={s.id === id} onClick={() => setId(s.id)}>
            {s.label}
          </button>
        ))}
      </div>
    </div>
  );
}

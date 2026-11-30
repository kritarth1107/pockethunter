"use client";

import { useState } from "react";
import { PINS } from "@/lib/hardware";

export function Pinout() {
  const [id, setId] = useState(PINS[0].id);
  const pin = PINS.find((p) => p.id === id) ?? PINS[0];
  const groupLabel: Record<string, string> = {
    sd: "SD bus",
    i2c: "I2C",
    led: "Status LED",
    button: "Button",
    usb: "USB",
    unused: "Not used by this firmware",
  };
  return (
    <div className="split">
      <div className="pin-layout" role="list">
        {PINS.map((p) => (
          <button
            key={p.id}
            type="button"
            className="pin"
            data-group={p.group}
            aria-pressed={p.id === id}
            onClick={() => setId(p.id)}
          >
            <strong>{p.gpio}</strong>
            <small>{p.name}</small>
          </button>
        ))}
      </div>
      <article className="plate" aria-live="polite">
        <p className="kicker">{groupLabel[pin.group]}</p>
        <h3>
          {pin.gpio} · {pin.name}
        </h3>
        <p>{pin.detail}</p>
        <p className="faint">
          Defaults are Kconfig values for the FireBeetle 2 ESP32-P4, schematic V1.0 dated 2025-04-10, as cited in
          the firmware README. Slot 0 pins are fixed by the IO_MUX; the Kconfig pin numbers are used only if the
          slot is changed to 1.
        </p>
      </article>
    </div>
  );
}

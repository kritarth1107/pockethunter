"use client";

import { useState, type KeyboardEvent, type ReactNode } from "react";
import { HW_PARTS } from "@/lib/hardware";

const ORDER = ["oled", "i2c", "esp", "flash", "otg", "prog", "led", "boot", "tf", "sd", "pwr"];

export function HardwareExplorer() {
  const [id, setId] = useState("esp");
  const [spread, setSpread] = useState(0.62);
  const part = HW_PARTS.find((p) => p.id === id) ?? HW_PARTS[0];
  const oledDy = -36 * spread;
  const sdDy = 34 * spread;

  function onKey(e: KeyboardEvent<SVGSVGElement>) {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const i = ORDER.indexOf(id);
    const dir = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : -1;
    setId(ORDER[(i + dir + ORDER.length) % ORDER.length]);
  }

  const hot = (pid: string) => pid === id;

  return (
    <div className="explorer">
      <div>
        <div className="spread">
          <label htmlFor="spread">Exploded</label>
          <input
            id="spread"
            type="range"
            min={0}
            max={100}
            value={Math.round(spread * 100)}
            onChange={(e) => setSpread(Number(e.target.value) / 100)}
          />
        </div>
        <svg
          viewBox="0 0 920 600"
          role="group"
          aria-label="Illustrated PocketHunter device. Not a scale drawing of the FireBeetle board."
          onKeyDown={onKey}
        >
          <rect x="8" y="8" width="904" height="584" rx="18" fill="#100e0c" stroke="#3a3428" />
          <path d="M28 28h24M28 28v24M868 28h24M892 28v24M28 572h24M28 572v-24M868 572h24M892 548v24" stroke="#d6a531" fill="none" />
          <text x="40" y="58" fill="#a89880" fontFamily="ui-monospace, monospace" fontSize="12">
            FIG. 1 · DFR1172 + OLED + TF · ILLUSTRATION
          </text>

          <g transform={`translate(0 ${oledDy})`}>
            <Part on={hot("oled")} onSelect={() => setId("oled")} label="SSD1306 OLED">
              <rect x="310" y="70" width="300" height="128" rx="10" fill="#1a1814" stroke="#d6a531" />
              <rect x="328" y="84" width="264" height="78" fill="#050805" />
              <text x="348" y="118" fill="#d7f5c4" fontFamily="ui-monospace, monospace" fontSize="16">
                PocketHunter
              </text>
              <text x="390" y="140" fill="#d7f5c4" fontFamily="ui-monospace, monospace" fontSize="11">
                Ready
              </text>
              <text x="330" y="186" fill="#f2c44d" fontFamily="ui-monospace, monospace" fontSize="11">
                VCC GND SDA SCL
              </text>
            </Part>
          </g>

          {([0, 1, 2, 3] as const).map((i) => {
            const x = 360 + i * 48;
            const y1 = 198 + oledDy;
            const y2 = 248;
            return (
              <path
                key={i}
                d={`M${x} ${y1} C ${x} ${(y1 + y2) / 2}, ${x} ${(y1 + y2) / 2}, ${x} ${y2}`}
                stroke={hot("i2c") || hot("oled") ? "#f2c44d" : "#8a7350"}
                strokeWidth={hot("i2c") ? 3 : 1.5}
                fill="none"
              />
            );
          })}

          <Part on={hot("i2c")} onSelect={() => setId("i2c")} label="I2C wiring">
            <rect x="340" y="236" width="200" height="22" rx="6" fill="#241c10" stroke="#f59e3a" />
          </Part>

          <Part on={hot("esp")} onSelect={() => setId("esp")} label="ESP32-P4 on the FireBeetle board">
            <rect x="150" y="250" width="620" height="230" rx="16" fill="#1c1a16" stroke="#d6a531" />
            <text x="170" y="274" fill="#a89880" fontFamily="ui-monospace, monospace" fontSize="12">
              FIREBEETLE 2 ESP32-P4 · DFR1172
            </text>
            <rect x="250" y="300" width="170" height="100" rx="8" fill="#12110e" stroke={hot("esp") ? "#f2c44d" : "#8a7350"} />
            <text x="278" y="356" fill="#f4efe6" fontFamily="ui-monospace, monospace" fontSize="16">
              ESP32-P4
            </text>
          </Part>

          <Part on={hot("flash")} onSelect={() => setId("flash")} label="W25Q128JV flash">
            <rect x="450" y="318" width="120" height="64" rx="6" fill="#12110e" stroke="#d6a531" />
            <text x="466" y="355" fill="#f4efe6" fontFamily="ui-monospace, monospace" fontSize="13">
              W25Q128JV
            </text>
          </Part>

          <Part on={hot("prog")} onSelect={() => setId("prog")} label="Programming Type-C U5">
            <rect x="118" y="330" width="48" height="78" rx="10" fill="#c8c2b6" />
            <rect x="132" y="348" width="20" height="42" rx="4" fill="#0e0e12" />
            <text x="168" y="420" fill="#f4efe6" fontSize="11" fontFamily="ui-monospace, monospace">
              U5 prog
            </text>
          </Part>

          <Part on={hot("otg")} onSelect={() => setId("otg")} label="High-Speed OTG Type-C U8">
            <rect x="754" y="330" width="48" height="78" rx="10" fill="#c8c2b6" />
            <rect x="768" y="348" width="20" height="42" rx="4" fill="#0e0e12" />
            <text x="690" y="420" fill="#f4efe6" fontSize="11" fontFamily="ui-monospace, monospace">
              U8 HS OTG
            </text>
          </Part>

          <Part on={hot("boot")} onSelect={() => setId("boot")} label="BOOT button GPIO35">
            <circle cx="210" cy="300" r="14" fill="#2a2420" stroke="#f4efe6" />
            <text x="232" y="305" fill="#f4efe6" fontSize="12" fontFamily="ui-monospace, monospace">
              BOOT
            </text>
          </Part>

          <Part on={hot("led")} onSelect={() => setId("led")} label="Green user LED GPIO3">
            <circle cx="700" cy="300" r="8" fill={hot("led") ? "#3ddc84" : "#1f6b40"} stroke="#3ddc84" />
            <text x="716" y="304" fill="#f4efe6" fontSize="12" fontFamily="ui-monospace, monospace">
              LED IO3
            </text>
          </Part>

          <Part on={hot("tf")} onSelect={() => setId("tf")} label="TF slot, SDMMC slot 0">
            <rect x="360" y="420" width="200" height="36" rx="4" fill="#0e0e12" stroke="#d6a531" />
            <text x="400" y="443" fill="#f2c44d" fontSize="12" fontFamily="ui-monospace, monospace">
              TF · slot 0
            </text>
          </Part>

          <g transform={`translate(0 ${sdDy})`}>
            <Part on={hot("sd")} onSelect={() => setId("sd")} label="microSD card">
              <rect x="390" y="468" width="150" height="96" rx="8" fill="#d6a531" />
              <rect x="390" y="468" width="46" height="96" fill="#a8781c" />
              <text x="446" y="522" fill="#1a1408" fontSize="13" fontFamily="ui-monospace, monospace">
                microSD
              </text>
            </Part>
          </g>

          <Part on={hot("pwr")} onSelect={() => setId("pwr")} label="Card power, GPIO45 and AO3401">
            <rect x="590" y="360" width="130" height="40" rx="6" fill="#241810" stroke="#f59e3a" />
            <text x="604" y="385" fill="#ffe3b8" fontSize="12" fontFamily="ui-monospace, monospace">
              AO3401 · IO45
            </text>
          </Part>
        </svg>
        <p className="figure-cap">
          Drag the slider to separate the OLED and the card. Arrow keys move between parts. Positions are a
          teaching diagram of the nets in the firmware README, not the DFRobot silkscreen.
        </p>
        <div className="part-list" role="list">
          {HW_PARTS.map((p) => (
            <button key={p.id} type="button" aria-pressed={p.id === id} onClick={() => setId(p.id)}>
              {p.name}
            </button>
          ))}
        </div>
      </div>
      <article className="plate detail" aria-live="polite">
        <p className="kicker">{part.short}</p>
        <h3>{part.name}</h3>
        <p>{part.body}</p>
        <dl className="facts">
          {part.facts.map((f) => (
            <div key={f.k}>
              <dt>{f.k}</dt>
              <dd>{f.v}</dd>
            </div>
          ))}
        </dl>
      </article>
    </div>
  );
}

function Part({
  children,
  on,
  onSelect,
  label,
}: {
  children: ReactNode;
  on: boolean;
  onSelect: () => void;
  label: string;
}) {
  return (
    <g
      role="button"
      tabIndex={0}
      aria-label={label}
      aria-pressed={on}
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect();
        }
      }}
      style={{ cursor: "pointer" }}
    >
      {children}
    </g>
  );
}

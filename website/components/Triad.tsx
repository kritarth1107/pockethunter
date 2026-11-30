"use client";

import { useState } from "react";

const PARTS = [
  {
    id: "device",
    n: "01",
    title: "Collector device",
    lede: "A USB device: ESP32-P4, a microSD card, a small screen, and a signing key.",
    points: [
      "Enumerates as a CDC-ACM control port plus one mass-storage disk. No extra driver on Windows 10+, Linux or macOS.",
      "PH-SYSTEM holds the boot files and START-HERE. Writes to it are refused unless an UNLOCK token was accepted.",
      "PH-EVIDENCE holds Cases/. The device signs each finished collection. The key used in production does not leave the chip.",
    ],
  },
  {
    id: "collector",
    n: "02",
    title: "Collector",
    lede: "Runs on the suspect PC. It only searches and copies. It installs nothing.",
    points: [
      "Boot mode: the PC starts from the device and its own OS never runs. Disks are mounted read-only.",
      "Live mode: double-click START-HERE.exe, or one command on Linux. This is the path that can see memory-only data.",
      "Every copied file gets a SHA-256 in manifest.csv. SEAL.sha256 seals the manifest and the case file.",
    ],
  },
  {
    id: "analyzer",
    n: "03",
    title: "Analyzer",
    lede: "One program on the investigator's PC. It does the analysis.",
    points: [
      "Imports collections into Documents/PocketHunter/Cases and re-checks the device signature and every hash.",
      "Optional case details: FIR number, officer, notes. Reports are HTML, Excel and a PDF with a chain of custody.",
      "Address assistant and a local Ollama chat stay on that PC. Seed phrases and keys are not sent to the model.",
    ],
  },
];

export function Triad() {
  const [id, setId] = useState("device");
  const part = PARTS.find((p) => p.id === id) ?? PARTS[0];
  return (
    <div>
      <div className="cards triad">
        {PARTS.map((p) => (
          <button key={p.id} type="button" className="card" aria-pressed={p.id === id} onClick={() => setId(p.id)}>
            <span className="index-no">{p.n}</span>
            <h3>{p.title}</h3>
            <p>{p.lede}</p>
          </button>
        ))}
      </div>
      <article className="plate" style={{ marginTop: "0.8rem" }} aria-live="polite">
        <p className="kicker">{part.n} · {part.title}</p>
        <ul>
          {part.points.map((point) => (
            <li key={point}>{point}</li>
          ))}
        </ul>
      </article>
    </div>
  );
}

"use client";

import { useState } from "react";

const PKGS = [
  { id: "fw", path: "firmware/", title: "Device firmware", text: "ESP-IDF firmware for the ESP32-P4. TinyUSB CDC-ACM plus one-LUN MSC, PH1 state machine, eFuse or dev key, NVS counter, SDMMC write guard, SSD1306 screen. Pure C pieces (protocol, guard, screen, unlock) are host-tested." },
  { id: "device", path: "device/", title: "Host side of PH1", text: "Opens the CDC-ACM port, sends HELLO and INFO, runs the challenge, asks the device to sign a finished seal, and drives SHOW and DONE. Writes DEVICE-SEAL.json next to SEAL.sha256. Evidence volume label PH-EVIDENCE." },
  { id: "collect", path: "cmd/collect", title: "Live collector", text: "The program behind START-HERE and the pen-drive Collect.exe. It installs nothing and analyses nothing. It finds a device if one is attached, checks the licence, copies evidence, and seals. Flags include -root for a removed disk, -android, and -nodeep." },
  { id: "phboot", path: "cmd/phboot", title: "Boot-mode collector", text: "First program inside the signed boot system's initrd. Finds the PocketHn disk, challenges the device, sets internal disks read-only, collects, seals, and powers the PC off." },
  { id: "phimage", path: "cmd/phimage", title: "Image builder", text: "Builds the FAT32 system partition and the boot-stick disk image from the verified Ubuntu shim, GRUB and kernel plus phboot." },
  { id: "collectpkg", path: "collect/", title: "What gets copied", text: "Windows and Linux artifacts, live data, PC identity, Android over ADB, and the full-disk search. Every copied file is SHA-256 hashed into manifest.csv. detect/ and targets/ are used here to decide what is worth copying." },
  { id: "detect", path: "detect/", title: "Seeds, addresses, keys", text: "BIP-39 (checksum-checked, 12–24 words) and Electrum seeds, coin addresses with their own checksums, WIF and hex keys, xprv/xpub. The analyzer uses the same package when it reads copied files, photos and offline hives." },
  { id: "targets", path: "targets/", title: "Where to look", text: "Wallet, browser and app locations. Wallet extension IDs are generated from data/wallets.json into targets/wallets_gen.go. The README's counts live in that research: 380+ Chrome, 27 Edge and 51 Firefox IDs." },
  { id: "hive", path: "hive/", title: "Offline registry", text: "Reads Windows registry hives with Velocidex regparser, including transaction-log replay on a temporary copy. Used for boot-mode evidence. Ships a test-hive writer." },
  { id: "winlog", path: "winlog/", title: "Offline event logs", text: "Reads .evtx files with Velocidex evtx so boot mode can report logons, services, PowerShell, Wi-Fi and the other channels the boot doc lists, without starting Windows." },
  { id: "analyze", path: "analyze/", title: "Analyzer", text: "Checks every hash and the device signature, parses what was collected, and writes report.html, report.xlsx and a court-oriented report.pdf. Optional OCR via Tesseract. Address assistant and the local Ollama chat live here. cmd/analyze is the program." },
  { id: "license", path: "license/", title: "Licences", text: "Ed25519-signed pockethunter.lic. The public key in license/public.key is built into release binaries and into the firmware, which uses it only to check UNLOCK tokens. cmd/phlicense issues and checks licences. The private key is not in the repository." },
  { id: "boot", path: "boot/", title: "Boot chain fetch", text: "fetch-ubuntu.sh downloads shim, GRUB and the kernel and verifies InRelease, Packages and each .deb. test-qemu.sh boots a virtual PC with Secure Boot on, with the device and as a plain stick." },
];

const WALK = ["fw", "device", "collect", "collectpkg", "detect", "analyze", "license"];

export function ArchMap() {
  const [id, setId] = useState("collect");
  const [step, setStep] = useState(0);
  const pkg = PKGS.find((p) => p.id === id) ?? PKGS[0];

  function follow(next: number) {
    const i = (next + WALK.length) % WALK.length;
    setStep(i);
    setId(WALK[i]);
  }

  return (
    <div className="arch-layout">
      <div>
        <div className="row" style={{ marginBottom: "0.6rem" }}>
          <button type="button" className="btn" onClick={() => follow(step + 1)}>
            Follow a collection
          </button>
          <span className="faint">
            Walk {step + 1} / {WALK.length}
          </span>
        </div>
        <div className="arch-grid">
          {PKGS.map((p) => (
            <button key={p.id} type="button" aria-pressed={p.id === id} onClick={() => setId(p.id)}>
              <code>{p.path}</code>
              <div>{p.title}</div>
            </button>
          ))}
        </div>
      </div>
      <article className="plate" aria-live="polite">
        <p className="kicker">{pkg.path}</p>
        <h3>{pkg.title}</h3>
        <p>{pkg.text}</p>
        <p>
          <a href={`https://github.com/kritarth1107/pockethunter/tree/main/${pkg.path.replace(/\/$/, "")}`}>
            Open {pkg.path} on GitHub
          </a>
        </p>
      </article>
    </div>
  );
}

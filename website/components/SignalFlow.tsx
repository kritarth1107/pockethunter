"use client";

import { useEffect, useState } from "react";

type Step = { title: string; text: string };

const BOOT: Step[] = [
  {
    title: "UEFI checks shim",
    text: "The officer plugs the device straight into a USB port, powers the PC on, and picks it in the boot menu. Secure Boot stays on. The firmware loads EFI/BOOT/BOOTX64.EFI, which is shim-signed 15.8 from Ubuntu 24.04, signed with the Microsoft UEFI CA 2011.",
  },
  {
    title: "Shim checks GRUB",
    text: "Shim loads EFI/BOOT/grubx64.efi from grub-efi-amd64-signed (gcdx64.efi.signed), Canonical-signed. PocketHunter does not ship shim's fallback loader, so it does not create boot entries. Shim may still update UEFI variables such as the SBAT level. Those live in NVRAM, not on the disks.",
  },
  {
    title: "GRUB starts the signed kernel",
    text: "The kernel is linux-image from Ubuntu's HWE generic series, Canonical-signed. The initrd is built by phimage: static phboot plus about 30 signed modules. Ubuntu documents that the initrd is not signature-checked, which is what lets phboot run. Under Secure Boot the kernel still refuses unsigned drivers.",
  },
  {
    title: "phboot finds the device",
    text: "phboot is the first program of the boot system. It looks for the USB disk whose SCSI identity is PocketHn / PH Collector, and for the CDC-ACM control port.",
  },
  {
    title: "Challenge and licence",
    text: "The device signs PH1|challenge|<DEVICEID>|<nonce>. A device licence allows the collector to run only when a listed device answers. The signing key does not leave the chip.",
  },
  {
    title: "Suspect disks go read-only",
    text: "Every internal disk and partition is marked read-only with BLKROSET before it is mounted. ext4 uses noload, XFS uses norecovery, btrfs uses rescue=nologreplay, and NTFS is mounted read-only with ntfs3. The PC's EFI system partition is skipped. The virtual-PC test checks that the suspect disk's SHA-256 is unchanged.",
  },
  {
    title: "Copy, seal, power off",
    text: "Evidence is written to PH-EVIDENCE. The device screen shows progress. SEAL increments the on-device counter and signs the collection. The PC then switches itself off. The officer removes the device when the screen says DONE.",
  },
];

const LIVE: Step[] = [
  {
    title: "Start START-HERE",
    text: "On a running Windows PC the officer opens the PH-SYSTEM drive and double-clicks START-HERE.exe (START-HERE-32bit.exe on 32-bit Windows) and accepts the administrator prompt. On Linux: sudo sh /media/<user>/PH-SYSTEM/collect-linux.sh. If the drive is mounted without execute permission, the launcher runs the collector from memory.",
  },
  {
    title: "HELLO and INFO",
    text: "The collector searches serial ports and speaks PH1. HELLO must answer OK POCKETHUNTER <version> <device id>. INFO then returns the public key, counter, key source, and disk sizes. PH_DEVICE_PORT can point at one port. With no device, a pen drive still collects, and the collection is unsigned.",
  },
  {
    title: "Licence check",
    text: "Release builds require pockethunter.lic. A device licence runs only when a listed device answers a fresh challenge. A pen-drive licence matches the volume serial. Source builds without ENFORCE_LICENSE=1 do not check.",
  },
  {
    title: "Step 1 — system and live data",
    text: "The collector records PC identity and, because the OS is running, live data: clipboard, running programs, network connections, DNS cache, installed software, scheduled tasks, and USB history. Saved Wi-Fi passwords are available in live mode. They are not available in boot mode, because they are encrypted with the PC's system key.",
  },
  {
    title: "Step 2 — find crypto evidence",
    text: "Known wallet, browser, chat and remote-access paths come from the targets tables. A whole-disk pass searches readable text, logs and databases outside the OS. detect/ decides whether a file holds a valid address, key or seed so it can be copied.",
  },
  {
    title: "Step 3 — copy and hash",
    text: "Each copied file is hashed with SHA-256 into manifest.csv. Nothing is written to the suspect PC's evidence files. Databases are opened only from temporary copies. Locked files can be retried with R then Enter, or skipped.",
  },
  {
    title: "Step 4 — seal",
    text: "SEAL.sha256 covers the manifest and case file. If a device is attached it signs that seal, and DEVICE-SEAL.json stores the ECDSA P-256 signature, the counter and the device ID. The screen shows DONE. The officer removes the medium only when collection is complete.",
  },
];

export function SignalFlow() {
  const [mode, setMode] = useState<"boot" | "live">("boot");
  const [i, setI] = useState(0);
  const [play, setPlay] = useState(false);
  const steps = mode === "boot" ? BOOT : LIVE;
  const step = steps[Math.min(i, steps.length - 1)];

  useEffect(() => {
    if (!play) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const t = window.setInterval(() => {
      setI((n) => (n + 1) % steps.length);
    }, 3200);
    return () => window.clearInterval(t);
  }, [play, steps.length, mode]);

  return (
    <div className="split">
      <div>
        <div className="seg" role="group" aria-label="Collection mode">
          <button type="button" aria-pressed={mode === "boot"} onClick={() => { setMode("boot"); setI(0); }}>
            Boot mode
          </button>
          <button type="button" aria-pressed={mode === "live"} onClick={() => { setMode("live"); setI(0); }}>
            Live mode
          </button>
          <button type="button" className="chip" aria-pressed={play} onClick={() => setPlay((v) => !v)}>
            {play ? "Pause" : "Play"}
          </button>
        </div>
        <ol className="flow-rail">
          {steps.map((s, n) => (
            <li key={s.title}>
              <button type="button" aria-current={n === i ? "step" : undefined} onClick={() => setI(n)}>
                <span className="step-n">{n + 1}</span>
                <span>{s.title}</span>
              </button>
            </li>
          ))}
        </ol>
      </div>
      <article className="plate" aria-live="polite">
        <p className="kicker">{mode === "boot" ? "Boot mode" : "Live mode"} · step {i + 1}</p>
        <h3>{step.title}</h3>
        <p>{step.text}</p>
        <div className="row">
          <button type="button" className="btn ghost" onClick={() => setI((n) => (n + steps.length - 1) % steps.length)}>
            Previous
          </button>
          <button type="button" className="btn" onClick={() => setI((n) => (n + 1) % steps.length)}>
            Next
          </button>
        </div>
      </article>
    </div>
  );
}

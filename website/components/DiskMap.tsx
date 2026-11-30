"use client";

import { useState } from "react";

const REGIONS = [
  {
    id: "mbr",
    label: "MBR",
    flex: "0 0 9%",
    title: "Sector 0",
    text: "MBR. Partition 1 is type 0x0C (FAT32 LBA) and active. Partition 2 is type 0x07 (exFAT). Writes are refused while the device is locked. There is no BIOS boot code; booting is UEFI only.",
  },
  {
    id: "gap",
    label: "Gap",
    flex: "0 0 12%",
    title: "Sectors 1–2047",
    text: "The gap before the first partition. Writes are refused while locked, same as the MBR.",
  },
  {
    id: "sys",
    label: "PH-SYSTEM",
    flex: "0 0 28%",
    title: "Sectors 2048 through sys−1",
    text: "FAT32. Default size 4096 MiB, so sys = 2048 + 4096 × 2048 = 8,390,656 and this partition occupies sectors 2048..8390655. It holds the EFI mini-system, START-HERE collectors and the licence. Writes are refused unless UNLOCK was accepted or the build is factory mode. Our programs never write here.",
  },
  {
    id: "ev",
    label: "PH-EVIDENCE",
    flex: "1 1 auto",
    title: "Sector sys through the end of the card",
    text: "exFAT, label PH-EVIDENCE. Collections go in Cases/. Writes are allowed. The medium is reported writable (no write-protect bit in MODE SENSE) so the host mounts this partition read-write. On the firmware README's 128 GB example, this is the large remainder. INFO reports the real card size as disk=.",
  },
];

export function DiskMap() {
  const [id, setId] = useState("sys");
  const region = REGIONS.find((r) => r.id === id) ?? REGIONS[0];
  return (
    <div>
      <div className="disk" role="group" aria-label="Disk sectors">
        {REGIONS.map((r) => (
          <button
            key={r.id}
            type="button"
            className={r.id === "ev" ? "ev" : undefined}
            style={{ flex: r.flex }}
            aria-pressed={r.id === id}
            onClick={() => setId(r.id)}
          >
            {r.label}
          </button>
        ))}
      </div>
      <article className="plate" style={{ marginTop: "0.8rem" }} aria-live="polite">
        <h3>{region.title}</h3>
        <p>{region.text}</p>
        <p className="muted">
          A write that touches a protected sector fails with sense DATA PROTECT / WRITE PROTECTED (07/27/00).
          No card: NOT READY / MEDIUM NOT PRESENT (02/3A/00). Insert or remove: UNIT ATTENTION 06/28/00.
          Holding BOOT for 2 seconds, sending LOCK, or losing the USB bus locks the protected range again.
        </p>
      </article>
    </div>
  );
}

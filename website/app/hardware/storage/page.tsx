import { DiskMap } from "@/components/DiskMap";
import { Breadcrumbs, HardwareNav, PageHero, Sources } from "@/components/PageHero";
import { pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "microSD evidence disk",
  description:
    "PocketHunter exposes the whole microSD card as one USB disk: a write-protected PH-SYSTEM partition and a writable PH-EVIDENCE partition. SDMMC slot 0, 4-bit, 40 MHz.",
  path: "/hardware/storage/",
});

export default function StoragePage() {
  return (
    <div className="wrap prose">
      <Breadcrumbs
        items={[{ href: "/", label: "Home" }, { href: "/hardware/", label: "Hardware" }, { label: "Storage" }]}
      />
      <PageHero
        kicker="PH-DOC / 03.2"
        title="One card, two partitions, one LUN."
        lede="The TF slot is SDMMC slot 0 in 4-bit mode at 40 MHz. The whole card is a single USB disk so UEFI firmware can boot it. Writes to the front of the card are refused unless the vendor unlocks them."
      />
      <HardwareNav current="storage" />
      <DiskMap />

      <h2>Why one disk</h2>
      <p>
        In testing, UEFI firmware based on EDK2/OVMF would not boot from a two-LUN USB device, even with both
        LUNs bootable. The same image on one LUN booted with Secure Boot on. The device therefore presents one
        disk and enforces the boundary itself, per sector.
      </p>
      <p>
        Hosts use WRITE(10) for disks under 2 TiB. That command is checked before any byte reaches the card.
        WRITE(6/12/16), WRITE AND VERIFY and WRITE SAME that touch the protected range are refused with DATA
        PROTECT; otherwise they are reported unsupported. UNMAP, FORMAT UNIT, and COMPARE AND WRITE are refused
        while locked.
      </p>

      <h2>The bus</h2>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">SDMMC pins</caption>
          <thead>
            <tr>
              <th scope="col">Signal</th>
              <th scope="col">GPIO</th>
              <th scope="col">Net on the schematic</th>
            </tr>
          </thead>
          <tbody>
            <tr><td>CLK</td><td>43</td><td>SD1_CLK</td></tr>
            <tr><td>CMD</td><td>44</td><td>SD1_CMD</td></tr>
            <tr><td>D0</td><td>39</td><td>slot 0 data</td></tr>
            <tr><td>D1</td><td>40</td><td>slot 0 data</td></tr>
            <tr><td>D2</td><td>41</td><td>slot 0 data</td></tr>
            <tr><td>D3</td><td>42</td><td>slot 0 data</td></tr>
            <tr><td>Power</td><td>45</td><td>SD1_PWRN, gate of an AO3401</td></tr>
          </tbody>
        </table>
      </div>
      <p>
        There is no card-detect pin. The connector SWITCH is not wired to a GPIO as far as the schematic shows,
        so the card is probed. An absent card makes INFO report <code>disk=0</code> and the disk answer NOT
        READY / MEDIUM NOT PRESENT (02/3A/00). The card is re-probed every second, with a power cycle through
        GPIO45, and polled with CMD13 when idle. Insert and remove raise UNIT ATTENTION 06/28/00.
      </p>
      <p>
        Kconfig describes 40000 kHz as SD High Speed, a 25 MB/s bus. UHS-I would need 1.8 V signalling, which
        this board does not switch. MSC transfers are synchronous, in 32 KiB chunks. Throughput on a real card
        is on the firmware README&apos;s unverified list.
      </p>

      <h2>Power to the card</h2>
      <p>
        GPIO45 drives the AO3401 P-MOSFET that switches ESP_3V3 onto the card&apos;s VDD. A 51 kΩ pull-down means
        the card is powered unless software drives the pin high. Driving it low keeps the card on. The IO bank
        for GPIO39–48, and the 51 kΩ pull-ups on the SD lines, are fed by on-chip LDO channel 4 (LDO_VO4), which
        the driver sets to 3.3 V. Whether that LDO is already at 3.3 V before the driver starts is not verified.
      </p>
      <p>
        A card smaller than <code>sys</code> + 64 MiB is refused with the text “SD card too small”. The default
        system partition is 4096 MiB, which the Kconfig help spells out as 8,388,608 sectors and a protected
        range of 8,390,656 sectors (the extra 2048 sectors are the MBR and the gap). The 128 GB figure in the
        firmware README is an example, not a required size. INFO reports the real sector count.
      </p>
      <Sources
        files={[
          { path: "firmware/README.md", note: "SD pins, power, sense codes, card-size rule" },
          { path: "docs/DEVICE-PROTOCOL.md", note: "Disk layout and the one-LUN reason" },
          { path: "firmware/main/Kconfig.projbuild", note: "Slot, frequency, LDO, system size" },
          { path: "firmware/main/ph_guard.h", note: "Protected-range write guard" },
        ]}
      />
    </div>
  );
}

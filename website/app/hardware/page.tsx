import Link from "next/link";
import { HardwareExplorer } from "@/components/HardwareExplorer";
import { JsonLd } from "@/components/JsonLd";
import { Breadcrumbs, HardwareNav, PageHero, Sources } from "@/components/PageHero";
import { SITE, pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "Collector device hardware",
  description:
    "The PocketHunter device is a DFRobot FireBeetle 2 ESP32-P4 with a microSD card and a 128×64 SSD1306 OLED. Explore the parts the firmware actually uses.",
  path: "/hardware/",
});

export default function HardwarePage() {
  return (
    <div className="wrap">
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@type": "Product",
          name: "PocketHunter collector device",
          description:
            "USB collector built in this project on a DFRobot FireBeetle 2 ESP32-P4 (DFR1172), a microSD card and a 0.96 inch SSD1306 OLED. Firmware status: compiles, host-tested, not yet run on the board.",
          category: "Forensic USB device",
          brand: { "@type": "Brand", name: "PocketHunter" },
          url: `${SITE}/hardware/`,
          isRelatedTo: {
            "@type": "Product",
            name: "DFRobot FireBeetle 2 ESP32-P4",
            sku: "DFR1172",
          },
        }}
      />
      <Breadcrumbs items={[{ href: "/", label: "Home" }, { label: "Hardware" }]} />
      <PageHero
        kicker="PH-DOC / 03"
        title="The collector, part by part."
        lede="A USB-stick-like gadget: DFRobot FireBeetle 2 ESP32-P4 (DFR1172), a microSD card in the TF slot (128 GB is the example in the firmware README), and a 0.96 inch SSD1306 128×64 I2C OLED. The firmware implements protocol PH1."
      />
      <HardwareNav current="overview" />
      <div className="callout warn">
        <strong>Hardware status. </strong>
        The firmware compiles, and the host unit tests pass (529 checks in the firmware README). It has not
        been run on the board. Pin roles below come from the firmware README&apos;s reading of the DFRobot wiki,
        schematic V1.0 (2025-04-10) and ESP-IDF headers — not from a board bring-up.
      </div>
      <HardwareExplorer />
      <section className="cards" style={{ marginTop: "1.2rem" }}>
        <Link className="card" href="/hardware/board/">
          <span className="index-no">Board</span>
          <h3>ESP32-P4 and flash</h3>
          <p>Revision v3.0+, eFuse key, 16 MB W25Q128JV, partition table, secure boot.</p>
        </Link>
        <Link className="card" href="/hardware/storage/">
          <span className="index-no">Storage</span>
          <h3>microSD disk</h3>
          <p>4-bit SDMMC, write-protected system partition, evidence on the rest of the card.</p>
        </Link>
        <Link className="card" href="/hardware/display/">
          <span className="index-no">Display</span>
          <h3>OLED states</h3>
          <p>Boot, connected, progress bar, DONE. Missing panel is not a failure.</p>
        </Link>
        <Link className="card" href="/hardware/usb/">
          <span className="index-no">USB</span>
          <h3>Composite device</h3>
          <p>High-Speed OTG, CDC-ACM plus one LUN, and the PH1 command bench.</p>
        </Link>
        <Link className="card" href="/hardware/wiring/">
          <span className="index-no">Wiring</span>
          <h3>Pins and BOM</h3>
          <p>Every GPIO this firmware claims, the OLED hookup, and the parts the repo names.</p>
        </Link>
        <Link className="card" href="/build/">
          <span className="index-no">Build</span>
          <h3>Provision it</h3>
          <p>Development flash, card layout, and the irreversible production eFuse sequence.</p>
        </Link>
      </section>
      <Sources
        files={[
          { path: "firmware/README.md", note: "Board, pins, USB, SD, OLED, unverified list" },
          { path: "firmware/main/Kconfig.projbuild", note: "GPIO defaults and disk size" },
          { path: "docs/DEVICE-PROTOCOL.md", note: "USB identity, disk layout, PH1" },
        ]}
      />
    </div>
  );
}

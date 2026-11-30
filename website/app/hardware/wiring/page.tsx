import { Pinout } from "@/components/Pinout";
import { Breadcrumbs, HardwareNav, PageHero, Sources } from "@/components/PageHero";
import { BOM } from "@/lib/hardware";
import { pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "Pinout, wiring and bill of materials",
  description:
    "GPIO map for the PocketHunter firmware on a FireBeetle 2 ESP32-P4: SDMMC, I2C OLED, LED, BOOT, and both USB ports, plus the parts the repository actually names.",
  path: "/hardware/wiring/",
});

export default function WiringPage() {
  return (
    <div className="wrap prose">
      <Breadcrumbs
        items={[
          { href: "/", label: "Home" },
          { href: "/hardware/", label: "Hardware" },
          { label: "Wiring & BOM" },
        ]}
      />
      <PageHero
        kicker="PH-DOC / 03.5"
        title="Pins, power, and the parts list."
        lede="Only the nets this firmware uses. There is no enclosure drawing, no cable part number, and no price list in the repository, so this page does not invent them."
      />
      <HardwareNav current="wiring" />
      <Pinout />

      <h2>Power</h2>
      <ul>
        <li>Either Type-C port powers the board.</li>
        <li>High-Speed OTG VBUS is wired straight to VCC_5V.</li>
        <li>Programming-port VBUS passes a 1.5 A PTC. That number is the fuse on that connector, not a measured draw of the device.</li>
        <li>Card VDD is ESP_3V3 through an AO3401, gated by GPIO45, on by default because of a 51 kΩ pull-down.</li>
        <li>The SD IO bank (GPIO39–48) and the SD pull-ups are fed by on-chip LDO_VO4, set to 3.3 V by the driver.</li>
        <li>No battery is described.</li>
      </ul>

      <h2>Bill of materials, as named in the repo</h2>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">Parts named by the firmware documentation</caption>
          <thead>
            <tr>
              <th scope="col">Part</th>
              <th scope="col">As specified</th>
              <th scope="col">Role</th>
              <th scope="col">Where</th>
            </tr>
          </thead>
          <tbody>
            {BOM.map((row) => (
              <tr key={row[0]}>
                {row.map((cell) => (
                  <td key={cell}>{cell}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        The flash, the MOSFET and the resistors are parts of the DFR1172, not a shopping list of loose
        components. The OLED and the microSD card are the pieces the firmware README adds to that board. An
        enclosure is mentioned only as a reason you might rotate the OLED 180°. No dimensions, material or
        fastener list is in the repository.
      </p>
      <Sources
        files={[
          { path: "firmware/README.md", note: "Pin map with schematic citations S1–S4" },
          { path: "firmware/main/Kconfig.projbuild", note: "Every default GPIO" },
        ]}
      />
    </div>
  );
}

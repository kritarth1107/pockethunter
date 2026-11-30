import { ProtocolBench } from "@/components/ProtocolBench";
import { Breadcrumbs, HardwareNav, PageHero, Sources } from "@/components/PageHero";
import { pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "USB composite device and PH1",
  description:
    "PocketHunter enumerates as USB 2.0 High-Speed CDC-ACM plus one mass-storage LUN, and speaks the PH1 line protocol: HELLO, INFO, CHALLENGE, SEAL, SHOW, DONE, UNLOCK, LOCK.",
  path: "/hardware/usb/",
});

export default function UsbPage() {
  return (
    <div className="wrap prose">
      <Breadcrumbs
        items={[{ href: "/", label: "Home" }, { href: "/hardware/", label: "Hardware" }, { label: "USB & PH1" }]}
      />
      <PageHero
        kicker="PH-DOC / 03.4"
        title="Two Type-C sockets, one protocol."
        lede="The High-Speed OTG port is what a suspect PC or an investigator's PC sees. The other Type-C is only for logs and flashing. PH1 is a text protocol on the virtual serial port."
      />
      <HardwareNav current="usb" />

      <h2>Sockets</h2>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">The two Type-C connectors</caption>
          <thead>
            <tr>
              <th scope="col"></th>
              <th scope="col">High-Speed OTG (schematic U8)</th>
              <th scope="col">Programming (schematic U5)</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Chip pins</th>
              <td>USB0_P/N, package pins 49 and 50, dedicated HS PHY</td>
              <td>GPIO25 / GPIO24, USB-Serial/JTAG</td>
            </tr>
            <tr>
              <th scope="row">Used for</th>
              <td>CDC-ACM control port and the SD-card disk</td>
              <td>idf.py flash, monitor, espefuse. PORT in the provisioning guide.</td>
            </tr>
            <tr>
              <th scope="row">VBUS</th>
              <td>Straight to VCC_5V</td>
              <td>Through a 1.5 A PTC. That is the fuse on this port, not a measured device current.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>
        Either port powers the board. Which connector is silk-screened “HIGH-SPEED USB OTG” is unverified: the
        schematic only names U5 and U8. TinyUSB runs on rhport 1, which on the ESP32-P4 is the USB 2.0 HS
        controller. The stack is plain <code>espressif/tinyusb</code> 0.21.0~6, not esp_tinyusb, so this
        firmware can own the MSC callbacks and the per-sector write guard. VID/PID default to 0x1209/0x0001,
        the pid.codes test ID. Get a real PID before shipping. Hosts find the device by the product string.
      </p>

      <h2>USB identity</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th scope="col">Field</th><th scope="col">Value</th></tr>
          </thead>
          <tbody>
            <tr><td>Manufacturer</td><td>PocketHunter</td></tr>
            <tr><td>Product</td><td>PocketHunter Collector</td></tr>
            <tr><td>Serial</td><td>The device ID</td></tr>
            <tr><td>SCSI vendor / product / revision</td><td>PocketHn / PH Collector / firmware major.minor, for example 1.0</td></tr>
            <tr><td>Linux serial node</td><td>/dev/serial/by-id/usb-PocketHunter_PocketHunter_Collector_&lt;ID&gt;-if00</td></tr>
            <tr><td>Linux disk node</td><td>/dev/disk/by-id/usb-PocketHn_PH_Collector_&lt;ID&gt;-0:0</td></tr>
          </tbody>
        </table>
      </div>
      <p>
        Windows uses a USBSER COM port. macOS uses <code>/dev/cu.usbmodem*</code>. The names above are what the
        firmware expects; enumeration on real operating systems is still on the unverified list. No driver
        install is required on Windows 10+, Linux or macOS.
      </p>

      <h2>PH1, on the bench</h2>
      <p>
        The host sends one ASCII line, at most 300 bytes, ending in newline. The device answers exactly one
        line, <code>OK</code> or <code>ERR &lt;reason&gt;</code>. Commands are case-sensitive. Empty lines are
        ignored. Replies end with a single newline.
      </p>
      <ProtocolBench />
      <p>
        Error reasons implemented in the firmware: unknown, toolong, syntax, nonce, seal, time, label, pct,
        token, sign, counter, internal. <code>nonce</code> and <code>seal</code> must be 64 lower-case hex
        characters. <code>label</code> is 1–64 characters from <code>[A-Za-z0-9._-]</code>. The UNLOCK token is
        128 hex characters, either case, an Ed25519 signature over <code>PH1|unlock|&lt;ID&gt;|&lt;counter&gt;</code>{" "}
        checked with the vendor public key compiled in from <code>license/public.key</code>. Monocypher 4.0.3
        does that check. A token works once, because the counter moves first.
      </p>
      <Sources
        files={[
          { path: "docs/DEVICE-PROTOCOL.md", note: "Identity, commands, signed messages" },
          { path: "firmware/README.md", note: "Sockets, TinyUSB, line-parser decisions" },
          { path: "firmware/main/usb/tusb_config.h", note: "CDC and 32 KiB MSC buffers, rhport 1" },
          { path: "firmware/main/ph_version.h", note: "Firmware version 1.0.0 in this tree" },
        ]}
      />
    </div>
  );
}

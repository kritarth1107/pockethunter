import { JsonLd } from "@/components/JsonLd";
import { Breadcrumbs, HardwareNav, PageHero, Sources } from "@/components/PageHero";
import { pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "FireBeetle 2 ESP32-P4 board",
  description:
    "PocketHunter's controller is a DFRobot FireBeetle 2 ESP32-P4 (DFR1172): 16 MB W25Q128JV flash, eFuse ECDSA on chip revision v3.0+, Secure Boot v2 on release builds.",
  path: "/hardware/board/",
});

export default function BoardPage() {
  return (
    <div className="wrap prose">
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@type": "TechArticle",
          headline: "PocketHunter controller board",
          about: "DFRobot FireBeetle 2 ESP32-P4 (DFR1172)",
        }}
      />
      <Breadcrumbs
        items={[{ href: "/", label: "Home" }, { href: "/hardware/", label: "Hardware" }, { label: "Board" }]}
      />
      <PageHero
        kicker="PH-DOC / 03.1"
        title="The FireBeetle board."
        lede="PocketHunter does not design its own PCB in this repository. The firmware targets the DFRobot FireBeetle 2 ESP32-P4, part DFR1172, and quotes that board's schematic V1.0 dated 2025-04-10."
      />
      <HardwareNav current="board" />

      <h2>Silicon</h2>
      <p>
        The documented toolchain is ESP-IDF v5.5.6 (Docker image <code>espressif/idf:v5.5.6</code>), GCC 14.2.0,
        mbedTLS 3.6.7 and esptool 4.12.0. The default sdkconfig targets ESP32-P4 v3.x. The ECDSA peripheral path
        used for an eFuse key works only on revision v3.0 or later. On v1.x the firmware can only run with a
        development key, and it needs <code>sdkconfig.defaults.p4rev1</code> or it will not boot. DFRobot does
        not state the revision fitted; the firmware README notes that a forum user reported v1.0 on early boards.
      </p>
      <p>
        GPIOs the firmware README marks unavailable on this board: 14–19, 54 and 6 (ESP32-C6 co-processor SDIO),
        9 and 12 (PDM microphone), 37 and 38 (UART0). PocketHunter does not use that co-processor, the microphone
        or UART0. Logs go out over USB-Serial/JTAG.
      </p>

      <h2>The key that signs a case</h2>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">Device key sources</caption>
          <thead>
            <tr>
              <th scope="col">keysrc</th>
              <th scope="col">Where the private key lives</th>
              <th scope="col">Accepted for casework</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>efuse</td>
              <td>
                An eFuse key block with purpose ECDSA_KEY (P-256). Read-protected. Software holds only a
                reference; the peripheral signs and can export the public key.
              </td>
              <td>Yes. This is what release analyzers expect.</td>
            </tr>
            <tr>
              <td>dev</td>
              <td>
                Generated on first boot from the RNG (SAR-ADC entropy is enabled) and stored in NVS. Nothing is
                burned. Erasing flash creates a new identity.
              </td>
              <td>No. Analyzers reject it. Licences accept it only with -allow-dev-keys, which the guide says not to use for field kits.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>
        At boot the firmware signs a test message and checks it with the exported public key. The device ID is
        the first 8 bytes of SHA-256 of the 65-byte uncompressed public key, printed as 16 upper-case hex
        characters. The protocol doc&apos;s example is <code>3F9A0C11D2E4B758</code>.
      </p>
      <p>
        The counter is a 32-bit value in NVS. It increments and is committed before each SEAL signature and
        before UNLOCK opens the protected sectors. It does not wrap. On an eFuse-key device the firmware burns
        the marker <code>PHC1</code> into the first 4 bytes of eFuse BLOCK3 if that block is blank. If the
        counter later vanishes while the marker is present, the device refuses to count or sign. The README is
        clear about the remaining hole: someone who desolders the external SPI flash can restore old encrypted
        NVS sectors. The P4 has no internal flash and no hardware monotonic counter large enough for 32 bits.
        Analyzers should flag a repeated or decreasing counter.
      </p>

      <h2>16 MB flash map</h2>
      <p>
        The chip named on the schematic is a W25Q128JV, 16 MB. The partition table offset is 0x10000, leaving
        room for a secure-boot and flash-encryption bootloader. Two OTA slots exist because the table cannot
        change once flash encryption is on. The PH1 protocol has no update command yet.
      </p>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">Custom partition table</caption>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Type</th>
              <th scope="col">Size</th>
              <th scope="col">Notes</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>nvs</td>
              <td>data / nvs</td>
              <td>0x6000</td>
              <td>Counter, and the dev key if there is no eFuse key</td>
            </tr>
            <tr>
              <td>otadata</td>
              <td>data / ota</td>
              <td>0x2000</td>
              <td>Selects the app slot</td>
            </tr>
            <tr>
              <td>nvs_keys</td>
              <td>data / nvs_keys</td>
              <td>0x1000</td>
              <td>Encrypted. NVS encryption keys</td>
            </tr>
            <tr>
              <td>ota_0</td>
              <td>app</td>
              <td>0x300000</td>
              <td>3 MB. The documented build used 474,176 bytes of this slot</td>
            </tr>
            <tr>
              <td>ota_1</td>
              <td>app</td>
              <td>0x300000</td>
              <td>Reserved for a future signed update</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>Release lock-down</h2>
      <p>
        <code>sdkconfig.defaults.release</code> turns on Secure Boot v2 (RSA-3072), flash encryption in release
        mode (XTS-AES-128, key generated on the chip), Secure Download Mode and NVS encryption. The build does
        not sign binaries. JTAG is not allowed. First boot of that image burns fuses. See the{" "}
        <a href="/build/">build guide</a> before anyone runs it. Factory mode, which leaves the system partition
        writable without a token, must never be shipped.
      </p>
      <Sources
        files={[
          { path: "firmware/README.md", note: "Chip, flash, key, unverified items" },
          { path: "firmware/partitions.csv", note: "Partition sizes" },
          { path: "firmware/sdkconfig.defaults", note: "16 MB flash, ECDSA, console" },
          { path: "firmware/sdkconfig.defaults.release", note: "Secure boot and encryption" },
          { path: "firmware/tools/PROVISIONING.md", note: "eFuse sequence and wipe guard" },
        ]}
      />
    </div>
  );
}
